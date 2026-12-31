"""OAuth 2.1 Resource Server authentication (RFC 9728 + RFC 8707 + RFC 6750) and local dev mode."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import jwt
from jwt import PyJWKClient

from verisql_mcp.config import ServerSettings
from verisql_mcp.models import UserIdentity

_ALLOWED_ASYMMETRIC_ALGS = ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]
_HEADER_UNSAFE_RE = re.compile(r"[\r\n\x00-\x1f\x7f\"]")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class AuthError(PermissionError):
    """Raised when authentication or OAuth 2.1 token validation fails."""

    def __init__(self, code: str, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _sanitize_header_val(value: str) -> str:
    return _HEADER_UNSAFE_RE.sub("", value)[:200]


class OAuth2ResourceAuthenticator:
    """
    OAuth 2.1 Resource Server implementing:
    - RFC 9728 §3.1 Protected Resource Metadata (`/.well-known/oauth-protected-resource<path>`)
    - RFC 8707 Resource Indicators (strict `aud` validation against this MCP server)
    - RFC 6750 §3.1 WWW-Authenticate Bearer challenges
    - JWKS signature & claims validation (Okta, Entra ID, Google Workspace, Auth0, Keycloak)
    """

    def __init__(self, settings: ServerSettings) -> None:
        self.settings = settings
        self._jwks_client: PyJWKClient | None = None
        if settings.oauth_jwks_url:
            self._jwks_client = PyJWKClient(
                settings.oauth_jwks_url, cache_keys=True, lifespan=300, timeout=5
            )

    def effective_resource_uri(self) -> str:
        """Consistent resource URI used identically by RFC 9728 metadata and RFC 8707 aud verification."""
        return (
            self.settings.oauth_resource_url
            or self.settings.oauth_audience
            or f"http://{self.settings.host}:{self.settings.port}/mcp"
        )

    def resource_metadata_url(self) -> str:
        """Construct RFC 9728 §3.1 path-inserted protected resource metadata URL."""
        resource = self.effective_resource_uri()
        parsed = urlparse(resource)
        if parsed.scheme and parsed.netloc:
            path = parsed.path.rstrip("/")
            return f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-protected-resource{path}"
        return f"http://{self.settings.host}:{self.settings.port}/.well-known/oauth-protected-resource/mcp"

    def protected_resource_metadata(self) -> dict[str, Any]:
        """Return RFC 9728 OAuth 2.0 Protected Resource Metadata JSON."""
        resource = self.effective_resource_uri()
        auth_servers = self.settings.oauth_authorization_servers or (
            [self.settings.oauth_issuer] if self.settings.oauth_issuer else []
        )
        return {
            "resource": resource,
            "authorization_servers": auth_servers,
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(
                dict.fromkeys(
                    [*self.settings.oauth_required_scopes, "verisql:read", "verisql:write"]
                )
            ),
            "resource_documentation": "https://github.com/HetPatel1978/verisql-mcp#enterprise-deployment--security",
        }

    def www_authenticate_header(
        self,
        *,
        error_code: str | None = None,
        description: str | None = None,
        required_scope: str | None = None,
    ) -> str:
        """Construct RFC 6750 §3.1 + RFC 9728 WWW-Authenticate Bearer challenge."""
        meta_url = _sanitize_header_val(self.resource_metadata_url())
        parts = [f'Bearer resource_metadata="{meta_url}"']
        scope_val = required_scope or " ".join(self.settings.oauth_required_scopes)
        if scope_val:
            parts.append(f'scope="{_sanitize_header_val(scope_val)}"')

        # Per RFC 6750 §3.1: omit error/error_description when no credentials were provided
        if error_code and error_code != "MISSING_TOKEN":
            rfc_err = _map_to_rfc6750_error(error_code)
            parts.append(f'error="{rfc_err}"')
            if description:
                parts.append(f'error_description="{_sanitize_header_val(description)}"')
        return ", ".join(parts)

    def local_dev_identity(self) -> UserIdentity:
        """Return configured local development identity (strictly gated by auth_mode='local_dev')."""
        if self.settings.auth_mode != "local_dev":
            raise AuthError(
                "LOCAL_DEV_DISABLED",
                "Local development identity is disabled when VERISQL_AUTH_MODE=oauth2.",
            )
        return UserIdentity(
            subject=self.settings.local_dev_subject,
            email=f"{self.settings.local_dev_subject}@local.dev",
            roles=tuple(self.settings.local_dev_roles),
            department=self.settings.local_dev_department,
            tenant_id=self.settings.local_dev_tenant_id,
            scopes=("verisql:read", "verisql:write"),
            claims={
                "department": self.settings.local_dev_department,
                "tenant_id": self.settings.local_dev_tenant_id,
                "auth_mode": "local_dev",
            },
        )

    def verify_bearer_token(self, authorization_header: str | None) -> UserIdentity:
        """Verify an HTTP Authorization Bearer JWT (RFC 9110 case-insensitive scheme) -> UserIdentity."""
        if self.settings.auth_mode == "local_dev" and not authorization_header:
            return self.local_dev_identity()

        if not authorization_header:
            raise AuthError("MISSING_TOKEN", "Missing Authorization: Bearer token.", 401)

        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthError(
                "MISSING_TOKEN", "Malformed Authorization header; expected Bearer token.", 401
            )

        token = parts[1].strip()
        if not token:
            raise AuthError("EMPTY_TOKEN", "Bearer token is empty.", 401)

        claims = self._decode_and_verify_jwt(token)

        token_scopes = _extract_scopes(claims)
        missing_scopes = [s for s in self.settings.oauth_required_scopes if s not in token_scopes]
        if missing_scopes:
            raise AuthError(
                "INSUFFICIENT_SCOPE",
                f"Token missing required scope(s): {', '.join(missing_scopes)}.",
                403,
            )

        subject = str(claims.get("sub") or "").strip()
        if not subject:
            raise AuthError("INVALID_SUBJECT", "JWT missing mandatory 'sub' claim.", 401)

        if "roles" in claims:
            raw_roles = claims["roles"]
        elif "groups" in claims:
            raw_roles = claims["groups"]
        else:
            raw_roles = []

        if isinstance(raw_roles, str):
            roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
        elif isinstance(raw_roles, list):
            roles = tuple(str(r) for r in raw_roles if r)
        else:
            roles = ()

        return UserIdentity(
            subject=subject,
            email=str(claims["email"]) if claims.get("email") else None,
            roles=roles,
            department=str(claims["department"]) if claims.get("department") else None,
            tenant_id=str(claims["tenant_id"]) if claims.get("tenant_id") else None,
            scopes=tuple(sorted(token_scopes)),
            claims=dict(claims),
        )

    def _decode_and_verify_jwt(self, token: str) -> dict[str, Any]:
        expected_aud = self.settings.oauth_resource_url or self.settings.oauth_audience
        expected_iss = self.settings.oauth_issuer
        if not expected_aud or not expected_iss:
            raise AuthError(
                "OAUTH_MISCONFIGURED",
                "VERISQL_OAUTH_ISSUER and VERISQL_OAUTH_AUDIENCE/RESOURCE_URL must be configured.",
                500,
            )

        try:
            header = jwt.get_unverified_header(token)
            alg = str(header.get("alg") or "")
            if alg.lower() == "none" or not alg:
                raise AuthError(
                    "INVALID_ALGORITHM", "Unsigned JWT ('none') is strictly rejected.", 401
                )

            if self._jwks_client is not None:
                if alg not in _ALLOWED_ASYMMETRIC_ALGS:
                    raise AuthError(
                        "DISALLOWED_ALGORITHM",
                        "JWT algorithm is not in the asymmetric allowlist.",
                        401,
                    )
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                key: Any = signing_key.key
                algorithms = _ALLOWED_ASYMMETRIC_ALGS
            elif self.settings.oauth_hs256_secret is not None:
                if alg != "HS256":
                    raise AuthError(
                        "DISALLOWED_ALGORITHM",
                        "JWT algorithm is not permitted for this configuration.",
                        401,
                    )
                key = self.settings.oauth_hs256_secret.get_secret_value()
                algorithms = ["HS256"]
            else:
                raise AuthError(
                    "NO_VERIFICATION_KEY",
                    "Neither VERISQL_OAUTH_JWKS_URL nor VERISQL_OAUTH_HS256_SECRET is configured.",
                    500,
                )

            decoded = jwt.decode(
                token,
                key=key,
                algorithms=algorithms,
                audience=expected_aud,
                issuer=expected_iss,
                options={
                    "require": ["exp", "sub", "iss", "aud"],
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
                leeway=30,
            )
            if not isinstance(decoded, dict):
                raise AuthError("INVALID_PAYLOAD", "JWT payload must be a JSON object.", 401)
            return decoded
        except AuthError:
            raise
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("TOKEN_EXPIRED", "Access token has expired.", 401) from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError(
                "INVALID_AUDIENCE",
                "Token audience does not match this MCP resource (RFC 8707 violation).",
                401,
            ) from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError("INVALID_ISSUER", "Token issuer is not trusted.", 401) from exc
        except (jwt.PyJWTError, OSError, ValueError) as exc:
            # Never echo raw JWKS URLs or internal error strings to unauthenticated callers
            raise AuthError("INVALID_TOKEN", "Access token verification failed.", 401) from exc


def _map_to_rfc6750_error(code: str) -> str:
    if code == "INSUFFICIENT_SCOPE":
        return "insufficient_scope"
    if code in ("EMPTY_TOKEN",):
        return "invalid_request"
    return "invalid_token"


def _extract_scopes(claims: dict[str, Any]) -> set[str]:
    scopes: set[str] = set()
    raw_scope = claims.get("scope")
    if isinstance(raw_scope, str):
        scopes.update(s for s in raw_scope.split() if s)
    elif isinstance(raw_scope, list):
        scopes.update(str(s) for s in raw_scope if s)
    raw_scp = claims.get("scp")
    if isinstance(raw_scp, list):
        scopes.update(str(s) for s in raw_scp if s)
    elif isinstance(raw_scp, str):
        scopes.update(s for s in raw_scp.split() if s)
    return scopes


def _is_https_or_loopback(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def validate_transport_security(settings: ServerSettings) -> None:
    """Fail-closed startup check preventing misconfigured or unauthenticated remote exposure."""
    if settings.transport == "streamable-http":
        is_loopback = settings.host in _LOOPBACK_HOSTS
        if settings.auth_mode == "local_dev" and not is_loopback:
            raise AuthError(
                "INSECURE_BIND",
                "Refusing to bind non-loopback Streamable HTTP server in local_dev auth_mode. "
                "Set VERISQL_AUTH_MODE=oauth2 or bind to 127.0.0.1.",
                500,
            )

    if settings.auth_mode == "oauth2":
        if not settings.oauth_issuer:
            raise AuthError(
                "OAUTH_MISCONFIGURED", "VERISQL_OAUTH_ISSUER is required in oauth2 mode.", 500
            )
        if not (settings.oauth_audience or settings.oauth_resource_url):
            raise AuthError(
                "OAUTH_MISCONFIGURED",
                "VERISQL_OAUTH_AUDIENCE or VERISQL_OAUTH_RESOURCE_URL is required in oauth2 mode.",
                500,
            )
        if not (settings.oauth_jwks_url or settings.oauth_hs256_secret):
            raise AuthError(
                "NO_VERIFICATION_KEY",
                "VERISQL_OAUTH_JWKS_URL (or VERISQL_OAUTH_HS256_SECRET for testing) is required in oauth2 mode.",
                500,
            )
        if settings.hmac_secret is None:
            raise AuthError(
                "MISSING_HMAC_SECRET",
                "VERISQL_HMAC_SECRET (32+ bytes) must be explicitly configured in oauth2 mode.",
                500,
            )
        if settings.oauth_jwks_url and not _is_https_or_loopback(settings.oauth_jwks_url):
            raise AuthError(
                "INSECURE_JWKS_URL",
                "VERISQL_OAUTH_JWKS_URL must use https:// for non-loopback endpoints.",
                500,
            )

    if settings.approval_webhook_url and not _is_https_or_loopback(settings.approval_webhook_url):
        raise AuthError(
            "INSECURE_WEBHOOK_URL",
            "VERISQL_APPROVAL_WEBHOOK_URL must use https:// for non-loopback endpoints.",
            500,
        )
