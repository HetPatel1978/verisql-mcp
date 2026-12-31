"""Tests for OAuth 2.1 Resource Server (RFC 9728, RFC 8707), Rate Limiting, and Origin Guard."""

from __future__ import annotations

import time

import jwt
import pytest
from pydantic import SecretStr

from verisql_mcp.config import ServerSettings
from verisql_mcp.security.auth import (
    AuthError,
    OAuth2ResourceAuthenticator,
    validate_transport_security,
)
from verisql_mcp.security.rate_limit import OriginValidator, TokenBucketRateLimiter


def _oauth_settings(secret: str = "super-secret-signing-key-at-least-32-bytes") -> ServerSettings:
    return ServerSettings(
        auth_mode="oauth2",
        transport="streamable-http",
        host="0.0.0.0",
        oauth_issuer="https://idp.acme.example",
        oauth_audience="https://mcp.acme.example/mcp",
        oauth_resource_url="https://mcp.acme.example/mcp",
        oauth_required_scopes=["verisql:read"],
        oauth_hs256_secret=SecretStr(secret),
        hmac_secret=SecretStr("hmac-signing-secret-at-least-32-bytes-long"),
    )


def test_oauth2_valid_jwt_and_rfc9728_metadata() -> None:
    secret = "super-secret-signing-key-at-least-32-bytes"
    settings = _oauth_settings(secret)
    auth = OAuth2ResourceAuthenticator(settings)

    meta = auth.protected_resource_metadata()
    assert meta["resource"] == "https://mcp.acme.example/mcp"
    assert "https://idp.acme.example" in meta["authorization_servers"]

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "u-42",
            "email": "bob@acme.example",
            "iss": "https://idp.acme.example",
            "aud": "https://mcp.acme.example/mcp",
            "exp": now + 300,
            "scope": "verisql:read verisql:write",
            "roles": ["analyst_writer"],
            "department": "sales",
        },
        secret,
        algorithm="HS256",
    )
    identity = auth.verify_bearer_token(f"Bearer {token}")
    assert identity.subject == "u-42"
    assert identity.department == "sales"
    assert "analyst_writer" in identity.roles


def test_oauth2_rejects_wrong_audience_rfc8707_and_expired_and_alg_none() -> None:
    secret = "super-secret-signing-key-at-least-32-bytes"
    auth = OAuth2ResourceAuthenticator(_oauth_settings(secret))
    now = int(time.time())

    # Wrong audience (confused deputy / token mis-redemption)
    wrong_aud = jwt.encode(
        {
            "sub": "u-42",
            "iss": "https://idp.acme.example",
            "aud": "https://other-mcp.example/mcp",
            "exp": now + 300,
            "scope": "verisql:read",
        },
        secret,
        algorithm="HS256",
    )
    with pytest.raises(AuthError) as exc1:
        auth.verify_bearer_token(f"Bearer {wrong_aud}")
    assert exc1.value.code == "INVALID_AUDIENCE"

    # Expired token
    expired = jwt.encode(
        {
            "sub": "u-42",
            "iss": "https://idp.acme.example",
            "aud": "https://mcp.acme.example/mcp",
            "exp": now - 120,
            "scope": "verisql:read",
        },
        secret,
        algorithm="HS256",
    )
    with pytest.raises(AuthError) as exc2:
        auth.verify_bearer_token(f"Bearer {expired}")
    assert exc2.value.code == "TOKEN_EXPIRED"

    # alg=none attack
    none_tok = jwt.encode(
        {
            "sub": "admin",
            "iss": "https://idp.acme.example",
            "aud": "https://mcp.acme.example/mcp",
            "exp": now + 300,
            "scope": "verisql:read",
        },
        "",
        algorithm="none",
    )
    with pytest.raises(AuthError) as exc3:
        auth.verify_bearer_token(f"Bearer {none_tok}")
    assert exc3.value.code == "INVALID_ALGORITHM"


def test_refuses_non_loopback_bind_in_local_dev_mode() -> None:
    unsafe = ServerSettings(
        transport="streamable-http",
        host="0.0.0.0",  # nosec B104
        auth_mode="local_dev",
    )
    with pytest.raises(AuthError) as exc:
        validate_transport_security(unsafe)
    assert exc.value.code == "INSECURE_BIND"


def test_origin_validator_and_rate_limiter() -> None:
    ov = OriginValidator(["https://claude.ai", "http://localhost:*"])
    assert ov.is_allowed(None) is True
    assert ov.is_allowed("https://claude.ai") is True
    assert ov.is_allowed("http://localhost:3000") is True
    assert ov.is_allowed("https://evil.attacker.test") is False
    assert ov.is_allowed("http://evil.com@localhost") is False
    assert ov.is_allowed("http://localhost/path") is False
    assert ov.is_allowed("null") is False

    rl = TokenBucketRateLimiter(requests_per_minute=2)
    assert rl.allow("actor-1") is True
    assert rl.allow("actor-1") is True
    assert rl.allow("actor-1") is False
    assert rl.allow("actor-2") is True
