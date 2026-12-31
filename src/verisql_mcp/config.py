"""Configuration management for VeriSQL MCP."""

from __future__ import annotations

import secrets
import tempfile
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from verisql_mcp.models import PolicyDocument, SqlDialect


def _default_data_dir() -> Path:
    for candidate in (Path.home() / ".verisql", Path(tempfile.gettempdir()) / "verisql"):
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            return candidate
        except OSError:
            continue
    return Path(".")


def default_demo_db_url() -> str:
    return f"sqlite+aiosqlite:///{(_default_data_dir() / 'verisql_demo.db').as_posix()}"


def default_audit_db_url() -> str:
    return f"sqlite+aiosqlite:///{(_default_data_dir() / 'verisql_audit.db').as_posix()}"


class ServerSettings(BaseSettings):
    """Application settings loaded from environment variables (VERISQL_*)."""

    model_config = SettingsConfigDict(
        env_prefix="VERISQL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database configuration (dual pool: read-only vs least-privilege write)
    dialect: SqlDialect = SqlDialect.SQLITE
    read_database_url: str = Field(default_factory=default_demo_db_url, repr=False)
    write_database_url: str | None = Field(default=None, repr=False)
    audit_database_url: str = Field(default_factory=default_audit_db_url, repr=False)

    # Execution guardrails
    statement_timeout_ms: int = Field(default=10_000, ge=500, le=120_000)
    default_max_read_rows: int = Field(default=200, ge=1, le=50_000)
    max_explain_cost: float = Field(default=100_000.0, ge=100.0)
    proposal_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    max_preview_diffs: int = Field(default=20, ge=1, le=200)
    max_pending_proposals: int = Field(default=1_000, ge=10, le=50_000)
    max_pending_proposals_per_actor: int = Field(default=50, ge=1, le=1_000)

    # Cryptographic signing secret for HMAC proposal tokens & undo snapshot MACs
    hmac_secret: SecretStr | None = Field(
        default=None,
        description="32+ byte random secret for signing mutation proposal tokens and undo snapshots",
    )

    # Governance & Semantic YAML files
    policy_file: Path | None = None
    semantic_layer_file: Path | None = None

    # Approval webhook for Tier-2 elevated mutations
    approval_webhook_url: str | None = None
    approval_webhook_secret: SecretStr | None = None
    require_external_approval_for_tier_2: bool = Field(
        default=False,
        description="Fail closed on Tier-2 mutations if approval_webhook_url is unset.",
    )

    # Transport & Network settings
    transport: str = Field(default="stdio", pattern="^(stdio|streamable-http)$")
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:*", "http://127.0.0.1:*"]
    )
    rate_limit_requests_per_minute: int = Field(default=120, ge=5, le=10_000)

    # OAuth 2.1 Resource Server settings (RFC 9728 / RFC 8707)
    auth_mode: str = Field(default="local_dev", pattern="^(oauth2|local_dev)$")
    oauth_issuer: str | None = None
    oauth_audience: str | None = None
    oauth_jwks_url: str | None = None
    oauth_resource_url: str | None = None
    oauth_authorization_servers: list[str] = Field(default_factory=list)
    oauth_required_scopes: list[str] = Field(default_factory=lambda: ["verisql:read"])
    oauth_hs256_secret: SecretStr | None = None  # Only for testing / symmetric local IdP

    # Local dev identity (ONLY active when auth_mode == 'local_dev')
    local_dev_subject: str = "local-analyst"
    local_dev_roles: list[str] = Field(default_factory=lambda: ["analyst_writer"])
    local_dev_department: str = "sales"
    local_dev_tenant_id: str = "acme-corp"

    # Internal ephemeral HMAC fallback (only used when hmac_secret is omitted in local_dev)
    _ephemeral_hmac_secret: str = ""

    @field_validator(
        "write_database_url",
        "policy_file",
        "semantic_layer_file",
        "approval_webhook_url",
        "approval_webhook_secret",
        "hmac_secret",
        "oauth_issuer",
        "oauth_audience",
        "oauth_jwks_url",
        "oauth_resource_url",
        "oauth_hs256_secret",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        if isinstance(value, SecretStr) and not value.get_secret_value().strip():
            return None
        return value

    @field_validator("hmac_secret", "oauth_hs256_secret", mode="after")
    @classmethod
    def _validate_secret_min_length(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError(
                "Cryptographic secrets (hmac_secret / oauth_hs256_secret) must be at least 32 characters."
            )
        return value

    @model_validator(mode="after")
    def _validate_dialect_and_secrets(self) -> ServerSettings:
        url_l = self.read_database_url.lower()
        if self.dialect == SqlDialect.SQLITE and not url_l.startswith("sqlite"):
            raise ValueError("VERISQL_DIALECT=sqlite requires a sqlite:// read_database_url.")
        if self.dialect == SqlDialect.POSTGRES and not url_l.startswith(("postgresql", "postgres")):
            raise ValueError("VERISQL_DIALECT=postgres requires a postgresql:// read_database_url.")
        if self.dialect == SqlDialect.MYSQL and not url_l.startswith(("mysql", "mariadb")):
            raise ValueError("VERISQL_DIALECT=mysql requires a mysql:// read_database_url.")
        if not self._ephemeral_hmac_secret:
            object.__setattr__(self, "_ephemeral_hmac_secret", secrets.token_hex(32))
        return self

    def effective_hmac_secret(self) -> str:
        """Return configured HMAC secret or ephemeral local-dev fallback."""
        if self.hmac_secret is not None:
            return self.hmac_secret.get_secret_value()
        return self._ephemeral_hmac_secret

    def effective_write_url(self) -> str:
        """Return the write DB URL, falling back to read URL only for SQLite local demos."""
        if self.write_database_url:
            return self.write_database_url
        if self.dialect == SqlDialect.SQLITE:
            return self.read_database_url
        raise ValueError(
            "VERISQL_WRITE_DATABASE_URL must be explicitly configured for non-SQLite write operations."
        )


def load_policy_document(path: Path | None) -> PolicyDocument:
    """Load RBAC/ABAC policy YAML or return a safe default read-only viewer policy."""
    if path is None:
        return default_demo_policy()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Policy file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file {path} must be a YAML mapping")
    return PolicyDocument.model_validate(raw)


def default_demo_policy() -> PolicyDocument:
    """Built-in least-privilege enterprise policy used for out-of-the-box demos and tests."""
    from verisql_mcp.models import MaskStrategy, OperationType, RolePolicy, TablePolicy

    return PolicyDocument(
        version="1.0",
        default_role="viewer",
        roles={
            "viewer": RolePolicy(
                name="viewer",
                description="Read-only business user with department RLS and PII masking.",
                allow_writes=False,
                max_read_rows=200,
                max_write_rows=0,
                tables={
                    "departments": TablePolicy(
                        operations=[OperationType.SELECT], max_affected_rows=0
                    ),
                    "customers": TablePolicy(
                        operations=[OperationType.SELECT],
                        masked_columns={"email": MaskStrategy.PARTIAL_EMAIL},
                        rls_predicate="department = :department",
                        max_affected_rows=0,
                    ),
                    "orders": TablePolicy(
                        operations=[OperationType.SELECT],
                        rls_predicate="department = :department",
                        max_affected_rows=0,
                    ),
                    "invoices": TablePolicy(
                        operations=[OperationType.SELECT],
                        rls_predicate="department = :department",
                        max_affected_rows=0,
                    ),
                    "employees": TablePolicy(
                        operations=[OperationType.SELECT],
                        denied_columns=["ssn", "salary"],
                        masked_columns={"email": MaskStrategy.PARTIAL_EMAIL},
                        rls_predicate="department = :department",
                        max_affected_rows=0,
                    ),
                },
            ),
            "analyst_writer": RolePolicy(
                name="analyst_writer",
                description="Business team member who can query and safely update scoped records.",
                allow_writes=True,
                max_read_rows=500,
                max_write_rows=25,
                tier_2_row_threshold=10,
                tables={
                    "departments": TablePolicy(
                        operations=[OperationType.SELECT], max_affected_rows=0
                    ),
                    "customers": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                        ],
                        masked_columns={"email": MaskStrategy.PARTIAL_EMAIL},
                        rls_predicate="department = :department",
                        max_affected_rows=20,
                    ),
                    "orders": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                        ],
                        rls_predicate="department = :department",
                        max_affected_rows=25,
                    ),
                    "invoices": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                            OperationType.DELETE,
                        ],
                        rls_predicate="department = :department",
                        max_affected_rows=20,
                        sensitive=True,
                    ),
                    "employees": TablePolicy(
                        operations=[OperationType.SELECT],
                        denied_columns=["ssn", "salary"],
                        masked_columns={"email": MaskStrategy.PARTIAL_EMAIL},
                        rls_predicate="department = :department",
                        max_affected_rows=0,
                    ),
                },
            ),
            "data_admin": RolePolicy(
                name="data_admin",
                description="Cross-department administrator with elevated write capacity (still AST-guarded).",
                allow_writes=True,
                max_read_rows=2000,
                max_write_rows=100,
                tier_2_row_threshold=25,
                tables={
                    "departments": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                        ],
                        max_affected_rows=25,
                    ),
                    "customers": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                            OperationType.DELETE,
                        ],
                        max_affected_rows=100,
                    ),
                    "orders": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                            OperationType.DELETE,
                        ],
                        max_affected_rows=100,
                    ),
                    "invoices": TablePolicy(
                        operations=[
                            OperationType.SELECT,
                            OperationType.INSERT,
                            OperationType.UPDATE,
                            OperationType.DELETE,
                        ],
                        max_affected_rows=100,
                        sensitive=True,
                    ),
                    "employees": TablePolicy(
                        operations=[OperationType.SELECT, OperationType.UPDATE],
                        masked_columns={"ssn": MaskStrategy.LAST4},
                        max_affected_rows=25,
                        sensitive=True,
                    ),
                },
            ),
        },
    )
