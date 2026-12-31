"""Shared domain models for VeriSQL MCP."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SqlDialect(StrEnum):
    SQLITE = "sqlite"
    POSTGRES = "postgres"
    MYSQL = "mysql"


class OperationType(StrEnum):
    SELECT = "select"
    INSERT = "insert"
    UPDATE = "update"
    DELETE = "delete"


class RiskTier(StrEnum):
    TIER_0_READ = "tier_0_read"
    TIER_1_LOW_WRITE = "tier_1_low_write"
    TIER_2_ELEVATED_WRITE = "tier_2_elevated_write"
    TIER_3_DENIED = "tier_3_denied"


class MaskStrategy(StrEnum):
    DROP = "drop"
    REDACT = "redact"
    HASH = "hash"
    PARTIAL_EMAIL = "partial_email"
    LAST4 = "last4"


class UserIdentity(BaseModel):
    """Verified caller identity extracted from OAuth 2.1 JWT or local dev context."""

    model_config = ConfigDict(frozen=True)

    subject: str = Field(..., min_length=1, description="Unique user ID (JWT sub)")
    email: str | None = None
    roles: tuple[str, ...] = Field(default_factory=tuple)
    department: str | None = None
    tenant_id: str | None = None
    scopes: tuple[str, ...] = Field(default_factory=tuple)
    claims: dict[str, Any] = Field(default_factory=dict)


class TablePolicy(BaseModel):
    """Access rules for a single table within a role policy."""

    model_config = ConfigDict(extra="forbid")

    operations: list[OperationType] = Field(default_factory=lambda: [OperationType.SELECT])
    allowed_columns: list[str] | None = None  # None = all non-denied columns
    denied_columns: list[str] = Field(default_factory=list)
    masked_columns: dict[str, MaskStrategy] = Field(default_factory=dict)
    rls_predicate: str | None = Field(
        default=None,
        description="SQL boolean predicate template using :claim_name, e.g. department = :department",
    )
    max_affected_rows: int = Field(default=50, ge=0, le=10000)
    sensitive: bool = False

    @field_validator("allowed_columns", mode="after")
    @classmethod
    def _lower_allowed(cls, value: list[str] | None) -> list[str] | None:
        return [c.lower() for c in value] if value is not None else None

    @field_validator("denied_columns", mode="after")
    @classmethod
    def _lower_denied(cls, value: list[str]) -> list[str]:
        return [c.lower() for c in value]

    @field_validator("masked_columns", mode="after")
    @classmethod
    def _lower_masked(cls, value: dict[str, MaskStrategy]) -> dict[str, MaskStrategy]:
        return {k.lower(): v for k, v in value.items()}


class RolePolicy(BaseModel):
    """Policy bundle attached to an organizational role."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    allow_writes: bool = False
    max_read_rows: int = Field(default=500, ge=1, le=50000)
    max_write_rows: int = Field(default=25, ge=0, le=5000)
    tier_2_row_threshold: int = Field(default=10, ge=1)
    tables: dict[str, TablePolicy] = Field(default_factory=dict)

    @field_validator("tables", mode="after")
    @classmethod
    def _lower_tables(cls, value: dict[str, TablePolicy]) -> dict[str, TablePolicy]:
        return {k.lower(): v for k, v in value.items()}


class PolicyDocument(BaseModel):
    """Top-level declarative RBAC/ABAC policy file."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    default_role: str = "viewer"
    roles: dict[str, RolePolicy] = Field(default_factory=dict)


class QueryResult(BaseModel):
    """Execution output returned by database adapters."""

    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    truncated: bool = False
    execution_ms: float = 0.0


class ExplainSummary(BaseModel):
    """Normalized query plan summary used by the cost guard."""

    raw_plan: list[str]
    estimated_cost: float | None = None
    estimated_rows: int | None = None
    has_full_scan: bool = False
    has_cartesian_join: bool = False


class RowDiff(BaseModel):
    """Before/after comparison of a single affected database row."""

    primary_key: dict[str, Any]
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    changed_columns: list[str] = Field(default_factory=list)


class MutationProposal(BaseModel):
    """Signed dry-run mutation proposal awaiting human approval."""

    proposal_id: str
    actor_subject: str
    operation: OperationType
    target_table: str
    canonical_sql: str
    ast_sha256: str
    plain_english: str
    affected_row_count: int
    preview_diffs: list[RowDiff] = Field(default_factory=list)
    pre_image_checksum: str
    risk_score: int = Field(ge=0, le=100)
    risk_tier: RiskTier
    risk_reasons: list[str] = Field(default_factory=list)
    requires_external_approval: bool = False
    approval_token: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    natural_language_intent: str = ""
    primary_key_columns: list[str] = Field(default_factory=list)
    pre_image_rows: list[dict[str, Any]] = Field(default_factory=list)
    post_image_rows: list[dict[str, Any]] = Field(default_factory=list)


class AuditRecord(BaseModel):
    """Tamper-evident hash-chained audit entry."""

    seq_id: int | None = None
    audit_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actor_subject: str
    actor_roles: list[str] = Field(default_factory=list)
    action: str
    operation: str
    target_tables: list[str] = Field(default_factory=list)
    natural_language_intent: str = ""
    canonical_sql: str = ""
    ast_sha256: str = ""
    risk_score: int = 0
    risk_tier: str = RiskTier.TIER_0_READ.value
    affected_rows: int = 0
    status: str = "success"
    approval_reference: str | None = None
    rollback_id: str | None = None
    error_message: str | None = None
    prev_hash: str = ""
    entry_hash: str = ""
