"""Abstract async database adapter interface with strict read/write separation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import AbstractAsyncContextManager
from typing import Any

from pydantic import BaseModel, Field

from verisql_mcp.models import ExplainSummary, QueryResult, SqlDialect


class ColumnInfo(BaseModel):
    name: str
    data_type: str
    nullable: bool = True
    primary_key: bool = False
    default: str | None = None


class ForeignKeyInfo(BaseModel):
    source_table: str
    source_column: str
    target_table: str
    target_column: str


class TableSchema(BaseModel):
    name: str
    columns: list[ColumnInfo] = Field(default_factory=list)
    primary_keys: list[str] = Field(default_factory=list)
    foreign_keys: list[ForeignKeyInfo] = Field(default_factory=list)
    row_count_estimate: int | None = None


class AsyncDatabaseSession(ABC):
    """Transactional session bound to a single DB connection (for dry-run or atomic commit)."""

    @abstractmethod
    async def execute_query(
        self, sql: str, params: dict[str, Any] | None = None, max_rows: int = 1000
    ) -> QueryResult:
        """Execute a SELECT inside this transaction."""

    @abstractmethod
    async def execute_mutation(self, sql: str, params: dict[str, Any] | None = None) -> int:
        """Execute an INSERT/UPDATE/DELETE inside this transaction and return rowcount."""


class AsyncDatabaseAdapter(ABC):
    """Pluggable database adapter supporting strict read-only and guarded write pools."""

    dialect: SqlDialect

    @abstractmethod
    async def execute_read(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
        *,
        max_rows: int = 200,
        timeout_ms: int = 10_000,
    ) -> QueryResult:
        """Execute a read-only SELECT query on the read-only pool."""

    @abstractmethod
    async def explain_read(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> ExplainSummary:
        """Run EXPLAIN on a SELECT query for cost and Cartesian-join analysis."""

    @abstractmethod
    def write_transaction(
        self, *, rollback_only: bool = False, timeout_ms: int = 10_000
    ) -> AbstractAsyncContextManager[AsyncDatabaseSession]:
        """Open a write transaction; always rolls back if rollback_only=True or on error."""

    @abstractmethod
    async def introspect_schema(self) -> list[TableSchema]:
        """Inspect tables, columns, primary keys, and foreign keys."""

    @abstractmethod
    async def sample_distinct_values(
        self, table: str, column: str, *, limit: int = 25
    ) -> list[Any]:
        """Safely sample distinct low-cardinality values for enum grounding."""

    @abstractmethod
    async def close(self) -> None:
        """Dispose all database pools cleanly."""
