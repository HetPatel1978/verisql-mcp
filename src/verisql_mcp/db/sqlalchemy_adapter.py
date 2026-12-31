"""SQLAlchemy async database adapter supporting SQLite, PostgreSQL, and MySQL."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from verisql_mcp.db.adapter import (
    AsyncDatabaseAdapter,
    AsyncDatabaseSession,
    ColumnInfo,
    ForeignKeyInfo,
    TableSchema,
)
from verisql_mcp.models import ExplainSummary, QueryResult, SqlDialect

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def quote_ident(name: str, dialect: SqlDialect) -> str:
    """Strictly validate and quote a SQL identifier across SQLite, PostgreSQL, and MySQL."""
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    if dialect == SqlDialect.MYSQL:
        return f"`{name}`"
    return f'"{name}"'


class _SQLAlchemySession(AsyncDatabaseSession):
    def __init__(self, conn: AsyncConnection) -> None:
        self._conn = conn

    async def execute_query(
        self, sql: str, params: dict[str, Any] | None = None, max_rows: int = 1000
    ) -> QueryResult:
        started = time.perf_counter()
        if params is None:
            result = await self._conn.exec_driver_sql(sql)
        else:
            result = await self._conn.execute(text(sql), params)
        columns = list(result.keys())
        fetched = result.fetchmany(max_rows + 1)
        truncated = len(fetched) > max_rows
        rows_raw = fetched[:max_rows]
        rows = [dict(zip(columns, row, strict=False)) for row in rows_raw]
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return QueryResult(
            columns=columns,
            rows=rows,
            row_count=len(rows),
            truncated=truncated,
            execution_ms=round(elapsed_ms, 2),
        )

    async def execute_mutation(self, sql: str, params: dict[str, Any] | None = None) -> int:
        if params is None:
            result = await self._conn.exec_driver_sql(sql)
        else:
            result = await self._conn.execute(text(sql), params)
        return int(result.rowcount if result.rowcount is not None and result.rowcount >= 0 else 0)


def _postgres_plan_has_cartesian(plan_node: Any) -> bool:
    """Recursively inspect Postgres JSON EXPLAIN tree for true unconstrained Nested Loop Cartesian joins."""
    if not isinstance(plan_node, dict):
        return False
    node_type = str(plan_node.get("Node Type") or "")
    children = plan_node.get("Plans") or []
    if node_type == "Nested Loop" and len(children) >= 2:
        has_join_filter = bool(plan_node.get("Join Filter"))
        inner = children[1]
        if not has_join_filter and not _postgres_subtree_has_predicate(inner):
            return True
    return any(_postgres_plan_has_cartesian(c) for c in children)


def _postgres_subtree_has_predicate(node: Any) -> bool:
    if not isinstance(node, dict):
        return False
    if any(
        node.get(k)
        for k in ("Index Cond", "Recheck Cond", "Hash Cond", "Filter", "One-Time Filter")
    ):
        return True
    return any(_postgres_subtree_has_predicate(c) for c in (node.get("Plans") or []))


def _mysql_plan_has_full_scan(obj: Any) -> bool:
    if isinstance(obj, dict):
        if obj.get("access_type") == "ALL":
            return True
        return any(_mysql_plan_has_full_scan(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_mysql_plan_has_full_scan(item) for item in obj)
    return False


class SQLAlchemyDatabaseAdapter(AsyncDatabaseAdapter):
    """Dual-pool SQLAlchemy async adapter with engine-level read-only & transaction isolation."""

    def __init__(
        self,
        *,
        dialect: SqlDialect,
        read_url: str,
        write_url: str | None = None,
    ) -> None:
        self.dialect = dialect
        self._read_url = read_url
        self._write_url = write_url
        self._read_engine: AsyncEngine = self._make_engine(read_url, is_write=False)
        self._write_engine: AsyncEngine | None = (
            self._make_engine(write_url, is_write=True) if write_url else None
        )

    def _make_engine(self, url: str, *, is_write: bool) -> AsyncEngine:
        kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if not url.startswith("sqlite"):
            kwargs["pool_size"] = 5
            kwargs["max_overflow"] = 10
        engine = create_async_engine(url, **kwargs)

        # SQLite write engine: disable implicit transactions and emit explicit BEGIN IMMEDIATE
        # so write locks are acquired BEFORE optimistic concurrency SELECTs (eliminates TOCTOU!).
        if self.dialect == SqlDialect.SQLITE and is_write:
            sync_engine = engine.sync_engine

            @event.listens_for(sync_engine, "connect")
            def _on_sqlite_connect(dbapi_conn: Any, _conn_record: Any) -> None:
                dbapi_conn.isolation_level = None
                cur = dbapi_conn.cursor()
                try:
                    cur.execute("PRAGMA journal_mode = WAL")
                    cur.execute("PRAGMA foreign_keys = ON")
                    cur.execute("PRAGMA busy_timeout = 10000")
                finally:
                    cur.close()

            @event.listens_for(sync_engine, "begin")
            def _on_sqlite_begin(conn: Connection) -> None:
                conn.exec_driver_sql("BEGIN IMMEDIATE")

        return engine

    @asynccontextmanager
    async def _read_only_connection(self, timeout_ms: int) -> AsyncIterator[AsyncConnection]:
        """Open a read-only transaction with dialect-correct ordering (MySQL requires SET before BEGIN)."""
        async with self._read_engine.connect() as conn:
            if self.dialect == SqlDialect.MYSQL:
                # MySQL forbids SET TRANSACTION after transaction start (Error 1568)
                await conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            async with conn.begin():
                if self.dialect == SqlDialect.SQLITE:
                    await conn.exec_driver_sql("PRAGMA query_only = ON")
                    await conn.exec_driver_sql(f"PRAGMA busy_timeout = {int(timeout_ms)}")
                elif self.dialect == SqlDialect.POSTGRES:
                    await conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                    await conn.exec_driver_sql(f"SET LOCAL statement_timeout = {int(timeout_ms)}")
                yield conn

    async def execute_read(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
        *,
        max_rows: int = 200,
        timeout_ms: int = 10_000,
    ) -> QueryResult:
        started = time.perf_counter()
        safe_max = max(1, int(max_rows))
        # Push down LIMIT to the DB engine so large tables never OOM the Python process
        wrapped_sql = f"SELECT * FROM ({sql}) AS _verisql_q LIMIT {safe_max + 1}"  # noqa: S608  # nosec B608

        async def _run() -> QueryResult:
            async with self._read_only_connection(timeout_ms) as conn:
                if params is None:
                    result = await conn.exec_driver_sql(wrapped_sql)
                else:
                    result = await conn.execute(text(wrapped_sql), params)
                columns = list(result.keys())
                fetched = result.fetchmany(safe_max + 1)
                truncated = len(fetched) > safe_max
                rows = [dict(zip(columns, row, strict=False)) for row in fetched[:safe_max]]
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return QueryResult(
                    columns=columns,
                    rows=rows,
                    row_count=len(rows),
                    truncated=truncated,
                    execution_ms=round(elapsed_ms, 2),
                )

        return await asyncio.wait_for(_run(), timeout=max(timeout_ms / 1000.0, 1.0))

    async def explain_read(
        self,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> ExplainSummary:
        async def _run() -> ExplainSummary:
            async with self._read_only_connection(5_000) as conn:
                if self.dialect == SqlDialect.SQLITE:
                    explain_sql = f"EXPLAIN QUERY PLAN {sql}"
                    res = (
                        await conn.exec_driver_sql(explain_sql)
                        if params is None
                        else await conn.execute(text(explain_sql), params)
                    )
                    lines = [" | ".join(str(x) for x in row) for row in res.fetchall()]
                    full_scans = [
                        line
                        for line in lines
                        if "SCAN " in line.upper()
                        and "USING INDEX" not in line.upper()
                        and "USING COVERING INDEX" not in line.upper()
                    ]
                    return ExplainSummary(
                        raw_plan=lines,
                        estimated_cost=float(len(full_scans) * 100.0),
                        has_full_scan=bool(full_scans),
                        has_cartesian_join=False,
                    )
                if self.dialect == SqlDialect.POSTGRES:
                    explain_sql = f"EXPLAIN (FORMAT JSON) {sql}"
                    res = (
                        await conn.exec_driver_sql(explain_sql)
                        if params is None
                        else await conn.execute(text(explain_sql), params)
                    )
                    raw_val = res.scalar()
                    plan_obj = json.loads(raw_val) if isinstance(raw_val, str) else raw_val
                    top = plan_obj[0]["Plan"] if isinstance(plan_obj, list) and plan_obj else {}
                    total_cost = float(top.get("Total Cost", 0.0))
                    plan_rows = int(top.get("Plan Rows", 0))
                    plan_text = json.dumps(plan_obj)
                    return ExplainSummary(
                        raw_plan=[plan_text],
                        estimated_cost=total_cost,
                        estimated_rows=plan_rows,
                        has_full_scan="Seq Scan" in plan_text,
                        has_cartesian_join=_postgres_plan_has_cartesian(top),
                    )
                # MySQL
                explain_sql = f"EXPLAIN FORMAT=JSON {sql}"
                res = (
                    await conn.exec_driver_sql(explain_sql)
                    if params is None
                    else await conn.execute(text(explain_sql), params)
                )
                raw_val = res.scalar()
                plan_text = str(raw_val or "")
                estimated_cost: float | None = None
                has_full_scan = False
                try:
                    parsed = json.loads(plan_text)
                    cost_str = parsed.get("query_block", {}).get("cost_info", {}).get("query_cost")
                    if cost_str is not None:
                        estimated_cost = float(cost_str)
                    has_full_scan = _mysql_plan_has_full_scan(parsed)
                except (ValueError, TypeError, AttributeError):
                    pass
                return ExplainSummary(
                    raw_plan=[plan_text],
                    estimated_cost=estimated_cost,
                    has_full_scan=has_full_scan,
                    has_cartesian_join=False,
                )

        return await asyncio.wait_for(_run(), timeout=5.0)

    @asynccontextmanager
    async def write_transaction(
        self, *, rollback_only: bool = False, timeout_ms: int = 10_000
    ) -> AsyncIterator[AsyncDatabaseSession]:
        if self._write_engine is None:
            raise RuntimeError("Write database pool is not configured on this server.")
        async with asyncio.timeout(max(timeout_ms / 1000.0, 2.0)):
            async with self._write_engine.connect() as conn:
                tx = await conn.begin()
                try:
                    if self.dialect == SqlDialect.SQLITE:
                        await conn.exec_driver_sql("PRAGMA query_only = OFF")
                        await conn.exec_driver_sql("PRAGMA foreign_keys = ON")
                        await conn.exec_driver_sql(f"PRAGMA busy_timeout = {int(timeout_ms)}")
                    elif self.dialect == SqlDialect.POSTGRES:
                        await conn.exec_driver_sql(
                            f"SET LOCAL statement_timeout = {int(timeout_ms)}"
                        )
                        await conn.exec_driver_sql(
                            f"SET LOCAL lock_timeout = {min(int(timeout_ms), 5000)}"
                        )
                    elif self.dialect == SqlDialect.MYSQL:
                        lock_sec = max(1, min(int(timeout_ms // 1000), 10))
                        await conn.exec_driver_sql(f"SET innodb_lock_wait_timeout = {lock_sec}")

                    session = _SQLAlchemySession(conn)
                    yield session

                    if rollback_only:
                        await tx.rollback()
                    else:
                        await tx.commit()
                except BaseException:
                    if tx.is_active:
                        await tx.rollback()
                    raise

    async def introspect_schema(self) -> list[TableSchema]:
        def _sync_inspect(sync_conn: Connection) -> list[TableSchema]:
            insp = inspect(sync_conn)
            schemas: list[TableSchema] = []
            for table_name in sorted(insp.get_table_names()):
                if table_name.startswith("_verisql_") or table_name.startswith("sqlite_"):
                    continue
                pk_constraint = insp.get_pk_constraint(table_name) or {}
                pk_cols = list(pk_constraint.get("constrained_columns") or [])
                cols = [
                    ColumnInfo(
                        name=str(c["name"]),
                        data_type=str(c["type"]),
                        nullable=bool(c.get("nullable", True)),
                        primary_key=str(c["name"]) in pk_cols,
                        default=str(c["default"]) if c.get("default") is not None else None,
                    )
                    for c in insp.get_columns(table_name)
                ]
                fks: list[ForeignKeyInfo] = []
                for fk in insp.get_foreign_keys(table_name):
                    ref_table = fk.get("referred_table")
                    src_cols = fk.get("constrained_columns") or []
                    ref_cols = fk.get("referred_columns") or []
                    if ref_table:
                        for sc, rc in zip(src_cols, ref_cols, strict=False):
                            fks.append(
                                ForeignKeyInfo(
                                    source_table=table_name,
                                    source_column=str(sc),
                                    target_table=str(ref_table),
                                    target_column=str(rc),
                                )
                            )
                schemas.append(
                    TableSchema(
                        name=table_name,
                        columns=cols,
                        primary_keys=pk_cols,
                        foreign_keys=fks,
                    )
                )
            return schemas

        async with self._read_engine.connect() as conn:
            return await conn.run_sync(_sync_inspect)

    async def sample_distinct_values(
        self, table: str, column: str, *, limit: int = 25
    ) -> list[Any]:
        q_table = quote_ident(table, self.dialect)
        q_col = quote_ident(column, self.dialect)
        safe_limit = max(1, min(int(limit), 100))
        sql = (
            f"SELECT DISTINCT {q_col} AS val FROM {q_table} "  # noqa: S608  # nosec B608
            f"WHERE {q_col} IS NOT NULL LIMIT {safe_limit}"
        )
        res = await self.execute_read(sql, max_rows=safe_limit, timeout_ms=3_000)
        return [row["val"] for row in res.rows]

    async def close(self) -> None:
        try:
            await self._read_engine.dispose()
        finally:
            if self._write_engine is not None:
                await self._write_engine.dispose()
