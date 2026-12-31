"""Schema introspector & RLS-safe low-cardinality value profiler with TTL caching & lock."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import structlog

from verisql_mcp.db.adapter import AsyncDatabaseAdapter, ForeignKeyInfo, TableSchema
from verisql_mcp.models import PolicyDocument
from verisql_mcp.semantic.catalog import SemanticCatalog

logger = structlog.get_logger(__name__)

_LIKELY_ENUM_COLUMN_HINTS = (
    "status",
    "state",
    "segment",
    "type",
    "tier",
    "region",
    "currency",
    "category",
    "country",
)


@dataclass
class ProfiledSchema:
    """Cached database schema with FK adjacency graph and safe low-cardinality enum values."""

    tables: dict[str, TableSchema]
    fk_edges: list[ForeignKeyInfo]
    adjacency: dict[str, set[str]] = field(default_factory=dict)
    enum_values: dict[str, dict[str, list[Any]]] = field(default_factory=dict)
    profiled_at: float = field(default_factory=time.monotonic)


class SchemaProfiler:
    """
    Introspects database metadata and safely caches non-PII low-cardinality enum columns.
    Never globally samples live rows from RLS-protected tables (uses static semantic catalog
    allowed_values instead to prevent cross-tenant/cross-department data leakage).
    """

    def __init__(
        self,
        adapter: AsyncDatabaseAdapter,
        catalog: SemanticCatalog,
        *,
        policy_doc: PolicyDocument | None = None,
        cache_ttl_seconds: int = 300,
    ) -> None:
        self.adapter = adapter
        self.catalog = catalog
        self.policy_doc = policy_doc
        self.cache_ttl_seconds = cache_ttl_seconds
        self._cached: ProfiledSchema | None = None
        self._lock = asyncio.Lock()

    def _rls_protected_tables(self) -> set[str]:
        if self.policy_doc is None:
            return set()
        protected: set[str] = set()
        for role in self.policy_doc.roles.values():
            for tname, tp in role.tables.items():
                if tp.rls_predicate:
                    protected.add(tname.lower())
        return protected

    async def get_profile(self, *, force_refresh: bool = False) -> ProfiledSchema:
        now = time.monotonic()
        if (
            not force_refresh
            and self._cached is not None
            and (now - self._cached.profiled_at) < self.cache_ttl_seconds
        ):
            return self._cached

        async with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._cached is not None
                and (now - self._cached.profiled_at) < self.cache_ttl_seconds
            ):
                return self._cached

            raw_tables = await self.adapter.introspect_schema()
            table_map: dict[str, TableSchema] = {t.name.lower(): t for t in raw_tables}
            fk_edges: list[ForeignKeyInfo] = []
            adjacency: dict[str, set[str]] = {t: set() for t in table_map}

            for tschema in table_map.values():
                for fk in tschema.foreign_keys:
                    fk_edges.append(fk)
                    src = fk.source_table.lower()
                    dst = fk.target_table.lower()
                    adjacency.setdefault(src, set()).add(dst)
                    adjacency.setdefault(dst, set()).add(src)

            for vj in self.catalog.verified_joins:
                lt = vj.left_table.lower()
                rt = vj.right_table.lower()
                if lt in table_map and rt in table_map:
                    adjacency.setdefault(lt, set()).add(rt)
                    adjacency.setdefault(rt, set()).add(lt)

            rls_tables = self._rls_protected_tables()
            enum_values: dict[str, dict[str, list[Any]]] = {}
            for tname, tschema in table_map.items():
                t_sem = self.catalog.tables.get(tname)
                t_enums: dict[str, list[Any]] = {}
                for col in tschema.columns:
                    cname = col.name.lower()
                    c_sem = t_sem.columns.get(cname) if t_sem else None
                    if c_sem and c_sem.pii:
                        continue
                    if any(
                        secret in cname
                        for secret in ("ssn", "password", "secret", "token", "salary", "email")
                    ):
                        continue
                    if c_sem and c_sem.allowed_values:
                        t_enums[cname] = list(c_sem.allowed_values)
                        continue
                    # Never globally sample live DB rows from RLS-protected tables!
                    if tname in rls_tables:
                        continue
                    if any(hint in cname for hint in _LIKELY_ENUM_COLUMN_HINTS):
                        try:
                            # Fetch 21 rows so we can genuinely distinguish <= 20 cardinality
                            vals = await self.adapter.sample_distinct_values(
                                tschema.name, col.name, limit=21
                            )
                            if 0 < len(vals) <= 20 and all(len(str(v)) <= 128 for v in vals):
                                t_enums[cname] = vals
                        except Exception as exc:
                            logger.debug(
                                "enum_sampling_skipped",
                                table=tname,
                                column=col.name,
                                reason=str(exc),
                            )
                if t_enums:
                    enum_values[tname] = t_enums

            self._cached = ProfiledSchema(
                tables=table_map,
                fk_edges=fk_edges,
                adjacency=adjacency,
                enum_values=enum_values,
                profiled_at=time.monotonic(),
            )
            return self._cached
