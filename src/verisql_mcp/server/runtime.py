"""Core VeriSQL service runtime orchestrating firewall, policy, semantic, mutation, and audit layers."""

from __future__ import annotations

import uuid
from typing import Any

from verisql_mcp.audit.ledger import AuditLedger
from verisql_mcp.config import ServerSettings, load_policy_document
from verisql_mcp.db.adapter import AsyncDatabaseAdapter
from verisql_mcp.db.sqlalchemy_adapter import SQLAlchemyDatabaseAdapter
from verisql_mcp.models import AuditRecord, OperationType, RiskTier, UserIdentity
from verisql_mcp.mutation.engine import (
    ConcurrencyConflictError,
    MutationDeniedError,
    MutationEngine,
    MutationTokenError,
)
from verisql_mcp.security.ast_firewall import SqlAstFirewall, SQLFirewallError
from verisql_mcp.security.auth import AuthError, OAuth2ResourceAuthenticator
from verisql_mcp.security.policy_engine import PolicyEngine, PolicyViolationError
from verisql_mcp.security.prompt_fence import fence_query_results
from verisql_mcp.security.rate_limit import OriginValidator, TokenBucketRateLimiter
from verisql_mcp.semantic.catalog import SemanticCatalog, load_semantic_catalog
from verisql_mcp.semantic.explainer import explain_sql_plain_english, suggest_value_corrections
from verisql_mcp.semantic.linker import HybridGraphSchemaLinker
from verisql_mcp.semantic.profiler import SchemaProfiler


class CostGuardError(ValueError):
    """Raised when EXPLAIN detects an unsafe Cartesian join or excessive query cost."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class VeriSQLRuntime:
    """Dependency container & high-level service facade for VeriSQL MCP."""

    def __init__(
        self,
        settings: ServerSettings,
        *,
        adapter: AsyncDatabaseAdapter | None = None,
        audit_ledger: AuditLedger | None = None,
        catalog: SemanticCatalog | None = None,
    ) -> None:
        self.settings = settings
        self.policy_doc = load_policy_document(settings.policy_file)
        self.catalog = catalog or load_semantic_catalog(settings.semantic_layer_file)

        write_url: str | None = None
        try:
            write_url = settings.effective_write_url()
        except ValueError:
            write_url = None

        self.adapter: AsyncDatabaseAdapter = adapter or SQLAlchemyDatabaseAdapter(
            dialect=settings.dialect,
            read_url=settings.read_database_url,
            write_url=write_url,
        )
        self.firewall = SqlAstFirewall(settings.dialect)
        self.policy_engine = PolicyEngine(self.policy_doc, settings.dialect)
        self.profiler = SchemaProfiler(self.adapter, self.catalog, policy_doc=self.policy_doc)
        self.linker = HybridGraphSchemaLinker(self.catalog, self.policy_engine)
        self.audit_ledger = audit_ledger or AuditLedger(settings.audit_database_url)
        self.mutation_engine = MutationEngine(
            settings=settings,
            adapter=self.adapter,
            firewall=self.firewall,
            policy_engine=self.policy_engine,
            audit_ledger=self.audit_ledger,
        )
        self.authenticator = OAuth2ResourceAuthenticator(settings)
        self.rate_limiter = TokenBucketRateLimiter(settings.rate_limit_requests_per_minute)
        self.ip_rate_limiter = TokenBucketRateLimiter(
            max(settings.rate_limit_requests_per_minute * 2, 60)
        )
        self.origin_validator = OriginValidator(settings.allowed_origins)

    async def initialize(self) -> None:
        await self.audit_ledger.initialize()

    async def close(self) -> None:
        try:
            await self.adapter.close()
        finally:
            await self.audit_ledger.close()

    async def check_readiness(self) -> bool:
        """Verify live read DB pool and audit ledger connectivity for /readyz."""
        await self.audit_ledger.initialize()
        await self.adapter.execute_read("SELECT 1 AS ok", max_rows=1, timeout_ms=2_000)
        return True

    def _require_write_scope(self, identity: UserIdentity) -> None:
        if self.settings.auth_mode == "oauth2" and "verisql:write" not in identity.scopes:
            raise AuthError(
                "INSUFFICIENT_SCOPE",
                "Write operations require the 'verisql:write' OAuth scope.",
                403,
            )

    async def get_filtered_glossary(self, identity: UserIdentity) -> dict[str, Any]:
        """Return RBAC-filtered SemanticCatalog (never leaks unauthorized tables or denied columns)."""
        profile = await self.profiler.get_profile()
        authorized_tables: dict[str, Any] = {}
        for tname in sorted(profile.tables.keys()):
            acc = self.policy_engine.effective_table_access(identity, tname)
            if acc is None:
                continue
            t_sem = self.catalog.tables.get(tname)
            if t_sem is None:
                continue
            safe_cols = {
                cname: csem.model_dump()
                for cname, csem in t_sem.columns.items()
                if cname not in acc.denied_columns
                and (acc.allowed_columns is None or cname in acc.allowed_columns)
            }
            authorized_tables[tname] = {
                "description": t_sem.description,
                "synonyms": t_sem.synonyms,
                "owner_team": t_sem.owner_team,
                "business_rules": t_sem.business_rules,
                "columns": safe_cols,
            }

        auth_set = set(authorized_tables.keys())
        safe_joins = [
            vj.model_dump()
            for vj in self.catalog.verified_joins
            if vj.left_table.lower() in auth_set and vj.right_table.lower() in auth_set
        ]
        safe_metrics = [
            m.model_dump()
            for m in self.catalog.metrics
            if all(bt.lower() in auth_set for bt in m.base_tables)
        ]
        return {
            "version": self.catalog.version,
            "organization": self.catalog.organization,
            "tables": authorized_tables,
            "verified_joins": safe_joins,
            "metrics": safe_metrics,
            "glossary_notes": self.catalog.glossary_notes,
        }

    async def discover_schema(
        self,
        question: str,
        identity: UserIdentity,
        *,
        max_tables: int = 6,
    ) -> dict[str, Any]:
        profile = await self.profiler.get_profile()
        linked = self.linker.link(question, profile, identity, max_tables=max(1, int(max_tables)))
        return linked.model_dump()

    async def list_business_metrics(self, identity: UserIdentity) -> dict[str, Any]:
        profile = await self.profiler.get_profile()
        authorized = {
            t
            for t in profile.tables
            if self.policy_engine.effective_table_access(identity, t) is not None
        }
        visible_metrics = [
            m.model_dump()
            for m in self.catalog.metrics
            if all(bt.lower() in authorized for bt in m.base_tables)
        ]
        return {
            "organization": self.catalog.organization,
            "metrics": visible_metrics,
            "glossary_notes": self.catalog.glossary_notes,
        }

    async def explain_and_validate_sql(
        self,
        sql: str,
        identity: UserIdentity,
    ) -> dict[str, Any]:
        profile = await self.profiler.get_profile()
        inspection = self.firewall.inspect(sql)
        decision = self.policy_engine.authorize_and_rewrite(inspection, identity, profile.tables)
        plain = explain_sql_plain_english(
            decision.rewritten_ast, inspection.operation, decision.applied_rls_filters
        )
        explain_data: dict[str, Any] | None = None
        if inspection.operation == OperationType.SELECT:
            summary = await self.adapter.explain_read(decision.rewritten_sql)
            explain_data = summary.model_dump()

        return {
            "valid": True,
            "operation": inspection.operation.value,
            "referenced_tables": list(inspection.referenced_tables),
            "plain_english": plain,
            "rewritten_sql": decision.rewritten_sql,
            "ast_sha256": decision.ast_sha256,
            "applied_rls_filters": decision.applied_rls_filters,
            "masked_columns": {
                t: {c: s.value for c, s in m.items()}
                for t, m in decision.masked_columns_by_table.items()
            },
            "explain": explain_data,
        }

    async def query_data(
        self,
        sql: str,
        identity: UserIdentity,
        *,
        natural_language_intent: str = "",
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        profile = await self.profiler.get_profile()
        try:
            inspection = self.firewall.inspect(sql, allowed_operations={OperationType.SELECT})
            decision = self.policy_engine.authorize_and_rewrite(
                inspection, identity, profile.tables
            )

            # Cost & Cartesian-join guard (AST Cartesian detection + EXPLAIN cost)
            if inspection.has_cartesian_join:
                raise CostGuardError(
                    "CARTESIAN_JOIN_BLOCKED",
                    "Query contains an unconstrained CROSS/Cartesian JOIN; add an explicit ON/USING join condition.",
                )
            explain = await self.adapter.explain_read(decision.rewritten_sql)
            if explain.has_cartesian_join:
                raise CostGuardError(
                    "CARTESIAN_JOIN_BLOCKED",
                    "Query plan indicates an unconstrained Cartesian join across tables; add an explicit JOIN condition.",
                )
            if (
                explain.estimated_cost is not None
                and explain.estimated_cost > self.settings.max_explain_cost
            ):
                raise CostGuardError(
                    "COST_LIMIT_EXCEEDED",
                    f"Estimated query cost ({explain.estimated_cost:.1f}) exceeds limit ({self.settings.max_explain_cost:.1f}).",
                )

            requested = (
                max(1, int(max_rows))
                if max_rows is not None
                else self.settings.default_max_read_rows
            )
            effective_limit = min(requested, decision.max_read_rows)

            result = await self.adapter.execute_read(
                decision.rewritten_sql,
                max_rows=effective_limit,
                timeout_ms=self.settings.statement_timeout_ms,
            )
            masked_rows = self.policy_engine.mask_rows(
                result.rows,
                decision.masked_columns_by_table,
                output_column_masks=decision.output_column_masks,
            )
            fenced = fence_query_results(masked_rows)
            plain = explain_sql_plain_english(
                decision.rewritten_ast, inspection.operation, decision.applied_rls_filters
            )

            # Execution-guided verification on pre-RLS AST (never leaks RLS/denied columns!)
            zero_row_hints: list[dict[str, Any]] = []
            if result.row_count == 0:
                zero_row_hints = suggest_value_corrections(
                    inspection.ast,
                    profile,
                    inspection.referenced_tables,
                    denied_columns_by_table=decision.denied_columns_by_table,
                )

            audit_entry = await self.audit_ledger.append(
                AuditRecord(
                    audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                    actor_subject=identity.subject,
                    actor_roles=list(decision.effective_roles),
                    action="query_data",
                    operation=OperationType.SELECT.value,
                    target_tables=list(inspection.referenced_tables),
                    natural_language_intent=natural_language_intent,
                    canonical_sql=decision.rewritten_sql,
                    ast_sha256=decision.ast_sha256,
                    risk_score=0,
                    risk_tier=RiskTier.TIER_0_READ.value,
                    affected_rows=result.row_count,
                    status="success",
                )
            )

            return {
                "audit_id": audit_entry.audit_id,
                "plain_english": plain,
                "executed_sql": decision.rewritten_sql,
                "applied_rls_filters": decision.applied_rls_filters,
                "columns": result.columns,
                "row_count": result.row_count,
                "truncated": result.truncated,
                "execution_ms": result.execution_ms,
                "data_trust_level": fenced.data_trust_level,
                "security_notice": fenced.security_notice,
                "injection_warnings": fenced.injection_warnings,
                "rows": fenced.rows,
                "zero_row_value_suggestions": zero_row_hints,
            }
        except (SQLFirewallError, PolicyViolationError, CostGuardError) as exc:
            await self.audit_ledger.append(
                AuditRecord(
                    audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                    actor_subject=identity.subject,
                    actor_roles=list(identity.roles),
                    action="query_data",
                    operation=OperationType.SELECT.value,
                    target_tables=[],
                    natural_language_intent=natural_language_intent,
                    canonical_sql=sql[:1000],
                    ast_sha256="",
                    risk_score=50,
                    risk_tier=RiskTier.TIER_3_DENIED.value,
                    affected_rows=0,
                    status=f"blocked:{exc.code}",
                    error_message=exc.message,
                )
            )
            raise
        except Exception as exc:
            await self.audit_ledger.append(
                AuditRecord(
                    audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                    actor_subject=identity.subject,
                    actor_roles=list(identity.roles),
                    action="query_data",
                    operation=OperationType.SELECT.value,
                    target_tables=[],
                    natural_language_intent=natural_language_intent,
                    canonical_sql=sql[:1000],
                    ast_sha256="",
                    risk_score=10,
                    risk_tier=RiskTier.TIER_0_READ.value,
                    affected_rows=0,
                    status=f"error:{type(exc).__name__}",
                    error_message="Query execution failed.",
                )
            )
            raise

    async def propose_mutation(
        self,
        sql: str,
        identity: UserIdentity,
        *,
        natural_language_intent: str = "",
    ) -> dict[str, Any]:
        self._require_write_scope(identity)
        profile = await self.profiler.get_profile()
        try:
            proposal = await self.mutation_engine.propose(
                sql=sql,
                identity=identity,
                schema_map=profile.tables,
                natural_language_intent=natural_language_intent,
            )
        except (SQLFirewallError, PolicyViolationError, MutationDeniedError) as exc:
            if not (isinstance(exc, MutationDeniedError) and exc.code == "BLAST_RADIUS_EXCEEDED"):
                await self.audit_ledger.append(
                    AuditRecord(
                        audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                        actor_subject=identity.subject,
                        actor_roles=list(identity.roles),
                        action="propose_mutation",
                        operation="write",
                        target_tables=[],
                        natural_language_intent=natural_language_intent,
                        canonical_sql=sql[:1000],
                        ast_sha256="",
                        risk_score=60,
                        risk_tier=RiskTier.TIER_3_DENIED.value,
                        affected_rows=0,
                        status=f"blocked:{exc.code}",
                        error_message=exc.message,
                    )
                )
            raise

        return {
            "status": "awaiting_human_approval",
            "proposal_id": proposal.proposal_id,
            "approval_token": proposal.approval_token,
            "expires_at": proposal.expires_at.isoformat(),
            "operation": proposal.operation.value,
            "target_table": proposal.target_table,
            "plain_english": proposal.plain_english,
            "canonical_sql": proposal.canonical_sql,
            "affected_row_count": proposal.affected_row_count,
            "risk_score": proposal.risk_score,
            "risk_tier": proposal.risk_tier.value,
            "risk_reasons": proposal.risk_reasons,
            "requires_external_approval": proposal.requires_external_approval,
            "preview_diffs": [d.model_dump() for d in proposal.preview_diffs],
            "next_step": (
                "Present the plain_english summary and preview_diffs clearly to the user. "
                "Only after the user explicitly approves, call commit_mutation with this "
                "proposal_id and approval_token."
            ),
        }

    async def commit_mutation(
        self,
        proposal_id: str,
        approval_token: str,
        identity: UserIdentity,
        *,
        approval_reference: str | None = None,
    ) -> dict[str, Any]:
        self._require_write_scope(identity)
        try:
            return await self.mutation_engine.commit(
                proposal_id=proposal_id,
                approval_token=approval_token,
                identity=identity,
                approval_reference=approval_reference,
            )
        except (MutationTokenError, MutationDeniedError, ConcurrencyConflictError) as exc:
            if not (
                isinstance(exc, MutationDeniedError) and exc.code == "EXTERNAL_APPROVAL_DENIED"
            ):
                await self.audit_ledger.append(
                    AuditRecord(
                        audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                        actor_subject=identity.subject,
                        actor_roles=list(identity.roles),
                        action="commit_mutation",
                        operation="write",
                        target_tables=[],
                        natural_language_intent=f"commit {proposal_id}",
                        canonical_sql="",
                        ast_sha256="",
                        risk_score=60,
                        risk_tier=RiskTier.TIER_3_DENIED.value,
                        affected_rows=0,
                        status=f"blocked:{exc.code}",
                        error_message=exc.message,
                    )
                )
            raise

    async def rollback_mutation(
        self,
        rollback_id: str,
        identity: UserIdentity,
        *,
        reason: str = "",
    ) -> dict[str, Any]:
        self._require_write_scope(identity)
        profile = await self.profiler.get_profile()
        try:
            return await self.mutation_engine.rollback(
                rollback_id=rollback_id,
                identity=identity,
                schema_map=profile.tables,
                reason=reason,
            )
        except (MutationTokenError, MutationDeniedError, ConcurrencyConflictError) as exc:
            await self.audit_ledger.append(
                AuditRecord(
                    audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                    actor_subject=identity.subject,
                    actor_roles=list(identity.roles),
                    action="rollback_mutation",
                    operation="undo",
                    target_tables=[],
                    natural_language_intent=reason or f"rollback {rollback_id}",
                    canonical_sql="",
                    ast_sha256="",
                    risk_score=50,
                    risk_tier=RiskTier.TIER_3_DENIED.value,
                    affected_rows=0,
                    status=f"blocked:{exc.code}",
                    rollback_id=rollback_id,
                    error_message=exc.message,
                )
            )
            raise

    async def view_my_audit_history(
        self, identity: UserIdentity, *, limit: int = 20
    ) -> dict[str, Any]:
        entries = await self.audit_ledger.list_actor_history(identity.subject, limit=limit)
        return {
            "actor_subject": identity.subject,
            "entry_count": len(entries),
            "history": entries,
        }
