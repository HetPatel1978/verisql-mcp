"""Two-Phase Safe Mutation Engine (Dry-Run Diff Sandbox + Atomic Commit + Undo Rollback)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlglot import exp

from verisql_mcp.audit.ledger import AuditLedger, UndoSnapshot
from verisql_mcp.config import ServerSettings
from verisql_mcp.db.adapter import AsyncDatabaseAdapter, AsyncDatabaseSession, TableSchema
from verisql_mcp.db.sqlalchemy_adapter import quote_ident
from verisql_mcp.models import (
    AuditRecord,
    MutationProposal,
    OperationType,
    RiskTier,
    RowDiff,
    SqlDialect,
    UserIdentity,
)
from verisql_mcp.mutation.approval import ExternalApprovalClient
from verisql_mcp.mutation.risk import assess_mutation_risk
from verisql_mcp.mutation.tokens import (
    compute_rows_checksum,
    sign_proposal_token,
    sign_undo_snapshot,
    verify_proposal_token,
    verify_undo_snapshot,
)
from verisql_mcp.security.ast_firewall import SqlAstFirewall, _dialect_to_sqlglot
from verisql_mcp.security.policy_engine import PolicyEngine
from verisql_mcp.security.prompt_fence import fence_query_results
from verisql_mcp.semantic.explainer import explain_sql_plain_english

_WRITE_OPS = {OperationType.INSERT, OperationType.UPDATE, OperationType.DELETE}


class MutationDeniedError(PermissionError):
    """Raised when a mutation is classified TIER_3_DENIED or rejected by policy/approval."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class MutationTokenError(PermissionError):
    """Raised when a proposal ID or HMAC approval token is invalid, expired, or reused."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ConcurrencyConflictError(RuntimeError):
    """Raised when underlying rows changed between dry-run proposal and commit/rollback."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = "CONCURRENCY_CONFLICT"
        self.message = message


class _StoredProposal:
    __slots__ = (
        "actor_department",
        "actor_roles",
        "actor_tenant_id",
        "max_write_rows",
        "physical_table",
        "proposal",
        "status",  # pending | committing | committed
        "table_alias",
        "where_sql",
    )

    def __init__(
        self,
        *,
        proposal: MutationProposal,
        physical_table: str,
        table_alias: str | None,
        where_sql: str | None,
        max_write_rows: int,
        actor_roles: tuple[str, ...],
        actor_department: str | None,
        actor_tenant_id: str | None,
    ) -> None:
        self.proposal = proposal
        self.physical_table = physical_table
        self.table_alias = table_alias
        self.where_sql = where_sql
        self.max_write_rows = max_write_rows
        self.actor_roles = actor_roles
        self.actor_department = actor_department
        self.actor_tenant_id = actor_tenant_id
        self.status = "pending"


class MutationEngine:
    """
    Executes database writes exclusively through a two-phase cryptographic workflow:
      Phase 1 (`propose`): AST firewall -> Policy/RLS rewrite -> Rolled-back dry-run diff -> Signed proposal
      Phase 2 (`commit`):  Verify HMAC + TTL + Identity + RBAC + Concurrency -> Atomic commit -> Signed Undo snapshot
      Undo (`rollback`):   Verify MAC + RBAC + Atomic Claim + Concurrency -> Compensation DML -> Audit receipt
    """

    def __init__(
        self,
        *,
        settings: ServerSettings,
        adapter: AsyncDatabaseAdapter,
        firewall: SqlAstFirewall,
        policy_engine: PolicyEngine,
        audit_ledger: AuditLedger,
        approval_client: ExternalApprovalClient | None = None,
    ) -> None:
        self.settings = settings
        self.adapter = adapter
        self.firewall = firewall
        self.policy_engine = policy_engine
        self.audit_ledger = audit_ledger
        self.approval_client = approval_client or ExternalApprovalClient(
            settings.approval_webhook_url,
            settings.approval_webhook_secret.get_secret_value()
            if settings.approval_webhook_secret
            else None,
            require_webhook=settings.require_external_approval_for_tier_2,
            allow_loopback=(settings.auth_mode == "local_dev"),
        )
        self._sg_dialect = _dialect_to_sqlglot(adapter.dialect)
        self._proposals: dict[str, _StoredProposal] = {}
        self._lock = asyncio.Lock()

    async def get_proposal_summary(
        self, proposal_id: str, identity: UserIdentity
    ) -> dict[str, Any] | None:
        """Read-only summary used by MCP Elicitation to show human-readable diff details."""
        async with self._lock:
            stored = self._proposals.get(proposal_id)
            if stored is None or stored.proposal.actor_subject != identity.subject:
                return None
            p = stored.proposal
            return {
                "proposal_id": p.proposal_id,
                "operation": p.operation.value,
                "target_table": p.target_table,
                "affected_row_count": p.affected_row_count,
                "risk_tier": p.risk_tier.value,
                "plain_english": p.plain_english,
            }

    async def propose(
        self,
        *,
        sql: str,
        identity: UserIdentity,
        schema_map: dict[str, TableSchema],
        natural_language_intent: str = "",
    ) -> MutationProposal:
        """Phase 1: Simulate mutation inside a rolled-back transaction and mint a signed proposal."""
        inspection = self.firewall.inspect(sql, allowed_operations=_WRITE_OPS)
        decision = self.policy_engine.authorize_and_rewrite(inspection, identity, schema_map)
        target_table = inspection.target_table
        if not target_table or target_table not in schema_map:
            raise MutationDeniedError(
                "UNKNOWN_TARGET_TABLE",
                f"Target table '{target_table}' was not found in introspected schema.",
            )

        table_schema = schema_map[target_table]
        physical_table = table_schema.name  # Preserve exact DB identifier case
        pk_cols = list(table_schema.primary_keys)
        rewritten_ast = decision.rewritten_ast

        # Block PK-mutating UPDATEs (prevents silent rollback breakage & FK drift)
        if (
            inspection.operation == OperationType.UPDATE
            and pk_cols
            and isinstance(rewritten_ast, exp.Update)
        ):
            pk_lower = {c.lower() for c in pk_cols}
            for assign in rewritten_ast.expressions or []:
                if (
                    isinstance(assign, exp.EQ)
                    and isinstance(assign.this, exp.Column)
                    and assign.this.name.lower() in pk_lower
                ):
                    raise MutationDeniedError(
                        "PK_UPDATE_FORBIDDEN",
                        f"Updating primary key column '{assign.this.name}' is forbidden for safe undo integrity.",
                    )

        table_alias: str | None = None
        if (
            isinstance(rewritten_ast, (exp.Update, exp.Delete))
            and isinstance(rewritten_ast.this, exp.Table)
            and rewritten_ast.this.alias
        ):
            table_alias = rewritten_ast.this.alias

        where_node = rewritten_ast.args.get("where")
        where_sql = (
            where_node.this.sql(dialect=self._sg_dialect)
            if isinstance(where_node, exp.Where) and where_node.this is not None
            else None
        )

        # Simulate mutation inside a strictly rolled-back transaction!
        async with self.adapter.write_transaction(
            rollback_only=True, timeout_ms=self.settings.statement_timeout_ms
        ) as session:
            pre_rows: list[dict[str, Any]] = []
            post_rows: list[dict[str, Any]] = []

            if inspection.operation in (OperationType.UPDATE, OperationType.DELETE):
                pre_rows = await self._select_by_where(
                    session,
                    physical_table,
                    where_sql,
                    table_alias=table_alias,
                    max_rows=decision.max_write_rows + 5,
                )
                # Short-circuit BEFORE executing DML if blast radius already exceeds policy ceiling!
                if len(pre_rows) > decision.max_write_rows:
                    affected_count = len(pre_rows)
                else:
                    affected_count = await session.execute_mutation(decision.rewritten_sql)
                    affected_count = max(affected_count, len(pre_rows))
                    if inspection.operation == OperationType.UPDATE and pre_rows:
                        if pk_cols:
                            post_rows = await self._select_by_pks(
                                session, physical_table, pk_cols, pre_rows
                            )
                        else:
                            post_rows = await self._select_by_where(
                                session,
                                physical_table,
                                where_sql,
                                table_alias=table_alias,
                                max_rows=decision.max_write_rows + 5,
                            )
            else:
                # INSERT: use atomic RETURNING * on SQLite/Postgres (zero full-table scan!)
                post_rows, affected_count = await self._execute_insert_capture(
                    session, rewritten_ast, decision.rewritten_sql, physical_table, pk_cols
                )

        # Build human-readable row diffs & detect changed columns
        diffs, changed_cols = self._build_diffs(inspection.operation, pk_cols, pre_rows, post_rows)

        assessment = assess_mutation_risk(
            operation=inspection.operation,
            affected_row_count=affected_count,
            max_write_rows=decision.max_write_rows,
            tier_2_row_threshold=decision.tier_2_row_threshold,
            sensitive_target=decision.sensitive_target,
            changed_columns=changed_cols,
        )

        plain_english = explain_sql_plain_english(
            rewritten_ast, inspection.operation, decision.applied_rls_filters
        )

        if assessment.tier == RiskTier.TIER_3_DENIED:
            await self.audit_ledger.append(
                AuditRecord(
                    audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                    actor_subject=identity.subject,
                    actor_roles=list(decision.effective_roles),
                    action="propose_mutation",
                    operation=inspection.operation.value,
                    target_tables=[target_table],
                    natural_language_intent=natural_language_intent,
                    canonical_sql=decision.rewritten_sql,
                    ast_sha256=decision.ast_sha256,
                    risk_score=assessment.score,
                    risk_tier=assessment.tier.value,
                    affected_rows=affected_count,
                    status="denied_blast_radius",
                    error_message="; ".join(assessment.reasons),
                )
            )
            raise MutationDeniedError(
                "BLAST_RADIUS_EXCEEDED",
                f"Mutation blocked (Tier 3): {'; '.join(assessment.reasons)}",
            )

        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=self.settings.proposal_ttl_seconds)
        expires_epoch = int(expires_at.timestamp())
        proposal_id = f"prop_{uuid.uuid4().hex[:16]}"
        pre_checksum = compute_rows_checksum(pre_rows, pk_cols)

        token = sign_proposal_token(
            secret=self.settings.effective_hmac_secret(),
            proposal_id=proposal_id,
            actor_subject=identity.subject,
            ast_sha256=decision.ast_sha256,
            pre_image_checksum=pre_checksum,
            expires_at_epoch=expires_epoch,
            actor_roles=identity.roles,
            actor_department=identity.department,
            actor_tenant_id=identity.tenant_id,
        )

        # Strip denied/non-allowlisted columns, mask PII, and fence untrusted text in preview_diffs
        safe_diffs = self._sanitize_diffs(
            diffs=diffs[: self.settings.max_preview_diffs],
            target_table=target_table,
            masked_map=decision.masked_columns_by_table,
            denied_cols=decision.denied_columns_by_table.get(target_table, set()),
            allowed_cols=decision.allowed_columns_by_table.get(target_table),
        )

        proposal = MutationProposal(
            proposal_id=proposal_id,
            actor_subject=identity.subject,
            operation=inspection.operation,
            target_table=target_table,
            canonical_sql=decision.rewritten_sql,
            ast_sha256=decision.ast_sha256,
            plain_english=plain_english,
            affected_row_count=affected_count,
            preview_diffs=safe_diffs,
            pre_image_checksum=pre_checksum,
            risk_score=assessment.score,
            risk_tier=assessment.tier,
            risk_reasons=assessment.reasons,
            requires_external_approval=assessment.requires_external_approval,
            approval_token=token,
            created_at=now,
            expires_at=expires_at,
            natural_language_intent=natural_language_intent,
            primary_key_columns=pk_cols,
            pre_image_rows=pre_rows,
            post_image_rows=post_rows,
        )

        async with self._lock:
            self._prune_expired_locked()
            if len(self._proposals) >= self.settings.max_pending_proposals:
                raise MutationDeniedError(
                    "PROPOSAL_CAPACITY_EXCEEDED",
                    "Server reached maximum concurrent pending proposals; retry shortly.",
                )
            actor_pending = sum(
                1
                for sp in self._proposals.values()
                if sp.proposal.actor_subject == identity.subject and sp.status == "pending"
            )
            if actor_pending >= self.settings.max_pending_proposals_per_actor:
                raise MutationDeniedError(
                    "ACTOR_PROPOSAL_LIMIT_EXCEEDED",
                    "Too many pending proposals for your account; commit or wait for expiry.",
                )
            self._proposals[proposal_id] = _StoredProposal(
                proposal=proposal,
                physical_table=physical_table,
                table_alias=table_alias,
                where_sql=where_sql,
                max_write_rows=decision.max_write_rows,
                actor_roles=identity.roles,
                actor_department=identity.department,
                actor_tenant_id=identity.tenant_id,
            )

        await self.audit_ledger.append(
            AuditRecord(
                audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                actor_subject=identity.subject,
                actor_roles=list(decision.effective_roles),
                action="propose_mutation",
                operation=inspection.operation.value,
                target_tables=[target_table],
                natural_language_intent=natural_language_intent,
                canonical_sql=decision.rewritten_sql,
                ast_sha256=decision.ast_sha256,
                risk_score=assessment.score,
                risk_tier=assessment.tier.value,
                affected_rows=affected_count,
                status="proposed",
            )
        )
        return proposal

    async def commit(
        self,
        *,
        proposal_id: str,
        approval_token: str,
        identity: UserIdentity,
        approval_reference: str | None = None,
    ) -> dict[str, Any]:
        """Phase 2: Verify signed proposal, re-check RBAC, lock & verify concurrency, commit, save undo."""
        async with self._lock:
            self._prune_expired_locked()
            stored = self._proposals.get(proposal_id)
            if stored is None:
                raise MutationTokenError(
                    "UNKNOWN_PROPOSAL", f"Proposal '{proposal_id}' not found or expired."
                )
            if stored.status != "pending":
                raise MutationTokenError(
                    "TOKEN_ALREADY_USED",
                    f"Proposal '{proposal_id}' was already committed or in progress.",
                )

            prop = stored.proposal
            now = datetime.now(UTC)
            if now > prop.expires_at:
                del self._proposals[proposal_id]
                raise MutationTokenError(
                    "PROPOSAL_EXPIRED", f"Proposal '{proposal_id}' has expired; re-propose."
                )
            if prop.actor_subject != identity.subject:
                raise MutationTokenError(
                    "ACTOR_MISMATCH",
                    "Approval token belongs to a different user identity (cross-user replay blocked).",
                )
            if not verify_proposal_token(
                secret=self.settings.effective_hmac_secret(),
                token=approval_token,
                proposal_id=prop.proposal_id,
                actor_subject=identity.subject,
                ast_sha256=prop.ast_sha256,
                pre_image_checksum=prop.pre_image_checksum,
                expires_at_epoch=int(prop.expires_at.timestamp()),
                actor_roles=identity.roles,
                actor_department=identity.department,
                actor_tenant_id=identity.tenant_id,
            ):
                raise MutationTokenError("INVALID_TOKEN", "Invalid HMAC approval token signature.")

            # Re-verify caller STILL holds current write permission on target_table!
            access = self.policy_engine.effective_table_access(
                identity, prop.target_table, operation=prop.operation
            )
            if access is None:
                raise MutationDeniedError(
                    "PERMISSION_REVOKED",
                    f"Caller no longer holds {prop.operation.value.upper()} permission on '{prop.target_table}'.",
                )

            # Atomically transition pending -> committing under lock (prevents double-commit race)
            stored.status = "committing"

        try:
            # Tier-2 out-of-band external approval check (if configured or required)
            effective_ref = approval_reference
            if prop.requires_external_approval:
                ext = await self.approval_client.request_approval(prop)
                if not ext.approved:
                    await self.audit_ledger.append(
                        AuditRecord(
                            audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                            actor_subject=identity.subject,
                            actor_roles=list(identity.roles),
                            action="commit_mutation",
                            operation=prop.operation.value,
                            target_tables=[prop.target_table],
                            natural_language_intent=prop.natural_language_intent,
                            canonical_sql=prop.canonical_sql,
                            ast_sha256=prop.ast_sha256,
                            risk_score=prop.risk_score,
                            risk_tier=prop.risk_tier.value,
                            affected_rows=0,
                            status="rejected_external_approval",
                            error_message=ext.reason,
                        )
                    )
                    raise MutationDeniedError("EXTERNAL_APPROVAL_DENIED", ext.reason)
                effective_ref = ext.reference or effective_ref

            # Re-check TTL AFTER external approval network wait
            if datetime.now(UTC) > prop.expires_at:
                raise MutationTokenError(
                    "PROPOSAL_EXPIRED",
                    f"Proposal '{proposal_id}' expired while awaiting approval; re-propose.",
                )

            # Execute atomically with locking optimistic concurrency verification
            actual_post_rows: list[dict[str, Any]] = []
            for_update = self.adapter.dialect in (SqlDialect.POSTGRES, SqlDialect.MYSQL)
            async with self.adapter.write_transaction(
                rollback_only=False, timeout_ms=self.settings.statement_timeout_ms
            ) as session:
                if prop.operation in (OperationType.UPDATE, OperationType.DELETE):
                    current_rows = await self._select_by_where(
                        session,
                        stored.physical_table,
                        stored.where_sql,
                        table_alias=stored.table_alias,
                        max_rows=stored.max_write_rows + 5,
                        for_update=for_update,
                    )
                    current_checksum = compute_rows_checksum(current_rows, prop.primary_key_columns)
                    if current_checksum != prop.pre_image_checksum:
                        raise ConcurrencyConflictError(
                            "Target rows changed since dry-run preview. Commit aborted; please re-propose."
                        )
                    affected = await session.execute_mutation(prop.canonical_sql)
                    if affected > stored.max_write_rows:
                        raise MutationDeniedError(
                            "BLAST_RADIUS_EXCEEDED",
                            f"Actual affected rows ({affected}) exceeded ceiling ({stored.max_write_rows}); rolled back.",
                        )
                    if (
                        affected != prop.affected_row_count
                        and len(current_rows) != prop.affected_row_count
                    ):
                        raise ConcurrencyConflictError(
                            f"Affected row count ({affected}) diverged from preview ({prop.affected_row_count}); rolled back."
                        )
                    if (
                        prop.operation == OperationType.UPDATE
                        and prop.pre_image_rows
                        and prop.primary_key_columns
                    ):
                        actual_post_rows = await self._select_by_pks(
                            session,
                            stored.physical_table,
                            prop.primary_key_columns,
                            prop.pre_image_rows,
                        )
                else:
                    ast_parsed = self.firewall.inspect(
                        prop.canonical_sql, allowed_operations={OperationType.INSERT}
                    ).ast
                    actual_post_rows, affected = await self._execute_insert_capture(
                        session,
                        ast_parsed,
                        prop.canonical_sql,
                        stored.physical_table,
                        prop.primary_key_columns,
                    )
                    if affected > stored.max_write_rows:
                        raise MutationDeniedError(
                            "BLAST_RADIUS_EXCEEDED",
                            f"Inserted rows ({affected}) exceeded ceiling ({stored.max_write_rows}); rolled back.",
                        )
                    if affected != prop.affected_row_count:
                        raise ConcurrencyConflictError(
                            f"Inserted row count ({affected}) diverged from preview ({prop.affected_row_count}); rolled back."
                        )

            audit_id = f"aud_{uuid.uuid4().hex[:16]}"
            rollback_id = f"rbk_{uuid.uuid4().hex[:16]}"
            snap_mac = sign_undo_snapshot(
                secret=self.settings.effective_hmac_secret(),
                rollback_id=rollback_id,
                audit_id=audit_id,
                actor_subject=identity.subject,
                target_table=stored.physical_table,
                operation=prop.operation.value,
                primary_key_columns=prop.primary_key_columns,
                pre_image_rows=prop.pre_image_rows,
                post_image_rows=actual_post_rows,
            )

            await self.audit_ledger.save_undo_snapshot(
                UndoSnapshot(
                    rollback_id=rollback_id,
                    audit_id=audit_id,
                    actor_subject=identity.subject,
                    target_table=stored.physical_table,
                    operation=prop.operation.value,
                    primary_key_columns=prop.primary_key_columns,
                    pre_image_rows=prop.pre_image_rows,
                    post_image_rows=actual_post_rows,
                    integrity_mac=snap_mac,
                )
            )
            audit_entry = await self.audit_ledger.append(
                AuditRecord(
                    audit_id=audit_id,
                    actor_subject=identity.subject,
                    actor_roles=list(identity.roles),
                    action="commit_mutation",
                    operation=prop.operation.value,
                    target_tables=[prop.target_table],
                    natural_language_intent=prop.natural_language_intent,
                    canonical_sql=prop.canonical_sql,
                    ast_sha256=prop.ast_sha256,
                    risk_score=prop.risk_score,
                    risk_tier=prop.risk_tier.value,
                    affected_rows=affected,
                    status="committed",
                    approval_reference=effective_ref,
                    rollback_id=rollback_id,
                )
            )
        finally:
            async with self._lock:
                # Keep lightweight tombstone for replay detection; free heavy row memory!
                stored.status = "committed"
                stored.proposal = stored.proposal.model_copy(
                    update={"pre_image_rows": [], "post_image_rows": [], "preview_diffs": []}
                )

        return {
            "status": "committed",
            "proposal_id": prop.proposal_id,
            "audit_id": audit_entry.audit_id,
            "rollback_id": rollback_id,
            "target_table": prop.target_table,
            "operation": prop.operation.value,
            "affected_rows": affected,
            "plain_english": prop.plain_english,
            "audit_entry_hash": audit_entry.entry_hash,
        }

    async def rollback(
        self,
        *,
        rollback_id: str,
        identity: UserIdentity,
        schema_map: dict[str, TableSchema],
        reason: str = "",
    ) -> dict[str, Any]:
        """Safely undo a committed mutation after verifying HMAC MAC, RBAC, atomic claim, and concurrency."""
        snap = await self.audit_ledger.get_undo_snapshot(rollback_id)
        if snap is None:
            raise MutationTokenError("UNKNOWN_ROLLBACK", f"Rollback ID '{rollback_id}' not found.")
        if snap.rolled_back_at is not None or snap.rollback_status == "rolled_back":
            raise MutationTokenError(
                "ALREADY_ROLLED_BACK",
                f"Rollback ID '{rollback_id}' was already reverted.",
            )

        # Verify cryptographic HMAC integrity of the stored undo snapshot (blocks 2nd-order SQLi!)
        if not verify_undo_snapshot(
            secret=self.settings.effective_hmac_secret(),
            mac=snap.integrity_mac,
            rollback_id=snap.rollback_id,
            audit_id=snap.audit_id,
            actor_subject=snap.actor_subject,
            target_table=snap.target_table,
            operation=snap.operation,
            primary_key_columns=snap.primary_key_columns,
            pre_image_rows=snap.pre_image_rows,
            post_image_rows=snap.post_image_rows,
        ):
            raise MutationDeniedError(
                "SNAPSHOT_INTEGRITY_FAILED",
                f"Undo snapshot '{rollback_id}' failed HMAC integrity verification; aborting rollback.",
            )

        # Re-verify active RBAC write permission via PolicyEngine (no hardcoded role name bypass!)
        roles = self.policy_engine.resolve_roles(identity)
        if not any(r.allow_writes for r in roles):
            raise MutationDeniedError(
                "WRITES_DISABLED",
                f"User '{identity.subject}' does not currently have write permission to perform rollbacks.",
            )
        t_key = snap.target_table.lower()
        orig_op = OperationType(snap.operation)
        table_access = self.policy_engine.effective_table_access(identity, t_key, operation=orig_op)
        if table_access is None:
            raise MutationDeniedError(
                "ROLLBACK_FORBIDDEN",
                f"Caller lacks current {orig_op.value.upper()} authorization on '{snap.target_table}'.",
            )
        # Non-original actor may revert only if they have global (non-RLS) write access on the table
        if snap.actor_subject != identity.subject and not table_access.bypass_rls:
            raise MutationDeniedError(
                "ROLLBACK_FORBIDDEN",
                "Only the original actor or a cross-department administrator may revert this mutation.",
            )

        # Validate target_table and all columns against live introspected TableSchema
        if t_key not in schema_map:
            raise MutationDeniedError(
                "UNKNOWN_TARGET_TABLE",
                f"Table '{snap.target_table}' not found in live schema.",
            )
        live_schema = schema_map[t_key]
        valid_cols = {c.name for c in live_schema.columns}
        if not snap.primary_key_columns or not all(
            c in valid_cols for c in snap.primary_key_columns
        ):
            raise MutationDeniedError(
                "NO_PRIMARY_KEY",
                f"Cannot automatically roll back table '{snap.target_table}' without valid primary key metadata.",
            )

        # Atomically claim snapshot in DB ('available' -> 'in_progress') to block double-rollback races!
        claimed = await self.audit_ledger.claim_rollback(rollback_id, identity.subject)
        if not claimed:
            raise MutationTokenError(
                "ALREADY_ROLLED_BACK",
                f"Rollback ID '{rollback_id}' is already in progress or already reverted.",
            )

        q_tbl = quote_ident(live_schema.name, self.adapter.dialect)
        for_update = self.adapter.dialect in (SqlDialect.POSTGRES, SqlDialect.MYSQL)
        reverted_rows = 0

        try:
            async with self.adapter.write_transaction(
                rollback_only=False, timeout_ms=self.settings.statement_timeout_ms
            ) as session:
                if snap.operation == OperationType.UPDATE.value:
                    expected_rows = len(snap.pre_image_rows)
                    if snap.post_image_rows:
                        current = await self._select_by_pks(
                            session,
                            live_schema.name,
                            snap.primary_key_columns,
                            snap.post_image_rows,
                            for_update=for_update,
                        )
                        if compute_rows_checksum(
                            current, snap.primary_key_columns
                        ) != compute_rows_checksum(snap.post_image_rows, snap.primary_key_columns):
                            raise ConcurrencyConflictError(
                                "Rows were modified again after this mutation; automatic undo aborted."
                            )
                    for pre_row in snap.pre_image_rows:
                        self._validate_row_columns(pre_row, valid_cols)
                        non_pk = [c for c in pre_row if c not in snap.primary_key_columns]
                        if not non_pk:
                            continue
                        set_parts: list[str] = []
                        params: dict[str, Any] = {}
                        for idx, c in enumerate(non_pk):
                            set_parts.append(f"{quote_ident(c, self.adapter.dialect)} = :v_{idx}")
                            params[f"v_{idx}"] = pre_row[c]
                        pk_clause, pk_params = self._build_pk_predicate(
                            pre_row, snap.primary_key_columns
                        )
                        params.update(pk_params)
                        sql = (
                            f"UPDATE {q_tbl} SET {', '.join(set_parts)} "  # noqa: S608  # nosec B608
                            f"WHERE {pk_clause}"
                        )
                        reverted_rows += await session.execute_mutation(sql, params)
                    if reverted_rows != expected_rows and expected_rows > 0:
                        raise ConcurrencyConflictError(
                            f"Rollback affected {reverted_rows} row(s), expected {expected_rows}; aborted."
                        )

                elif snap.operation == OperationType.DELETE.value:
                    expected_rows = len(snap.pre_image_rows)
                    for pre_row in snap.pre_image_rows:
                        self._validate_row_columns(pre_row, valid_cols)
                        cols = list(pre_row.keys())
                        col_list = ", ".join(quote_ident(c, self.adapter.dialect) for c in cols)
                        val_list = ", ".join(f":v_{idx}" for idx in range(len(cols)))
                        params = {f"v_{idx}": pre_row[c] for idx, c in enumerate(cols)}
                        sql = f"INSERT INTO {q_tbl} ({col_list}) VALUES ({val_list})"  # noqa: S608  # nosec B608
                        reverted_rows += await session.execute_mutation(sql, params)
                    if reverted_rows != expected_rows:
                        raise ConcurrencyConflictError(
                            f"Rollback restored {reverted_rows} row(s), expected {expected_rows}; aborted."
                        )

                elif snap.operation == OperationType.INSERT.value:
                    if not snap.post_image_rows:
                        raise MutationDeniedError(
                            "MISSING_POST_IMAGE",
                            "Inserted primary keys could not be captured; cannot auto-delete.",
                        )
                    expected_rows = len(snap.post_image_rows)
                    # Optimistic concurrency check: ensure inserted rows were not modified since commit!
                    current = await self._select_by_pks(
                        session,
                        live_schema.name,
                        snap.primary_key_columns,
                        snap.post_image_rows,
                        for_update=for_update,
                    )
                    if compute_rows_checksum(
                        current, snap.primary_key_columns
                    ) != compute_rows_checksum(snap.post_image_rows, snap.primary_key_columns):
                        raise ConcurrencyConflictError(
                            "Inserted row(s) were modified or deleted after commit; automatic undo aborted."
                        )
                    for post_row in snap.post_image_rows:
                        pk_clause, pk_params = self._build_pk_predicate(
                            post_row, snap.primary_key_columns
                        )
                        sql = f"DELETE FROM {q_tbl} WHERE {pk_clause}"  # noqa: S608  # nosec B608
                        reverted_rows += await session.execute_mutation(sql, pk_params)
                    if reverted_rows != expected_rows:
                        raise ConcurrencyConflictError(
                            f"Rollback deleted {reverted_rows} row(s), expected {expected_rows}; aborted."
                        )
        except BaseException:
            await self.audit_ledger.release_rollback_claim(rollback_id)
            raise

        await self.audit_ledger.finalize_rollback(rollback_id, identity.subject)
        audit_entry = await self.audit_ledger.append(
            AuditRecord(
                audit_id=f"aud_{uuid.uuid4().hex[:16]}",
                actor_subject=identity.subject,
                actor_roles=list(identity.roles),
                action="rollback_mutation",
                operation=f"undo_{snap.operation}",
                target_tables=[t_key],
                natural_language_intent=reason or f"Undo mutation {rollback_id}",
                canonical_sql=f"-- compensation rollback for {rollback_id}",
                ast_sha256="",
                risk_score=20,
                risk_tier=RiskTier.TIER_1_LOW_WRITE.value,
                affected_rows=reverted_rows,
                status="rolled_back",
                rollback_id=rollback_id,
            )
        )

        return {
            "status": "rolled_back",
            "rollback_id": rollback_id,
            "target_table": snap.target_table,
            "original_operation": snap.operation,
            "reverted_rows": reverted_rows,
            "audit_id": audit_entry.audit_id,
        }

    async def _execute_insert_capture(
        self,
        session: AsyncDatabaseSession,
        ast: exp.Expr,
        canonical_sql: str,
        physical_table: str,
        pk_cols: list[str],
    ) -> tuple[list[dict[str, Any]], int]:
        """Atomically capture inserted rows via RETURNING * on SQLite/Postgres (no full-table scan)."""
        if self.adapter.dialect in (SqlDialect.SQLITE, SqlDialect.POSTGRES) and isinstance(
            ast, exp.Insert
        ):
            ret_ast = ast.copy()
            ret_ast.set("returning", exp.Returning(expressions=[exp.Star()]))
            ret_sql = ret_ast.sql(dialect=self._sg_dialect, comments=False)
            res = await session.execute_query(ret_sql, max_rows=5000)
            return res.rows, res.row_count

        # MySQL fallback: execute INSERT and fetch by explicit PK literals if present in VALUES
        affected = await session.execute_mutation(canonical_sql)
        if (
            pk_cols
            and isinstance(ast, exp.Insert)
            and isinstance(ast.this, exp.Schema)
            and isinstance(ast.expression, exp.Values)
        ):
            col_names = [c.name for c in ast.this.expressions if isinstance(c, exp.Identifier)]
            if all(pk in col_names for pk in pk_cols):
                pk_rows: list[dict[str, Any]] = []
                for tup in ast.expression.expressions:
                    if isinstance(tup, exp.Tuple):
                        row_map = dict(zip(col_names, tup.expressions, strict=False))
                        pk_entry: dict[str, Any] = {}
                        for pk in pk_cols:
                            val_node = row_map.get(pk)
                            if isinstance(val_node, exp.Literal):
                                pk_entry[pk] = (
                                    int(val_node.this) if val_node.is_int else val_node.this
                                )
                        if len(pk_entry) == len(pk_cols):
                            pk_rows.append(pk_entry)
                if pk_rows:
                    fetched = await self._select_by_pks(session, physical_table, pk_cols, pk_rows)
                    return fetched, affected
        return [], affected

    @staticmethod
    def _validate_row_columns(row: dict[str, Any], valid_cols: set[str]) -> None:
        invalid = [c for c in row if c not in valid_cols]
        if invalid:
            raise MutationDeniedError(
                "INVALID_SNAPSHOT_COLUMN",
                f"Snapshot contains unknown column(s) {invalid}; aborting rollback.",
            )

    def _build_pk_predicate(
        self, row: dict[str, Any], pk_cols: list[str]
    ) -> tuple[str, dict[str, Any]]:
        parts: list[str] = []
        params: dict[str, Any] = {}
        for idx, c in enumerate(pk_cols):
            q_col = quote_ident(c, self.adapter.dialect)
            val = row.get(c)
            if val is None:
                parts.append(f"{q_col} IS NULL")
            else:
                parts.append(f"{q_col} = :pk_{idx}")
                params[f"pk_{idx}"] = val
        return " AND ".join(parts), params

    async def _select_by_where(
        self,
        session: AsyncDatabaseSession,
        table: str,
        where_sql: str | None,
        *,
        table_alias: str | None = None,
        max_rows: int,
        for_update: bool = False,
    ) -> list[dict[str, Any]]:
        q_tbl = quote_ident(table, self.adapter.dialect)
        alias_sql = f" AS {quote_ident(table_alias, self.adapter.dialect)}" if table_alias else ""
        sql = f"SELECT * FROM {q_tbl}{alias_sql}"  # noqa: S608  # nosec B608
        if where_sql:
            sql += f" WHERE {where_sql}"
        if for_update:
            sql += " FOR UPDATE"
        res = await session.execute_query(sql, max_rows=max_rows)
        return res.rows

    async def _select_by_pks(
        self,
        session: AsyncDatabaseSession,
        table: str,
        pk_cols: list[str],
        rows: list[dict[str, Any]],
        *,
        for_update: bool = False,
    ) -> list[dict[str, Any]]:
        q_tbl = quote_ident(table, self.adapter.dialect)
        out: list[dict[str, Any]] = []
        for row in rows:
            pk_clause, params = self._build_pk_predicate(row, pk_cols)
            sql = f"SELECT * FROM {q_tbl} WHERE {pk_clause}"  # noqa: S608  # nosec B608
            if for_update:
                sql += " FOR UPDATE"
            res = await session.execute_query(sql, params, max_rows=2)
            out.extend(res.rows)
        return out

    @staticmethod
    def _pk_tuple(row: dict[str, Any], pk_cols: list[str]) -> tuple[Any, ...]:
        return tuple(row.get(c) for c in pk_cols)

    def _build_diffs(
        self,
        op: OperationType,
        pk_cols: list[str],
        pre_rows: list[dict[str, Any]],
        post_rows: list[dict[str, Any]],
    ) -> tuple[list[RowDiff], set[str]]:
        diffs: list[RowDiff] = []
        changed_cols: set[str] = set()

        if op == OperationType.UPDATE:
            post_by_pk = {self._pk_tuple(r, pk_cols): r for r in post_rows} if pk_cols else {}
            for idx, before in enumerate(pre_rows):
                after = (
                    post_by_pk.get(self._pk_tuple(before, pk_cols))
                    if pk_cols
                    else (post_rows[idx] if idx < len(post_rows) else None)
                )
                delta = []
                if after is not None:
                    for col, old_v in before.items():
                        if after.get(col) != old_v:
                            delta.append(col)
                            changed_cols.add(col.lower())
                diffs.append(
                    RowDiff(
                        primary_key={c: before.get(c) for c in pk_cols}
                        if pk_cols
                        else {"row": idx},
                        before=before,
                        after=after,
                        changed_columns=delta,
                    )
                )
        elif op == OperationType.DELETE:
            for idx, before in enumerate(pre_rows):
                diffs.append(
                    RowDiff(
                        primary_key={c: before.get(c) for c in pk_cols}
                        if pk_cols
                        else {"row": idx},
                        before=before,
                        after=None,
                        changed_columns=list(before.keys()),
                    )
                )
                changed_cols.update(k.lower() for k in before)
        elif op == OperationType.INSERT:
            for idx, after in enumerate(post_rows):
                diffs.append(
                    RowDiff(
                        primary_key={c: after.get(c) for c in pk_cols} if pk_cols else {"row": idx},
                        before=None,
                        after=after,
                        changed_columns=list(after.keys()),
                    )
                )
                changed_cols.update(k.lower() for k in after)
        return diffs, changed_cols

    def _sanitize_diffs(
        self,
        *,
        diffs: list[RowDiff],
        target_table: str,
        masked_map: dict[str, dict[str, Any]],
        denied_cols: set[str],
        allowed_cols: set[str] | None,
    ) -> list[RowDiff]:
        """Strip denied/non-allowlisted columns, mask PII, and fence untrusted text in diffs."""

        def _clean_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
            if row is None:
                return None
            filtered = {
                k: v
                for k, v in row.items()
                if k.lower() not in denied_cols
                and (allowed_cols is None or k.lower() in allowed_cols)
            }
            masked = (
                self.policy_engine.mask_rows([filtered], masked_map)[0] if masked_map else filtered
            )
            return fence_query_results([masked]).rows[0]

        out: list[RowDiff] = []
        for d in diffs:
            safe_changed = [
                c
                for c in d.changed_columns
                if c.lower() not in denied_cols
                and (allowed_cols is None or c.lower() in allowed_cols)
            ]
            out.append(
                d.model_copy(
                    update={
                        "before": _clean_row(d.before),
                        "after": _clean_row(d.after),
                        "changed_columns": safe_changed,
                    }
                )
            )
        return out

    def _prune_expired_locked(self) -> None:
        now = datetime.now(UTC)
        expired = [pid for pid, sp in self._proposals.items() if now > sp.proposal.expires_at]
        for pid in expired:
            del self._proposals[pid]
