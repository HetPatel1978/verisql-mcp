"""RBAC/ABAC Policy Engine with AST-level Row-Level Security (RLS) and Alias-Proof PII Masking."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import sqlglot
from sqlglot import exp

from verisql_mcp.db.adapter import TableSchema
from verisql_mcp.models import (
    MaskStrategy,
    OperationType,
    PolicyDocument,
    RolePolicy,
    SqlDialect,
    TablePolicy,
    UserIdentity,
)
from verisql_mcp.security.ast_firewall import ASTInspectionResult, _dialect_to_sqlglot

_MASK_STRICTNESS: dict[MaskStrategy, int] = {
    MaskStrategy.DROP: 5,
    MaskStrategy.REDACT: 4,
    MaskStrategy.HASH: 3,
    MaskStrategy.PARTIAL_EMAIL: 2,
    MaskStrategy.LAST4: 1,
}


class PolicyViolationError(PermissionError):
    """Raised when a query or mutation violates RBAC, ABAC, RLS, or column-level policies."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class EffectiveTableAccess:
    table: str
    allowed_operations: set[OperationType] = field(default_factory=set)
    allowed_columns: set[str] | None = None
    denied_columns: set[str] = field(default_factory=set)
    masked_columns: dict[str, MaskStrategy] = field(default_factory=dict)
    rls_predicates: list[str] = field(default_factory=list)
    bypass_rls: bool = False
    max_affected_rows: int = 0
    sensitive: bool = False


@dataclass
class PolicyDecision:
    """Authorized and AST-rewritten query ready for safe execution."""

    rewritten_ast: exp.Expr
    rewritten_sql: str
    ast_sha256: str
    effective_roles: tuple[str, ...]
    max_read_rows: int
    max_write_rows: int
    tier_2_row_threshold: int
    masked_columns_by_table: dict[str, dict[str, MaskStrategy]]
    output_column_masks: dict[str, MaskStrategy]
    denied_columns_by_table: dict[str, set[str]]
    allowed_columns_by_table: dict[str, set[str] | None]
    applied_rls_filters: list[str]
    sensitive_target: bool = False


def _stricter_mask(a: MaskStrategy, b: MaskStrategy) -> MaskStrategy:
    return a if _MASK_STRICTNESS[a] >= _MASK_STRICTNESS[b] else b


class PolicyEngine:
    """Enforces role/attribute policies, injects AST-level RLS predicates, and masks PII."""

    def __init__(self, policy_doc: PolicyDocument, dialect: SqlDialect) -> None:
        self.policy_doc = policy_doc
        self.dialect = dialect
        self._sg_dialect = _dialect_to_sqlglot(dialect)

    def resolve_roles(self, identity: UserIdentity) -> list[RolePolicy]:
        """Match verified identity roles against policy document; fall back to default_role."""
        matched: list[RolePolicy] = []
        for role_name in identity.roles:
            rp = self.policy_doc.roles.get(role_name)
            if rp is not None:
                matched.append(rp)
        if not matched:
            default_rp = self.policy_doc.roles.get(self.policy_doc.default_role)
            if default_rp is not None:
                matched.append(default_rp)
        if not matched:
            raise PolicyViolationError(
                "NO_POLICY_ROLE",
                f"No policy role configured for user '{identity.subject}'.",
            )
        return matched

    def effective_table_access(
        self,
        identity: UserIdentity,
        table: str,
        *,
        operation: OperationType | None = None,
    ) -> EffectiveTableAccess | None:
        """
        Compute effective per-table permissions across matched verified roles.
        When `operation` is provided, only roles explicitly granting that operation
        (and `allow_writes=True` for write operations) contribute to RLS, masks, and limits.
        """
        roles = self.resolve_roles(identity)
        t_key = table.lower()

        granting_pairs: list[tuple[RolePolicy, TablePolicy]] = []
        for role in roles:
            tp = role.tables.get(t_key)
            if tp is None:
                continue
            effective_ops = {
                op for op in tp.operations if op == OperationType.SELECT or role.allow_writes
            }
            if not effective_ops:
                continue
            if operation is not None and operation not in effective_ops:
                continue
            granting_pairs.append((role, tp))

        if not granting_pairs:
            return None

        allowed_ops: set[OperationType] = set()
        open_roles: list[TablePolicy] = []
        finite_roles: list[TablePolicy] = []
        rls_preds: list[str] = []
        bypass_rls = False
        max_rows = 0
        sensitive = False

        for role, tp in granting_pairs:
            for op in tp.operations:
                if op == OperationType.SELECT or role.allow_writes:
                    allowed_ops.add(op)
            if tp.allowed_columns is None:
                open_roles.append(tp)
            else:
                finite_roles.append(tp)
            if tp.rls_predicate is None:
                bypass_rls = True
            else:
                rls_preds.append(tp.rls_predicate)
            if role.allow_writes:
                max_rows = max(max_rows, tp.max_affected_rows)
            sensitive = sensitive or tp.sensitive

        # Mathematical column allow/deny union across granting roles (no escalation!)
        finite_allowed: set[str] = set()
        for tp in finite_roles:
            if tp.allowed_columns is not None:
                finite_allowed.update(
                    {c.lower() for c in tp.allowed_columns} - {c.lower() for c in tp.denied_columns}
                )

        if not open_roles:
            effective_allowed: set[str] | None = finite_allowed
            effective_denied: set[str] = set()
        else:
            effective_allowed = None
            open_denied_sets = [{c.lower() for c in tp.denied_columns} for tp in open_roles]
            effective_denied = set.intersection(*open_denied_sets) - finite_allowed

        # Column masking: ONLY roles that actually PERMIT col_name vote on masking it!
        candidate_masked_cols: set[str] = set()
        for _, tp in granting_pairs:
            candidate_masked_cols.update(k.lower() for k in tp.masked_columns)

        effective_masked: dict[str, MaskStrategy] = {}
        for col_name in candidate_masked_cols:
            permitting_policies: list[TablePolicy] = []
            for _, tp in granting_pairs:
                tp_denied = {c.lower() for c in tp.denied_columns}
                if col_name in tp_denied:
                    continue
                if tp.allowed_columns is not None and col_name not in {
                    c.lower() for c in tp.allowed_columns
                }:
                    continue
                permitting_policies.append(tp)

            if not permitting_policies:
                continue
            # Keep mask if ALL permitting roles mask this column; pick strictest strategy
            if all(
                col_name in {k.lower() for k in tp.masked_columns} for tp in permitting_policies
            ):
                chosen = permitting_policies[0].masked_columns[col_name]
                for tp in permitting_policies[1:]:
                    chosen = _stricter_mask(chosen, tp.masked_columns[col_name])
                effective_masked[col_name] = chosen

        return EffectiveTableAccess(
            table=t_key,
            allowed_operations=allowed_ops,
            allowed_columns=effective_allowed,
            denied_columns=effective_denied,
            masked_columns=effective_masked,
            rls_predicates=[] if bypass_rls else list(dict.fromkeys(rls_preds)),
            bypass_rls=bypass_rls,
            max_affected_rows=max_rows,
            sensitive=sensitive,
        )

    def authorize_and_rewrite(
        self,
        inspection: ASTInspectionResult,
        identity: UserIdentity,
        schema_map: dict[str, TableSchema] | None = None,
    ) -> PolicyDecision:
        """Authorize operation/tables/columns, expand SELECT *, inject RLS, and track PII aliases."""
        roles = self.resolve_roles(identity)
        effective_role_names = tuple(r.name for r in roles)
        max_read_rows = max(r.max_read_rows for r in roles)
        writer_roles = [r for r in roles if r.allow_writes]
        max_write_rows = max((r.max_write_rows for r in writer_roles), default=0)
        tier_2_threshold = min((r.tier_2_row_threshold for r in writer_roles), default=10)

        if inspection.operation != OperationType.SELECT and not writer_roles:
            raise PolicyViolationError(
                "WRITES_DISABLED",
                f"User '{identity.subject}' (roles: {', '.join(effective_role_names)}) "
                "does not have write permission.",
            )

        # Reject CTE aliases colliding with any physical table in schema or policy
        known_physical_tables = set((schema_map or {}).keys())
        for rp in self.policy_doc.roles.values():
            known_physical_tables.update(rp.tables.keys())
        colliding_ctes = inspection.cte_names.intersection(known_physical_tables)
        if colliding_ctes:
            raise PolicyViolationError(
                "CTE_SHADOWING_BLOCKED",
                f"CTE name(s) {sorted(colliding_ctes)} collide with physical table names and are blocked.",
            )

        if not inspection.referenced_tables:
            raise PolicyViolationError(
                "NO_TABLE_REFERENCED",
                "Queries must explicitly reference at least one authorized table.",
            )

        # Verify table & operation authorization per (table, required_op)
        access_by_table: dict[str, EffectiveTableAccess] = {}
        for table in inspection.referenced_tables:
            required_op = (
                inspection.operation if table == inspection.target_table else OperationType.SELECT
            )
            access = self.effective_table_access(identity, table, operation=required_op)
            if access is None:
                # Distinguish TABLE_DENIED vs OPERATION_DENIED for clearer user guidance
                any_access = self.effective_table_access(identity, table)
                if any_access is None:
                    raise PolicyViolationError(
                        "TABLE_DENIED",
                        f"Access to table '{table}' is denied for roles {effective_role_names}.",
                    )
                raise PolicyViolationError(
                    "OPERATION_DENIED",
                    f"Operation '{required_op.value.upper()}' on table '{table}' is denied.",
                )
            access_by_table[table] = access

        # Verify column-level access (blocks denied/non-allowlisted columns anywhere in AST)
        self._enforce_column_policies(inspection, access_by_table, schema_map or {})

        # Clone AST before rewriting
        rewritten = inspection.ast.copy()

        # Block masked columns inside WHERE/HAVING/GROUP BY/ORDER BY or non-trivial expressions
        output_column_masks = self._enforce_and_track_masked_columns(
            rewritten, access_by_table, inspection.referenced_tables
        )

        # Expand SELECT * safely across ALL SELECT nodes (including INSERT ... SELECT *, UNION)
        if inspection.has_select_star:
            self._expand_select_star(
                rewritten, access_by_table, schema_map or {}, inspection.cte_names
            )

        # Inject AST-level RLS predicates & enforce write-target RLS invariants
        applied_rls: list[str] = []
        if inspection.operation == OperationType.INSERT:
            self._enforce_insert_rls(rewritten, access_by_table, identity, applied_rls)
        else:
            if inspection.operation == OperationType.UPDATE:
                self._enforce_update_rls_columns(rewritten, access_by_table, identity)
            self._inject_query_rls(rewritten, access_by_table, identity, applied_rls)

        # Compute target write limits strictly from roles granting the write op
        sensitive_target = False
        if inspection.target_table and inspection.target_table in access_by_table:
            target_access = access_by_table[inspection.target_table]
            max_write_rows = min(max_write_rows, target_access.max_affected_rows)
            sensitive_target = target_access.sensitive

        rewritten_sql = rewritten.sql(dialect=self._sg_dialect, comments=False)
        ast_sha256 = hashlib.sha256(rewritten_sql.encode()).hexdigest()

        masked_map = {
            t: dict(acc.masked_columns) for t, acc in access_by_table.items() if acc.masked_columns
        }
        denied_map = {
            t: set(acc.denied_columns) for t, acc in access_by_table.items() if acc.denied_columns
        }
        allowed_map = {
            t: (set(acc.allowed_columns) if acc.allowed_columns is not None else None)
            for t, acc in access_by_table.items()
        }

        return PolicyDecision(
            rewritten_ast=rewritten,
            rewritten_sql=rewritten_sql,
            ast_sha256=ast_sha256,
            effective_roles=effective_role_names,
            max_read_rows=max_read_rows,
            max_write_rows=max_write_rows,
            tier_2_row_threshold=tier_2_threshold,
            masked_columns_by_table=masked_map,
            output_column_masks=output_column_masks,
            denied_columns_by_table=denied_map,
            allowed_columns_by_table=allowed_map,
            applied_rls_filters=applied_rls,
            sensitive_target=sensitive_target,
        )

    def _enforce_column_policies(
        self,
        inspection: ASTInspectionResult,
        access_by_table: dict[str, EffectiveTableAccess],
        schema_map: dict[str, TableSchema],
    ) -> None:
        all_denied_unqualified: set[str] = set()
        any_allowlisted = False
        for acc in access_by_table.values():
            all_denied_unqualified.update(acc.denied_columns)
            if acc.allowed_columns is not None:
                any_allowlisted = True

        for tbl_key, cols in inspection.referenced_columns.items():
            if tbl_key == "*":
                blocked = cols.intersection(all_denied_unqualified)
                if blocked:
                    raise PolicyViolationError(
                        "COLUMN_DENIED",
                        f"Restricted column(s) {sorted(blocked)} cannot be referenced.",
                    )
                if any_allowlisted:
                    # Resolve unqualified columns against schema_map; fail closed if disallowed
                    for col_name in cols:
                        owners = [
                            t
                            for t in inspection.referenced_tables
                            if t in schema_map
                            and any(c.name.lower() == col_name for c in schema_map[t].columns)
                        ]
                        if not owners:
                            raise PolicyViolationError(
                                "COLUMN_NOT_ALLOWLISTED",
                                f"Unqualified column '{col_name}' could not be verified against allowlist.",
                            )
                        for owner in owners:
                            owner_acc = access_by_table.get(owner)
                            if (
                                owner_acc is not None
                                and owner_acc.allowed_columns is not None
                                and col_name not in owner_acc.allowed_columns
                            ):
                                raise PolicyViolationError(
                                    "COLUMN_NOT_ALLOWLISTED",
                                    f"Column '{col_name}' is not allowlisted on '{owner}'.",
                                )
                continue

            opt_acc = access_by_table.get(tbl_key)
            if opt_acc is None:
                continue
            blocked = cols.intersection(opt_acc.denied_columns)
            if blocked:
                raise PolicyViolationError(
                    "COLUMN_DENIED",
                    f"Access to restricted column(s) {sorted(blocked)} on '{tbl_key}' is denied.",
                )
            if opt_acc.allowed_columns is not None:
                disallowed = cols - opt_acc.allowed_columns
                if disallowed:
                    raise PolicyViolationError(
                        "COLUMN_NOT_ALLOWLISTED",
                        f"Column(s) {sorted(disallowed)} are not allowlisted on '{tbl_key}'.",
                    )

    def _enforce_and_track_masked_columns(
        self,
        root: exp.Expr,
        access_by_table: dict[str, EffectiveTableAccess],
        referenced_tables: tuple[str, ...],
    ) -> dict[str, MaskStrategy]:
        """
        1. Block masked PII columns in WHERE/HAVING/ORDER BY/GROUP BY or inside string/slice
           expressions (prevents raw PII exfiltration via `SUBSTR(email, 1, 100)` or `WHERE email LIKE 'a%'`).
        2. Track output aliases (`SELECT email AS contact`) so `mask_rows` masks aliased columns too!
        """
        all_masked: dict[str, MaskStrategy] = {}
        for acc in access_by_table.values():
            for col_name, strat in acc.masked_columns.items():
                if col_name in all_masked:
                    all_masked[col_name] = _stricter_mask(all_masked[col_name], strat)
                else:
                    all_masked[col_name] = strat

        if not all_masked:
            return {}

        output_masks: dict[str, MaskStrategy] = dict(all_masked)

        # Check all SELECT scopes for unsafe masked-column usage & output aliases
        for sel in root.find_all(exp.Select):
            # Map aliases local to this SELECT
            alias_to_table = self._scope_alias_map(sel, access_by_table)

            def _col_mask_strategy(
                col: exp.Column, scope_map: dict[str, str] = alias_to_table
            ) -> MaskStrategy | None:
                cname = (col.name or "").lower()
                qual = (col.table or "").lower()
                if qual and qual in scope_map:
                    tname = scope_map[qual]
                    acc = access_by_table.get(tname)
                    return acc.masked_columns.get(cname) if acc else None
                if len(referenced_tables) == 1:
                    acc = access_by_table.get(referenced_tables[0])
                    return acc.masked_columns.get(cname) if acc else None
                return all_masked.get(cname)

            # Block masked columns in WHERE / HAVING / GROUP BY / ORDER BY
            for clause_key in ("where", "having", "group", "order"):
                clause = sel.args.get(clause_key)
                if clause is None:
                    continue
                for col in clause.find_all(exp.Column):
                    if _col_mask_strategy(col) is not None:
                        raise PolicyViolationError(
                            "MASKED_COLUMN_IN_PREDICATE",
                            f"Masked PII column '{col.name}' cannot be used in {clause_key.upper()} clauses.",
                        )

            # Inspect SELECT projections: track aliases & reject expression transforms on masked columns
            for proj in sel.expressions:
                inner = proj.this if isinstance(proj, exp.Alias) else proj
                out_name = (
                    proj.alias.lower()
                    if isinstance(proj, exp.Alias) and proj.alias
                    else (inner.name.lower() if isinstance(inner, exp.Column) else "")
                )
                if isinstance(inner, exp.Column):
                    opt_strat = _col_mask_strategy(inner)
                    if opt_strat is not None and out_name:
                        if out_name in output_masks:
                            output_masks[out_name] = _stricter_mask(
                                output_masks[out_name], opt_strat
                            )
                        else:
                            output_masks[out_name] = opt_strat
                else:
                    # Non-trivial expression wrapping a masked column (e.g. SUBSTR(email, 1, 5), email || '')
                    # Allow only COUNT(col) / COUNT(DISTINCT col) which cannot reveal PII text
                    if isinstance(inner, exp.Count):
                        continue
                    for col in inner.find_all(exp.Column):
                        if _col_mask_strategy(col) is not None:
                            raise PolicyViolationError(
                                "MASKED_COLUMN_IN_EXPRESSION",
                                f"Masked PII column '{col.name}' cannot be transformed inside SQL expressions.",
                            )

        return output_masks

    def _scope_alias_map(
        self, scope_node: exp.Expr, access_by_table: dict[str, EffectiveTableAccess]
    ) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for tbl in self._direct_scope_tables(scope_node):
            tname = (tbl.name or "").lower()
            if tname in access_by_table:
                mapping[tname] = tname
                if tbl.alias:
                    mapping[tbl.alias.lower()] = tname
        return mapping

    def _expand_select_star(
        self,
        root: exp.Expr,
        access_by_table: dict[str, EffectiveTableAccess],
        schema_map: dict[str, TableSchema],
        cte_names: frozenset[str],
    ) -> None:
        """Replace SELECT * / alias.* with explicit non-denied columns on restricted physical tables."""
        needs_expansion = any(
            acc.denied_columns or acc.allowed_columns is not None
            for acc in access_by_table.values()
        )
        if not needs_expansion:
            return

        for select_node in root.find_all(exp.Select):
            scope_tables: list[tuple[str, str]] = []
            has_derived_or_cte_source = False
            for tbl in self._direct_scope_tables(select_node):
                tname = (tbl.name or "").lower()
                if tname in access_by_table:
                    alias = tbl.alias or tbl.name
                    scope_tables.append((tname, alias))
                elif tname in cte_names:
                    has_derived_or_cte_source = True

            # Check if FROM/JOIN contains a derived subquery (SELECT * FROM (SELECT ...))
            from_clause = select_node.args.get("from_") or select_node.args.get("from")
            if (
                from_clause is not None
                and isinstance(from_clause.this, exp.Subquery)
                and isinstance(from_clause.this.this, (exp.Select, exp.Union))
            ):
                has_derived_or_cte_source = True

            new_expressions: list[exp.Expr] = []
            modified = False
            for expr in select_node.expressions:
                if isinstance(expr, exp.Star):
                    # If this SELECT reads ONLY from a CTE/derived subquery (whose inner SELECT was
                    # already expanded & policy-checked), leave outer SELECT * intact!
                    if not scope_tables and has_derived_or_cte_source:
                        new_expressions.append(expr)
                        continue
                    if not scope_tables:
                        raise PolicyViolationError(
                            "SELECT_STAR_DENIED",
                            "SELECT * cannot be expanded safely for unresolved table sources.",
                        )
                    modified = True
                    for tname, alias in scope_tables:
                        new_expressions.extend(
                            self._allowed_column_exprs(
                                tname, alias, access_by_table[tname], schema_map
                            )
                        )
                elif isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
                    qual = (expr.table or "").lower()
                    matched_pair = next(
                        ((t, a) for t, a in scope_tables if a.lower() == qual or t == qual),
                        None,
                    )
                    if matched_pair is not None:
                        modified = True
                        tname, alias = matched_pair
                        new_expressions.extend(
                            self._allowed_column_exprs(
                                tname, alias, access_by_table[tname], schema_map
                            )
                        )
                    elif has_derived_or_cte_source:
                        new_expressions.append(expr)
                    else:
                        # Fail closed: unknown qualifier.* cannot bypass column restrictions
                        raise PolicyViolationError(
                            "SELECT_STAR_DENIED",
                            f"Wildcard '{qual}.*' could not be resolved safely.",
                        )
                else:
                    new_expressions.append(expr)

            if modified:
                if not new_expressions:
                    raise PolicyViolationError(
                        "SELECT_STAR_DENIED",
                        "SELECT * expanded to zero permitted columns.",
                    )
                select_node.set("expressions", new_expressions)

    def _allowed_column_exprs(
        self,
        table_name: str,
        alias: str,
        access: EffectiveTableAccess,
        schema_map: dict[str, TableSchema],
    ) -> list[exp.Expr]:
        schema = schema_map.get(table_name)
        if schema is None:
            raise PolicyViolationError(
                "SELECT_STAR_DENIED",
                f"SELECT * is blocked on restricted table '{table_name}'; specify permitted columns explicitly.",
            )
        cols: list[exp.Expr] = []
        for col in schema.columns:
            cl = col.name.lower()
            if cl in access.denied_columns:
                continue
            if access.allowed_columns is not None and cl not in access.allowed_columns:
                continue
            cols.append(exp.column(col.name, table=alias))
        return cols

    def _resolve_rls_predicate_ast(
        self, template: str, identity: UserIdentity, table_alias: str | None
    ) -> tuple[exp.Expr, str]:
        """Parse an RLS predicate template and bind user identity claims safely as AST literals."""
        # Unpack raw claims FIRST so normalized identity attributes cannot be shadowed
        claim_values: dict[str, Any] = {
            **identity.claims,
            "subject": identity.subject,
            "email": identity.email,
            "department": identity.department,
            "tenant_id": identity.tenant_id,
        }
        try:
            pred_ast = sqlglot.parse_one(template, read=self._sg_dialect)
        except Exception as exc:
            raise PolicyViolationError(
                "INVALID_RLS_POLICY", f"Malformed RLS predicate '{template}': {exc}"
            ) from exc

        for placeholder in list(pred_ast.find_all(exp.Placeholder)):
            key = str(placeholder.name or placeholder.this or "").lstrip(":")
            if key not in claim_values or claim_values[key] is None:
                raise PolicyViolationError(
                    "MISSING_RLS_CLAIM",
                    f"Required identity claim '{key}' is missing for Row-Level Security enforcement.",
                )
            val = claim_values[key]
            literal_node: exp.Expr
            if isinstance(val, bool):
                literal_node = exp.Boolean(this=val)
            elif isinstance(val, (int, float)):
                literal_node = exp.Literal.number(val)
            else:
                literal_node = exp.Literal.string(str(val))
            placeholder.replace(literal_node)

        if table_alias:
            for col in pred_ast.find_all(exp.Column):
                if not col.table:
                    col.set("table", exp.to_identifier(table_alias))

        return pred_ast, pred_ast.sql(dialect=self._sg_dialect)

    def _collect_tables_in_from_expr(self, node: exp.Expr | None) -> list[exp.Table]:
        """
        Recursively extract physical Table nodes from FROM/JOIN expressions,
        including parenthesized JOIN trees `FROM (employees e JOIN departments d ON ...)`,
        WITHOUT descending into nested SELECT/UNION subqueries.
        """
        if node is None:
            return []
        if isinstance(node, exp.Table):
            return [node]
        if isinstance(node, exp.Subquery):
            # Parenthesized JOIN tree (e.g. `FROM (a JOIN b ON ...)`) wraps a Table/Join, NOT a Select
            if isinstance(node.this, (exp.Select, exp.Union)):
                return []
            found = self._collect_tables_in_from_expr(node.this)
            for join in node.args.get("joins") or []:
                found.extend(self._collect_tables_in_from_expr(join.this))
            return found
        if isinstance(node, exp.Join):
            return self._collect_tables_in_from_expr(node.this)
        return []

    def _direct_scope_tables(self, scope_node: exp.Expr) -> list[exp.Table]:
        """Return Table nodes directly referenced by a SELECT/UPDATE/DELETE scope (including parenthesized JOINs)."""
        tables: list[exp.Table] = []
        if isinstance(scope_node, exp.Select):
            from_clause = scope_node.args.get("from_") or scope_node.args.get("from")
            if from_clause is not None:
                tables.extend(self._collect_tables_in_from_expr(from_clause.this))
            for join in scope_node.args.get("joins") or []:
                tables.extend(self._collect_tables_in_from_expr(join.this))
        elif isinstance(scope_node, (exp.Update, exp.Delete)):
            if isinstance(scope_node.this, exp.Table):
                tables.append(scope_node.this)
            for join in scope_node.args.get("joins") or []:
                tables.extend(self._collect_tables_in_from_expr(join.this))
        return tables

    def _inject_query_rls(
        self,
        root: exp.Expr,
        access_by_table: dict[str, EffectiveTableAccess],
        identity: UserIdentity,
        applied_rls: list[str],
    ) -> None:
        """Inject RLS predicates into every SELECT, UPDATE, and DELETE scope in the AST."""
        scopes: list[exp.Expr] = [
            *root.find_all(exp.Select),
            *root.find_all(exp.Update),
            *root.find_all(exp.Delete),
        ]
        for scope in scopes:
            scope_tables = self._direct_scope_tables(scope)
            predicates_to_and: list[exp.Expr] = []
            for tbl in scope_tables:
                tname = (tbl.name or "").lower()
                acc = access_by_table.get(tname)
                if acc is None or not acc.rls_predicates:
                    continue
                alias = tbl.alias or tbl.name
                role_preds: list[exp.Expr] = []
                for tmpl in acc.rls_predicates:
                    p_ast, p_sql = self._resolve_rls_predicate_ast(tmpl, identity, alias)
                    role_preds.append(p_ast)
                    applied_rls.append(f"{tname}: {p_sql}")
                combined = role_preds[0]
                for extra in role_preds[1:]:
                    combined = exp.Or(
                        this=exp.Paren(this=combined), expression=exp.Paren(this=extra)
                    )
                predicates_to_and.append(combined)

            if predicates_to_and:
                rls_conj = predicates_to_and[0]
                for extra in predicates_to_and[1:]:
                    rls_conj = exp.And(
                        this=exp.Paren(this=rls_conj), expression=exp.Paren(this=extra)
                    )

                existing_where = scope.args.get("where")
                if existing_where is not None and existing_where.this is not None:
                    merged = exp.And(
                        this=exp.Paren(this=existing_where.this),
                        expression=exp.Paren(this=rls_conj),
                    )
                    existing_where.set("this", merged)
                else:
                    scope.set("where", exp.Where(this=rls_conj))

    def _extract_rls_equality_pairs(
        self,
        acc: EffectiveTableAccess,
        identity: UserIdentity,
        applied_rls: list[str] | None = None,
    ) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        for tmpl in acc.rls_predicates:
            p_ast, p_sql = self._resolve_rls_predicate_ast(tmpl, identity, None)
            if applied_rls is not None:
                applied_rls.append(f"{acc.table} (write RLS check): {p_sql}")
            if (
                isinstance(p_ast, exp.EQ)
                and isinstance(p_ast.this, exp.Column)
                and isinstance(p_ast.expression, exp.Literal)
            ):
                pairs.append((p_ast.this.name.lower(), str(p_ast.expression.this)))
            else:
                raise PolicyViolationError(
                    "COMPLEX_WRITE_RLS",
                    f"Writes on '{acc.table}' require simple equality RLS predicate for verification.",
                )
        return pairs

    def _enforce_update_rls_columns(
        self,
        root: exp.Expr,
        access_by_table: dict[str, EffectiveTableAccess],
        identity: UserIdentity,
    ) -> None:
        """Prevent UPDATE from modifying an RLS-governed discriminator column out of scope."""
        if not isinstance(root, exp.Update) or not isinstance(root.this, exp.Table):
            return
        tname = (root.this.name or "").lower()
        acc = access_by_table.get(tname)
        if acc is None or not acc.rls_predicates:
            return
        required_pairs = self._extract_rls_equality_pairs(acc, identity)
        rls_cols = {col for col, _ in required_pairs}
        allowed_vals_by_col: dict[str, set[str]] = {}
        for col, val in required_pairs:
            allowed_vals_by_col.setdefault(col, set()).add(val)

        for assignment in root.expressions or []:
            if isinstance(assignment, exp.EQ) and isinstance(assignment.this, exp.Column):
                col_l = assignment.this.name.lower()
                if col_l in rls_cols:
                    rhs = assignment.expression
                    if not (
                        isinstance(rhs, exp.Literal)
                        and str(rhs.this) in allowed_vals_by_col.get(col_l, set())
                    ):
                        raise PolicyViolationError(
                            "UPDATE_RLS_COLUMN_FORBIDDEN",
                            f"Modifying RLS-governed column '{col_l}' on '{tname}' out of your authorized scope is forbidden.",
                        )

    def _enforce_insert_rls(
        self,
        root: exp.Expr,
        access_by_table: dict[str, EffectiveTableAccess],
        identity: UserIdentity,
        applied_rls: list[str],
    ) -> None:
        """
        For INSERT on an RLS-governed table (both VALUES and INSERT ... SELECT),
        statically verify every inserted row's RLS column matches the caller's bound claim.
        """
        if not isinstance(root, exp.Insert):
            return
        target = root.this
        col_names: list[str] = []
        if isinstance(target, exp.Schema):
            tbl = target.this
            col_names = [
                c.name.lower() for c in target.expressions if isinstance(c, exp.Identifier)
            ]
        elif isinstance(target, exp.Table):
            tbl = target
        else:
            raise PolicyViolationError("INVALID_INSERT", "INSERT target could not be resolved.")

        tname = (tbl.name or "").lower()
        acc = access_by_table.get(tname)
        if acc is None or not acc.rls_predicates:
            # Even if target has no RLS, still inject RLS into any inner SELECT source
            self._inject_query_rls(root, access_by_table, identity, applied_rls)
            return

        required_pairs = self._extract_rls_equality_pairs(acc, identity, applied_rls)

        if not col_names:
            raise PolicyViolationError(
                "INSERT_COLUMNS_REQUIRED",
                f"INSERT into RLS-protected table '{tname}' must explicitly specify column names.",
            )

        values_expr = root.expression
        if isinstance(values_expr, exp.Values):
            for tup in values_expr.expressions:
                if not isinstance(tup, exp.Tuple) or len(tup.expressions) != len(col_names):
                    raise PolicyViolationError(
                        "INSERT_VALUE_MISMATCH",
                        "INSERT VALUES tuple length does not match specified columns.",
                    )
                row_map = dict(zip(col_names, tup.expressions, strict=False))
                matched_any = any(
                    isinstance(row_map.get(req_col), exp.Literal)
                    and str(row_map[req_col].this) == req_val
                    for req_col, req_val in required_pairs
                )
                if not matched_any:
                    raise PolicyViolationError(
                        "INSERT_RLS_VIOLATION",
                        f"INSERT into '{tname}' violates Row-Level Security scope for user '{identity.subject}'.",
                    )
        elif isinstance(values_expr, exp.Select):
            # Verify inner SELECT projects a constant literal matching the caller's RLS claim
            projections = values_expr.expressions
            if len(projections) != len(col_names):
                raise PolicyViolationError(
                    "INSERT_RLS_VIOLATION",
                    f"INSERT ... SELECT into RLS-protected table '{tname}' must project exact matching columns.",
                )
            proj_map: dict[str, exp.Expr] = {}
            for cname, proj in zip(col_names, projections, strict=False):
                proj_map[cname] = proj.this if isinstance(proj, exp.Alias) else proj
            matched_any = any(
                isinstance(proj_map.get(req_col), exp.Literal)
                and str(proj_map[req_col].this) == req_val
                for req_col, req_val in required_pairs
            )
            if not matched_any:
                raise PolicyViolationError(
                    "INSERT_RLS_VIOLATION",
                    f"INSERT ... SELECT into '{tname}' must explicitly project your authorized RLS literal.",
                )
            self._inject_query_rls(values_expr, access_by_table, identity, applied_rls)
        else:
            raise PolicyViolationError(
                "INSERT_RLS_VIOLATION",
                f"Complex INSERT source into RLS-protected table '{tname}' is forbidden.",
            )

    def mask_rows(
        self,
        rows: list[dict[str, Any]],
        masked_columns_by_table: dict[str, dict[str, MaskStrategy]],
        *,
        output_column_masks: dict[str, MaskStrategy] | None = None,
    ) -> list[dict[str, Any]]:
        """Deterministically redact, hash, or mask PII columns (including aliases) using strictest strategy."""
        if not rows:
            return rows

        col_strategies: dict[str, MaskStrategy] = {}
        for table_masks in masked_columns_by_table.values():
            for col, strat in table_masks.items():
                cl = col.lower()
                col_strategies[cl] = (
                    _stricter_mask(col_strategies[cl], strat) if cl in col_strategies else strat
                )
        if output_column_masks:
            for col, strat in output_column_masks.items():
                cl = col.lower()
                col_strategies[cl] = (
                    _stricter_mask(col_strategies[cl], strat) if cl in col_strategies else strat
                )

        if not col_strategies:
            return rows

        masked_rows: list[dict[str, Any]] = []
        for row in rows:
            new_row: dict[str, Any] = {}
            for k, v in row.items():
                opt_strat = col_strategies.get(k.lower())
                if opt_strat is None:
                    new_row[k] = v
                elif opt_strat == MaskStrategy.DROP:
                    continue
                else:
                    new_row[k] = _apply_mask(v, opt_strat)
            masked_rows.append(new_row)
        return masked_rows


def _apply_mask(value: Any, strategy: MaskStrategy) -> Any:
    if value is None:
        return None
    text_val = str(value)
    if strategy == MaskStrategy.REDACT:
        return "[REDACTED]"
    if strategy == MaskStrategy.HASH:
        digest = hashlib.sha256(text_val.encode()).hexdigest()[:12]
        return f"sha256:{digest}"
    if strategy == MaskStrategy.PARTIAL_EMAIL:
        if "@" in text_val:
            local, domain = text_val.split("@", 1)
            prefix = local[:1] if local else "*"
            return f"{prefix}***@{domain}"
        return "***"
    if strategy == MaskStrategy.LAST4:
        return f"***-{text_val[-4:]}" if len(text_val) >= 4 else "****"
    return "[REDACTED]"
