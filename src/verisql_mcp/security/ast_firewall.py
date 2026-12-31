"""Deterministic sqlglot-based SQL AST Security Firewall."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import Scope, build_scope

from verisql_mcp.models import OperationType, SqlDialect

MAX_SQL_LENGTH = 32_768
MAX_AST_NODES = 2_000
MAX_SUBQUERY_DEPTH = 5
MAX_JOIN_COUNT = 8

# Dangerous / administrative / file / timing / network SQL functions across dialects
FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "pg_try_advisory_lock",
        "pg_notify",
        "sleep",
        "benchmark",
        "get_lock",
        "release_lock",
        "is_free_lock",
        "is_used_lock",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_ls_logdir",
        "pg_ls_waldir",
        "pg_ls_tmpdir",
        "pg_stat_file",
        "pg_current_logfile",
        "pg_tablespace_location",
        "pg_execute_server_program",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "current_setting",
        "set_config",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "lo_unlink",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_connect_u",
        "load_file",
        "load_extension",
        "xp_cmdshell",
        "sp_executesql",
        "openrowset",
        "opendatasource",
        "openquery",
        "extractvalue",
        "updatexml",
        "sys_eval",
        "sys_exec",
        "randomblob",
        "zeroblob",
        "fts3_tokenizer",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "database_to_xml",
        "schema_to_xml",
        "copy_to",
    }
)

FORBIDDEN_FUNCTION_PREFIXES: tuple[str, ...] = ("pragma_", "sqlite_")

# Protected system schemas & internal tables
FORBIDDEN_SCHEMAS: frozenset[str] = frozenset(
    {
        "pg_catalog",
        "information_schema",
        "mysql",
        "performance_schema",
        "sys",
        "pg_toast",
    }
)

FORBIDDEN_TABLES: frozenset[str] = frozenset(
    {
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "sqlite_temp_schema",
        "pg_shadow",
        "pg_authid",
        "pg_roles",
        "pg_user",
        "pg_stat_activity",
    }
)

# Node types that are ALWAYS forbidden anywhere in an AST
_ALWAYS_FORBIDDEN_NODE_TYPES: tuple[type[exp.Expr], ...] = tuple(
    cls
    for cls in (
        getattr(exp, "Drop", None),
        getattr(exp, "Alter", None),
        getattr(exp, "Create", None),
        getattr(exp, "TruncateTable", None),
        getattr(exp, "Grant", None),
        getattr(exp, "Revoke", None),
        getattr(exp, "Command", None),
        getattr(exp, "Pragma", None),
        getattr(exp, "Attach", None),
        getattr(exp, "Detach", None),
        getattr(exp, "Copy", None),
        getattr(exp, "Transaction", None),
        getattr(exp, "Commit", None),
        getattr(exp, "Rollback", None),
        getattr(exp, "Set", None),
        getattr(exp, "Use", None),
        getattr(exp, "Merge", None),
        getattr(exp, "LoadData", None),
        getattr(exp, "Into", None),
        getattr(exp, "Lock", None),
        getattr(exp, "Export", None),
        getattr(exp, "OnConflict", None),
        getattr(exp, "SessionParameter", None),
    )
    if cls is not None
)


class SQLFirewallError(ValueError):
    """Raised when a SQL statement violates deterministic AST firewall rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ASTInspectionResult:
    """Verified AST analysis output returned by SqlAstFirewall."""

    ast: exp.Expr
    operation: OperationType
    canonical_sql: str
    ast_sha256: str
    referenced_tables: tuple[str, ...]
    target_table: str | None
    referenced_columns: dict[str, set[str]] = field(default_factory=dict)
    has_select_star: bool = False
    has_cartesian_join: bool = False
    cte_names: frozenset[str] = field(default_factory=frozenset)


def _dialect_to_sqlglot(dialect: SqlDialect) -> str:
    if dialect == SqlDialect.POSTGRES:
        return "postgres"
    if dialect == SqlDialect.MYSQL:
        return "mysql"
    return "sqlite"


def _literal_value(lit: exp.Literal) -> float | str:
    if lit.is_number:
        try:
            return float(lit.this)
        except ValueError:
            return str(lit.this)
    return str(lit.this)


def _eval_constant_value(node: exp.Expr | None) -> tuple[bool, Any]:
    """
    Recursively fold constant expressions (literals, unary neg, arithmetic, CAST,
    CASE, COALESCE) to detect arithmetic/expression tautologies like `1 + 1 = 2`.
    Returns (is_constant, value).
    """
    if node is None:
        return False, None
    if isinstance(node, exp.Paren):
        return _eval_constant_value(node.this)
    if isinstance(node, exp.Null):
        return True, None
    if isinstance(node, exp.Boolean):
        return True, bool(node.this)
    if isinstance(node, exp.Literal):
        return True, _literal_value(node)
    if isinstance(node, exp.Neg):
        ok, val = _eval_constant_value(node.this)
        if ok and isinstance(val, (int, float)):
            return True, -val
        return False, None
    if isinstance(node, (exp.Add, exp.Sub, exp.Mul, exp.Div)):
        ok_l, lv = _eval_constant_value(node.this)
        ok_r, rv = _eval_constant_value(node.expression)
        if ok_l and ok_r and isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
            if isinstance(node, exp.Add):
                return True, lv + rv
            if isinstance(node, exp.Sub):
                return True, lv - rv
            if isinstance(node, exp.Mul):
                return True, lv * rv
            if isinstance(node, exp.Div) and rv != 0:
                return True, lv / rv
        return False, None
    if isinstance(node, exp.Cast):
        ok, val = _eval_constant_value(node.this)
        if ok:
            return True, val
        return False, None
    if isinstance(node, exp.Coalesce):
        args = [node.this, *(node.expressions or [])]
        for arg in args:
            ok, val = _eval_constant_value(arg)
            if not ok:
                return False, None
            if val is not None:
                return True, val
        return True, None
    if isinstance(node, exp.Case):
        for if_node in node.args.get("ifs") or []:
            cond_truth = _eval_constant_truth(if_node.this)
            if cond_truth is None:
                return False, None
            if cond_truth is True:
                return _eval_constant_value(if_node.args.get("true"))
        default_node = node.args.get("default")
        if default_node is not None:
            return _eval_constant_value(default_node)
        return True, None
    return False, None


def _eval_constant_truth(node: exp.Expr | None) -> bool | None:
    """
    Evaluate whether a boolean expression is statically always True, always False,
    or data-dependent (None). Used to deterministically block tautological WHERE clauses.
    """
    if node is None:
        return None
    if isinstance(node, exp.Paren):
        return _eval_constant_truth(node.this)
    if isinstance(node, exp.Boolean):
        return bool(node.this)
    if isinstance(node, exp.Literal):
        if node.is_number:
            try:
                return float(node.this) != 0.0
            except ValueError:
                return None
        return bool(node.this)
    if isinstance(node, exp.Not):
        inner = _eval_constant_truth(node.this)
        return None if inner is None else (not inner)
    if isinstance(node, exp.And):
        left = _eval_constant_truth(node.this)
        right = _eval_constant_truth(node.expression)
        if left is False or right is False:
            return False
        if left is True and right is True:
            return True
        return None
    if isinstance(node, exp.Or):
        left = _eval_constant_truth(node.this)
        right = _eval_constant_truth(node.expression)
        if left is True or right is True:
            return True
        if left is False and right is False:
            return False
        return None
    if isinstance(node, exp.Exists):
        # EXISTS (SELECT 1) with no FROM table is always True
        inner_q = node.this
        if isinstance(inner_q, exp.Subquery):
            inner_q = inner_q.this
        if (
            isinstance(inner_q, exp.Select)
            and inner_q.args.get("from_") is None
            and inner_q.args.get("from") is None
        ):
            where_n = inner_q.args.get("where")
            if where_n is None or _eval_constant_truth(where_n.this) is True:
                return True
        return None
    if isinstance(node, exp.Is):
        ok_l, lv = _eval_constant_value(node.this)
        if isinstance(node.expression, exp.Null) and ok_l:
            return lv is None
        return None
    if isinstance(node, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
        left_n = node.this
        right_n = node.expression
        # Self-comparison like col = col or col >= col
        if (
            isinstance(left_n, exp.Column)
            and isinstance(right_n, exp.Column)
            and left_n.sql().lower() == right_n.sql().lower()
        ):
            if isinstance(node, (exp.EQ, exp.GTE, exp.LTE)):
                return True
            if isinstance(node, (exp.NEQ, exp.GT, exp.LT)):
                return False
        ok_l, lv = _eval_constant_value(left_n)
        ok_r, rv = _eval_constant_value(right_n)
        if ok_l and ok_r and lv is not None and rv is not None:
            if isinstance(node, exp.EQ):
                return bool(lv == rv)
            if isinstance(node, exp.NEQ):
                return bool(lv != rv)
            try:
                if isinstance(node, exp.GT):
                    return bool(lv > rv)
                if isinstance(node, exp.GTE):
                    return bool(lv >= rv)
                if isinstance(node, exp.LT):
                    return bool(lv < rv)
                if isinstance(node, exp.LTE):
                    return bool(lv <= rv)
            except TypeError:
                return None
    if isinstance(node, exp.In):
        ok_l, lv = _eval_constant_value(node.this)
        if ok_l and node.expressions:
            folded = [_eval_constant_value(e) for e in node.expressions]
            if all(ok for ok, _ in folded):
                return any(lv == rv for _, rv in folded)
    # Constant expression directly in boolean context (e.g. WHERE 1 + 1)
    ok_c, cv = _eval_constant_value(node)
    if ok_c:
        return bool(cv)
    return None


def _is_weak_predicate(expr: exp.Expr | None) -> bool:
    """
    Detect overly broad predicates (`col IS NOT NULL`, `col LIKE '%'`, `col GLOB '*'`,
    `col REGEXP '.*'`) both standalone AND combined via OR/AND without selective filters.
    """
    if expr is None:
        return True
    inner = expr
    while isinstance(inner, exp.Paren):
        inner = inner.this
    if isinstance(inner, exp.Or):
        # If EITHER side of OR is weak/overbroad, the whole OR matches almost everything
        return _is_weak_predicate(inner.this) or _is_weak_predicate(inner.expression)
    if isinstance(inner, exp.And):
        # Only weak if BOTH sides are weak (e.g. id IS NOT NULL AND name LIKE '%')
        return _is_weak_predicate(inner.this) and _is_weak_predicate(inner.expression)
    if (
        isinstance(inner, exp.Not)
        and isinstance(inner.this, exp.Is)
        and isinstance(inner.this.expression, exp.Null)
    ):
        return True
    if isinstance(inner, (exp.Like, exp.ILike)):
        pat = inner.expression
        if isinstance(pat, exp.Literal) and isinstance(pat.this, str):
            stripped = pat.this.strip("%")
            if stripped == "" or set(stripped) <= {"_"}:
                return True
    if isinstance(inner, exp.Glob):
        pat = inner.expression
        if isinstance(pat, exp.Literal) and isinstance(pat.this, str) and pat.this.strip("*") == "":
            return True
    if isinstance(inner, exp.RegexpLike):
        pat = inner.expression
        if (
            isinstance(pat, exp.Literal)
            and isinstance(pat.this, str)
            and pat.this in (".*", ".+", "^.*$")
        ):
            return True
    return False


class SqlAstFirewall:
    """Deterministic zero-trust SQL AST inspector and validator."""

    def __init__(
        self,
        dialect: SqlDialect,
        *,
        allow_recursive_cte: bool = False,
        allowed_schemas: set[str] | None = None,
        max_nodes: int = MAX_AST_NODES,
        max_subquery_depth: int = MAX_SUBQUERY_DEPTH,
        max_joins: int = MAX_JOIN_COUNT,
    ) -> None:
        self.dialect = dialect
        self._sg_dialect = _dialect_to_sqlglot(dialect)
        self.allow_recursive_cte = allow_recursive_cte
        self.allowed_schemas = {s.lower() for s in (allowed_schemas or set())}
        self.max_nodes = max_nodes
        self.max_subquery_depth = max_subquery_depth
        self.max_joins = max_joins

    def inspect(
        self,
        sql: str,
        *,
        allowed_operations: set[OperationType] | None = None,
    ) -> ASTInspectionResult:
        """Parse and deterministically inspect SQL; raise SQLFirewallError on any violation."""
        if not isinstance(sql, str) or not sql.strip():
            raise SQLFirewallError("EMPTY_SQL", "SQL statement must not be empty.")
        if "\x00" in sql:
            raise SQLFirewallError("NULL_BYTE", "Null bytes are forbidden in SQL input.")
        if len(sql) > MAX_SQL_LENGTH:
            raise SQLFirewallError(
                "SQL_TOO_LONG",
                f"SQL statement exceeds maximum length of {MAX_SQL_LENGTH} characters.",
            )

        try:
            statements = [s for s in sqlglot.parse(sql, read=self._sg_dialect) if s is not None]
        except SqlglotError as exc:
            raise SQLFirewallError("PARSE_ERROR", f"Invalid SQL syntax: {exc}") from exc

        if len(statements) == 0:
            raise SQLFirewallError("EMPTY_SQL", "No executable SQL statement found.")
        if len(statements) > 1:
            raise SQLFirewallError(
                "MULTI_STATEMENT",
                "Stacked / multi-statement SQL queries are strictly forbidden.",
            )

        root = statements[0]
        operation = self._classify_root(root)

        if allowed_operations is not None and operation not in allowed_operations:
            allowed_str = ", ".join(sorted(op.value.upper() for op in allowed_operations))
            raise SQLFirewallError(
                "OPERATION_NOT_ALLOWED",
                f"Operation {operation.value.upper()} is not permitted here (allowed: {allowed_str}).",
            )

        # Collect CTE names cleanly
        cte_names: set[str] = set()
        for cte in root.find_all(exp.CTE):
            alias = cte.alias
            if alias:
                cte_names.add(alias.lower())

        # Deep AST walk checks
        join_count = 0
        for node_count, node in enumerate(root.walk(), start=1):
            if node_count > self.max_nodes:
                raise SQLFirewallError(
                    "AST_TOO_COMPLEX",
                    f"SQL AST exceeds complexity budget ({self.max_nodes} nodes).",
                )

            # 1. Block always-forbidden AST node types anywhere in tree
            if isinstance(node, _ALWAYS_FORBIDDEN_NODE_TYPES):
                raise SQLFirewallError(
                    "FORBIDDEN_CONSTRUCT",
                    f"SQL construct '{type(node).__name__}' is strictly forbidden.",
                )

            # 2. Block write-inside-CTE or nested mutation bypasses
            if node is not root and isinstance(node, (exp.Insert, exp.Update, exp.Delete)):
                raise SQLFirewallError(
                    "NESTED_MUTATION",
                    f"Nested data-modifying statement '{type(node).__name__}' inside CTE/subquery is forbidden.",
                )

            # 3. Block recursive CTEs unless explicitly enabled (DoS protection)
            if (
                isinstance(node, exp.With)
                and node.args.get("recursive")
                and not self.allow_recursive_cte
            ):
                raise SQLFirewallError(
                    "RECURSIVE_CTE_BLOCKED",
                    "WITH RECURSIVE queries are disabled to prevent resource exhaustion.",
                )

            # 4. Block forbidden SQL functions and table-valued pragma_* / sqlite_* functions
            if isinstance(node, exp.Anonymous):
                fn_name = (node.name or "").lower()
                if fn_name in FORBIDDEN_FUNCTIONS or fn_name.startswith(
                    FORBIDDEN_FUNCTION_PREFIXES
                ):
                    raise SQLFirewallError(
                        "FORBIDDEN_FUNCTION",
                        f"SQL function '{fn_name}' is forbidden by security policy.",
                    )
            elif isinstance(node, exp.Func):
                fn_name = (node.sql_name() or "").lower()
                if fn_name in FORBIDDEN_FUNCTIONS or fn_name.startswith(
                    FORBIDDEN_FUNCTION_PREFIXES
                ):
                    raise SQLFirewallError(
                        "FORBIDDEN_FUNCTION",
                        f"SQL function '{fn_name}' is forbidden by security policy.",
                    )

            # 5. Block table-valued functions in FROM/JOIN (e.g. pragma_table_info(...))
            if isinstance(node, exp.Table) and isinstance(node.this, (exp.Anonymous, exp.Func)):
                raise SQLFirewallError(
                    "FORBIDDEN_TABLE_FUNCTION",
                    "Table-valued functions are forbidden in FROM/JOIN clauses.",
                )

            # 6. Count joins & block NATURAL JOIN
            if isinstance(node, exp.Join):
                join_count += 1
                if join_count > self.max_joins:
                    raise SQLFirewallError(
                        "TOO_MANY_JOINS",
                        f"Query exceeds maximum allowed JOIN count ({self.max_joins}).",
                    )
                kind = str(node.args.get("kind") or "").upper()
                method = str(node.args.get("method") or "").upper()
                if kind == "NATURAL" or method == "NATURAL":
                    raise SQLFirewallError(
                        "NATURAL_JOIN_BLOCKED",
                        "NATURAL JOIN is forbidden; specify explicit JOIN ON conditions.",
                    )

            # 7. Check schema/table references
            if isinstance(node, exp.Table):
                catalog_name = (node.catalog or "").lower()
                schema_name = (node.db or "").lower()
                table_name = (node.name or "").lower()
                if catalog_name:
                    raise SQLFirewallError(
                        "FORBIDDEN_SCHEMA",
                        f"Cross-catalog reference '{catalog_name}' is forbidden.",
                    )
                if schema_name:
                    if schema_name in FORBIDDEN_SCHEMAS:
                        raise SQLFirewallError(
                            "FORBIDDEN_SCHEMA",
                            f"Access to system schema '{schema_name}' is strictly forbidden.",
                        )
                    if schema_name not in self.allowed_schemas:
                        raise SQLFirewallError(
                            "FORBIDDEN_SCHEMA",
                            f"Explicit schema qualifier '{schema_name}' is not allowlisted.",
                        )
                if table_name in FORBIDDEN_TABLES or table_name.startswith("_verisql_"):
                    raise SQLFirewallError(
                        "FORBIDDEN_TABLE",
                        f"Access to protected/internal table '{table_name}' is strictly forbidden.",
                    )

        # Subquery nesting depth check
        max_depth = self._compute_subquery_depth(root)
        if max_depth > self.max_subquery_depth:
            raise SQLFirewallError(
                "SUBQUERY_TOO_DEEP",
                f"Subquery nesting depth ({max_depth}) exceeds maximum allowed ({self.max_subquery_depth}).",
            )

        # Operation-specific mandatory safety checks
        target_table: str | None = None
        if operation in (OperationType.UPDATE, OperationType.DELETE):
            target_table = self._extract_write_target(root)
            self._validate_single_table_mutation(root, operation)
            self._validate_mutation_where(root, operation)
        elif operation == OperationType.INSERT:
            target_table = self._extract_write_target(root)
            self._validate_insert_constructs(root)

        # Scope-aware physical table & column extraction (eliminates CTE-shadowing & alias-collision!)
        referenced_tables, referenced_columns = self._extract_scoped_tables_and_columns(
            root, target_table
        )

        # Track SELECT * and unconstrained Cartesian joins
        has_star = any(isinstance(n, exp.Star) for n in root.find_all(exp.Star))
        has_cartesian = self._has_unconstrained_cartesian_join(root)

        # Re-serialize canonical AST (strips comments & normalizes syntax)
        canonical_sql = root.sql(dialect=self._sg_dialect, comments=False)
        ast_sha256 = hashlib.sha256(canonical_sql.encode()).hexdigest()

        return ASTInspectionResult(
            ast=root,
            operation=operation,
            canonical_sql=canonical_sql,
            ast_sha256=ast_sha256,
            referenced_tables=tuple(referenced_tables),
            target_table=target_table,
            referenced_columns=referenced_columns,
            has_select_star=has_star,
            has_cartesian_join=has_cartesian,
            cte_names=frozenset(cte_names),
        )

    def _validate_single_table_mutation(self, root: exp.Expr, op: OperationType) -> None:
        """Forbid dialect-specific multi-table UPDATE...FROM/JOIN and DELETE...USING/JOIN."""
        if root.args.get("joins") or root.args.get("from_") or root.args.get("tables"):
            raise SQLFirewallError(
                "MULTI_TABLE_MUTATION_BLOCKED",
                f"Multi-table {op.value.upper()} (FROM/USING/JOIN) is forbidden; use a single-table "
                f"{op.value.upper()} with a WHERE subquery instead.",
            )
        if root.args.get("limit"):
            raise SQLFirewallError(
                "MUTATION_LIMIT_BLOCKED",
                f"{op.value.upper()} with LIMIT is forbidden for deterministic diffing; use an explicit WHERE filter.",
            )

    def _validate_insert_constructs(self, root: exp.Expr) -> None:
        """Block UPSERT / OR REPLACE / ON DUPLICATE KEY UPDATE bypasses."""
        if root.args.get("alternative"):
            raise SQLFirewallError(
                "UPSERT_BLOCKED",
                f"INSERT OR {root.args['alternative']} is forbidden; use explicit INSERT or UPDATE.",
            )
        if root.args.get("conflict"):
            raise SQLFirewallError(
                "UPSERT_BLOCKED",
                "INSERT ... ON CONFLICT / ON DUPLICATE KEY UPDATE is forbidden; use explicit UPDATE.",
            )

    def _has_unconstrained_cartesian_join(self, root: exp.Expr) -> bool:
        for join in root.find_all(exp.Join):
            kind = str(join.args.get("kind") or "").upper()
            if kind == "CROSS":
                return True
            has_on = join.args.get("on") is not None
            has_using = bool(join.args.get("using"))
            if not has_on and not has_using:
                return True
        return False

    def _classify_root(self, root: exp.Expr) -> OperationType:
        if isinstance(root, exp.Select):
            return OperationType.SELECT
        if isinstance(root, exp.Union):
            for branch in (root.this, root.expression):
                if branch is not None and not isinstance(
                    branch, (exp.Select, exp.Union, exp.Subquery)
                ):
                    raise SQLFirewallError(
                        "FORBIDDEN_STATEMENT",
                        f"Unsupported UNION branch type '{type(branch).__name__}'.",
                    )
            return OperationType.SELECT
        if isinstance(root, exp.Insert):
            return OperationType.INSERT
        if isinstance(root, exp.Update):
            return OperationType.UPDATE
        if isinstance(root, exp.Delete):
            return OperationType.DELETE
        raise SQLFirewallError(
            "FORBIDDEN_STATEMENT",
            f"SQL statement type '{type(root).__name__}' is strictly forbidden.",
        )

    def _compute_subquery_depth(self, node: exp.Expr, depth: int = 0) -> int:
        next_depth = depth + 1 if isinstance(node, exp.Subquery) else depth
        best = next_depth
        for child in node.iter_expressions():
            child_depth = self._compute_subquery_depth(child, next_depth)
            if child_depth > best:
                best = child_depth
        return best

    def _extract_write_target(self, root: exp.Expr) -> str:
        target = root.this
        if isinstance(target, exp.Schema):
            target = target.this
        if not isinstance(target, exp.Table) or not target.name:
            raise SQLFirewallError(
                "INVALID_WRITE_TARGET",
                "Write statement must target a single explicit physical table.",
            )
        return target.name.lower()

    def _validate_mutation_where(self, root: exp.Expr, op: OperationType) -> None:
        where_node = root.args.get("where")
        if where_node is None or not isinstance(where_node, exp.Where) or where_node.this is None:
            raise SQLFirewallError(
                "MISSING_WHERE",
                f"{op.value.upper()} statements MUST include an explicit, selective WHERE clause.",
            )
        truth = _eval_constant_truth(where_node.this)
        if truth is True:
            raise SQLFirewallError(
                "TAUTOLOGICAL_WHERE",
                f"{op.value.upper()} WHERE clause is statically always TRUE (tautology blocked).",
            )
        if _is_weak_predicate(where_node.this):
            raise SQLFirewallError(
                "OVERBROAD_WHERE",
                f"{op.value.upper()} WHERE clause is overly broad (e.g. IS NOT NULL / LIKE '%' / GLOB '*').",
            )

    def _extract_scoped_tables_and_columns(
        self, root: exp.Expr, target_table: str | None
    ) -> tuple[list[str], dict[str, set[str]]]:
        """
        Scope-aware physical table and column resolution using sqlglot's lexical
        scope builder. Eliminates CTE-name shadowing and cross-scope alias collisions.
        """
        physical_tables: list[str] = []
        seen_tables: set[str] = set()
        cols: dict[str, set[str]] = {}

        def _add_table(name: str) -> None:
            n = name.lower()
            if n and n not in seen_tables:
                seen_tables.add(n)
                physical_tables.append(n)

        if target_table:
            _add_table(target_table)

        # Handle SELECT / UNION / INSERT...SELECT via sqlglot lexical Scope
        scope_roots: list[exp.Expr] = []
        if isinstance(root, (exp.Select, exp.Union)):
            scope_roots.append(root)
        elif isinstance(root, exp.Insert):
            if isinstance(root.this, exp.Schema) and target_table:
                for ident in root.this.expressions:
                    if isinstance(ident, exp.Identifier) and ident.name:
                        cols.setdefault(target_table, set()).add(ident.name.lower())
            if isinstance(root.expression, (exp.Select, exp.Union)):
                scope_roots.append(root.expression)
            # Also inspect any CTEs attached to INSERT
            with_node = root.args.get("with_")
            if isinstance(with_node, exp.With):
                for cte in with_node.expressions:
                    if isinstance(cte.this, (exp.Select, exp.Union)):
                        scope_roots.append(cte.this)
        elif isinstance(root, (exp.Update, exp.Delete)):
            # Target table alias & columns directly on UPDATE/DELETE
            alias_map: dict[str, str] = {}
            if isinstance(root.this, exp.Table) and target_table:
                alias_map[target_table] = target_table
                if root.this.alias:
                    alias_map[root.this.alias.lower()] = target_table
            # Collect top-level Select subqueries (whose nearest Select ancestor is None)
            for node in root.find_all(exp.Select):
                if node.find_ancestor(exp.Select) is None:
                    scope_roots.append(node)
            # Inspect non-subquery columns belonging directly to the UPDATE/DELETE target
            for col in root.find_all(exp.Column):
                if col.find_ancestor(exp.Select) is not None:
                    continue
                cname = (col.name or "").lower()
                if not cname:
                    continue
                qual = (col.table or "").lower()
                resolved = (
                    alias_map.get(qual, target_table or "*") if qual else (target_table or "*")
                )
                cols.setdefault(resolved, set()).add(cname)

        for s_root in scope_roots:
            root_scope = build_scope(s_root)
            if root_scope is None:
                continue
            for scope in root_scope.traverse():
                self._collect_from_scope(scope, _add_table, cols)

        return physical_tables, cols

    def _collect_from_scope(
        self,
        scope: Scope,
        add_table: Any,
        cols: dict[str, set[str]],
    ) -> None:
        """Resolve physical tables and column references strictly within a lexical Scope."""
        local_alias_to_table: dict[str, str] = {}
        local_physical_tables: list[str] = []

        for alias, source in scope.sources.items():
            if isinstance(source, exp.Table):
                tname = (source.name or "").lower()
                if tname:
                    add_table(tname)
                    local_physical_tables.append(tname)
                    local_alias_to_table[alias.lower()] = tname
                    local_alias_to_table[tname] = tname

        # Build correlated lookup chain from enclosing scopes
        def _resolve_qualifier(qual: str) -> str | None:
            curr: Scope | None = scope
            while curr is not None:
                for a, src in curr.sources.items():
                    if isinstance(src, exp.Table):
                        tn = (src.name or "").lower()
                        if a.lower() == qual or tn == qual:
                            return tn
                curr = curr.parent
            return None

        # Collect columns belonging to this scope
        for col in scope.columns:
            cname = (col.name or "").lower()
            if not cname:
                continue
            qual = (col.table or "").lower()
            if qual:
                resolved = local_alias_to_table.get(qual) or _resolve_qualifier(qual)
                cols.setdefault(resolved or "*", set()).add(cname)
            elif len(local_physical_tables) == 1:
                cols.setdefault(local_physical_tables[0], set()).add(cname)
            else:
                cols.setdefault("*", set()).add(cname)

        # Also inspect JOIN ... USING (col1, col2) identifiers!
        if isinstance(scope.expression, exp.Select):
            for join in scope.expression.args.get("joins") or []:
                for ident in join.args.get("using") or []:
                    if isinstance(ident, exp.Identifier) and ident.name:
                        cols.setdefault("*", set()).add(ident.name.lower())
