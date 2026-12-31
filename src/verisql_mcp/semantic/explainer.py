"""Deterministic AST-to-Plain-English explainer and fuzzy enum-mismatch verifier."""

from __future__ import annotations

import difflib
from typing import Any

from sqlglot import exp

from verisql_mcp.models import OperationType
from verisql_mcp.semantic.profiler import ProfiledSchema


def explain_sql_plain_english(
    ast: exp.Expr,
    operation: OperationType,
    applied_rls_filters: list[str] | None = None,
) -> str:
    """
    Deterministically convert a verified SQL AST into a plain-English summary
    so non-technical users can audit what is actually running.
    """
    rls_note = ""
    if applied_rls_filters:
        rls_note = (
            f" (Automatically scoped by your access policy: {'; '.join(applied_rls_filters)}.)"
        )

    if operation == OperationType.SELECT:
        cte_aliases = {cte.alias.lower() for cte in ast.find_all(exp.CTE) if cte.alias}
        tables = [
            t.name for t in ast.find_all(exp.Table) if t.name and t.name.lower() not in cte_aliases
        ]
        unique_tables = list(dict.fromkeys(tables))
        table_str = ", ".join(unique_tables) if unique_tables else "selected data"
        where_node = ast.args.get("where")
        where_desc = (
            f" filtered by [{where_node.this.sql()}]" if where_node and where_node.this else ""
        )
        limit_node = ast.args.get("limit")
        limit_desc = (
            f", limited to {limit_node.expression.sql()} rows"
            if limit_node and limit_node.expression
            else ""
        )
        has_agg = any(
            isinstance(n, (exp.Sum, exp.Count, exp.Avg, exp.Min, exp.Max))
            for n in ast.find_all(exp.AggFunc)
        )
        verb = "Summarizing metrics from" if has_agg else "Reading records from"
        return f"{verb} {table_str}{where_desc}{limit_desc}.{rls_note}"

    if operation == OperationType.INSERT:
        target = (
            ast.this.this.name
            if isinstance(ast.this, exp.Schema) and isinstance(ast.this.this, exp.Table)
            else (ast.this.name if isinstance(ast.this, exp.Table) else str(ast.this))
        )
        if isinstance(ast.expression, exp.Values):
            row_count = len(ast.expression.expressions)
            return f"Inserting {row_count} new record(s) into '{target}'.{rls_note}"
        return f"Inserting record(s) from query into '{target}'.{rls_note}"

    if operation == OperationType.UPDATE:
        target = ast.this.name if isinstance(ast.this, exp.Table) else str(ast.this)
        set_cols = [
            e.this.sql()
            for e in (ast.expressions or [])
            if isinstance(e, exp.EQ) and e.this is not None
        ]
        where_node = ast.args.get("where")
        where_sql = where_node.this.sql() if where_node and where_node.this else "specified rows"
        cols_desc = ", ".join(set_cols) if set_cols else "fields"
        return f"Updating {cols_desc} in '{target}' where {where_sql}.{rls_note}"

    if operation == OperationType.DELETE:
        target = ast.this.name if isinstance(ast.this, exp.Table) else str(ast.this)
        where_node = ast.args.get("where")
        where_sql = where_node.this.sql() if where_node and where_node.this else "specified rows"
        return f"Deleting matching record(s) from '{target}' where {where_sql}.{rls_note}"

    return f"Executing {operation.value.upper()} statement.{rls_note}"


def suggest_value_corrections(
    pre_rls_ast: exp.Expr,
    profile: ProfiledSchema,
    referenced_tables: tuple[str, ...],
    *,
    denied_columns_by_table: dict[str, set[str]] | None = None,
) -> list[dict[str, Any]]:
    """
    When a SELECT returns 0 rows, inspect equality filters from the user's pre-RLS AST
    against safe known enum values and suggest deduplicated fuzzy corrections.
    """
    suggestions: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    denied_map = denied_columns_by_table or {}

    alias_to_table: dict[str, str] = {}
    for tbl in pre_rls_ast.find_all(exp.Table):
        if tbl.name:
            t_l = tbl.name.lower()
            alias_to_table[t_l] = t_l
            if tbl.alias:
                alias_to_table[tbl.alias.lower()] = t_l

    for eq in pre_rls_ast.find_all(exp.EQ):
        col_node: exp.Column | None = None
        lit_node: exp.Literal | None = None
        if isinstance(eq.this, exp.Column) and isinstance(eq.expression, exp.Literal):
            col_node, lit_node = eq.this, eq.expression
        elif isinstance(eq.expression, exp.Column) and isinstance(eq.this, exp.Literal):
            col_node, lit_node = eq.expression, eq.this
        if col_node is None or lit_node is None or lit_node.is_number:
            continue

        col_name = col_node.name.lower()
        target_tables = (
            [alias_to_table[col_node.table.lower()]]
            if col_node.table and col_node.table.lower() in alias_to_table
            else list(referenced_tables)
        )
        candidate_val = str(lit_node.this)

        for tname in target_tables:
            if col_name in denied_map.get(tname, set()):
                continue
            key = (tname, col_name, candidate_val)
            if key in seen:
                continue
            known = profile.enum_values.get(tname, {}).get(col_name)
            if not known:
                continue
            known_strs = [str(v) for v in known]
            if candidate_val in known_strs:
                continue
            seen.add(key)
            ci_match = [k for k in known_strs if k.lower() == candidate_val.lower()]
            close = ci_match or difflib.get_close_matches(
                candidate_val, known_strs, n=3, cutoff=0.4
            )
            suggestions.append(
                {
                    "table": tname,
                    "column": col_name,
                    "queried_value": candidate_val,
                    "valid_values_sample": known_strs[:10],
                    "suggested_matches": close,
                }
            )
    return suggestions
