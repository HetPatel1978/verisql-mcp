"""Tests for Semantic Layer, Hybrid BM25 + FK Graph Schema Linker, and Fuzzy Value Verifier."""

from __future__ import annotations

import pytest

from verisql_mcp.models import UserIdentity
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.mark.asyncio
async def test_discover_schema_links_minimal_subgraph_and_hides_denied_columns(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    ctx = await demo_runtime.discover_schema(
        "What is our overdue receivables balance by customer?",
        sales_analyst,
        max_tables=3,
    )
    table_names = [t["table"] for t in ctx["tables"]]
    assert "invoices" in table_names
    assert "customers" in table_names
    # Should surface the overdue_receivables business metric
    metric_names = [m["name"] for m in ctx["matching_metrics"]]
    assert "overdue_receivables" in metric_names
    # Recommended joins should connect invoices and customers
    assert len(ctx["recommended_joins"]) >= 1

    # Employees table schema must NEVER leak denied columns (ssn, salary) to analyst
    emp_ctx = await demo_runtime.discover_schema("List employees", sales_analyst, max_tables=2)
    emp_view = next(t for t in emp_ctx["tables"] if t["table"] == "employees")
    visible_col_names = {c["name"] for c in emp_view["columns"]}
    assert "salary" not in visible_col_names
    assert "ssn" not in visible_col_names
    assert "full_name" in visible_col_names


@pytest.mark.asyncio
async def test_zero_row_fuzzy_enum_suggestions(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Deliberately pass wrong casing ('Overdue' instead of 'overdue')
    res = await demo_runtime.query_data(
        "SELECT invoice_id, amount_due FROM invoices WHERE status = 'Overdue'",
        sales_analyst,
    )
    assert res["row_count"] == 0
    assert len(res["zero_row_value_suggestions"]) == 1
    hint = res["zero_row_value_suggestions"][0]
    assert hint["column"] == "status"
    assert "overdue" in hint["suggested_matches"]
