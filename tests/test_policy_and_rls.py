"""Tests for RBAC/ABAC PolicyEngine, AST-level RLS injection, SELECT * expansion, and PII masking."""

from __future__ import annotations

import pytest

from verisql_mcp.models import UserIdentity
from verisql_mcp.security.policy_engine import PolicyViolationError
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.mark.asyncio
async def test_rls_enforced_across_departments(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
    finance_viewer: UserIdentity,
) -> None:
    sales_res = await demo_runtime.query_data(
        "SELECT customer_id, company_name, email, department FROM customers ORDER BY customer_id",
        sales_analyst,
    )
    assert sales_res["row_count"] == 3
    assert all(r["department"] == "sales" for r in sales_res["rows"])
    # Partial email masking enforced automatically
    assert sales_res["rows"][0]["email"] == "m***@acmeretail.example"

    fin_res = await demo_runtime.query_data(
        "SELECT customer_id, company_name, department FROM customers ORDER BY customer_id",
        finance_viewer,
    )
    assert fin_res["row_count"] == 1
    assert fin_res["rows"][0]["company_name"] == "Soylent Foods"
    assert fin_res["rows"][0]["department"] == "finance"


@pytest.mark.asyncio
async def test_denied_pii_column_blocked_in_select_and_where(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Direct SELECT of denied column
    with pytest.raises(PolicyViolationError) as exc1:
        await demo_runtime.query_data("SELECT full_name, salary FROM employees", sales_analyst)
    assert exc1.value.code == "COLUMN_DENIED"

    # Side-channel inference via WHERE clause on denied column MUST also be blocked
    with pytest.raises(PolicyViolationError) as exc2:
        await demo_runtime.query_data(
            "SELECT full_name FROM employees WHERE salary > 100000", sales_analyst
        )
    assert exc2.value.code == "COLUMN_DENIED"


@pytest.mark.asyncio
async def test_select_star_safely_expands_without_denied_columns(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    res = await demo_runtime.query_data("SELECT * FROM employees", sales_analyst)
    assert res["row_count"] == 2  # only sales employees
    for row in res["rows"]:
        assert "salary" not in row
        assert "ssn" not in row
        assert row["department"] == "sales"
        assert "***@" in row["email"]


@pytest.mark.asyncio
async def test_viewer_cannot_propose_mutations(
    demo_runtime: VeriSQLRuntime,
    finance_viewer: UserIdentity,
) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        await demo_runtime.propose_mutation(
            "UPDATE invoices SET status = 'paid' WHERE invoice_id = 5004",
            finance_viewer,
        )
    assert exc.value.code == "WRITES_DISABLED"


@pytest.mark.asyncio
async def test_insert_rls_blocks_cross_department_injection(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        await demo_runtime.propose_mutation(
            "INSERT INTO customers (customer_id, company_name, contact_name, email, segment, status, department, region, created_at) "
            "VALUES (999, 'Evil Corp', 'Mallory', 'm@evil.test', 'smb', 'active', 'finance', 'NA', '2026-12-30')",
            sales_analyst,
        )
    assert exc.value.code == "INSERT_RLS_VIOLATION"


@pytest.mark.asyncio
async def test_rls_enforced_inside_subqueries_and_joins(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    sql = (
        "SELECT o.order_id, c.company_name, o.total_amount "
        "FROM orders o JOIN customers c ON o.customer_id = c.customer_id "
        "WHERE o.customer_id IN (SELECT customer_id FROM customers)"
    )
    res = await demo_runtime.query_data(sql, sales_analyst)
    # Must only see sales orders (1001..1004), never finance/support (1005, 1006)
    ids = {r["order_id"] for r in res["rows"]}
    assert ids == {1001, 1002, 1003, 1004}
    assert any("orders" in f for f in res["applied_rls_filters"])
    assert any("customers" in f for f in res["applied_rls_filters"])
