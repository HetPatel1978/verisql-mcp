"""Unit & property-based fuzzing tests for the deterministic SQL AST Security Firewall."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from verisql_mcp.models import OperationType, SqlDialect
from verisql_mcp.security.ast_firewall import SqlAstFirewall, SQLFirewallError


@pytest.mark.parametrize(
    "dialect",
    [SqlDialect.SQLITE, SqlDialect.POSTGRES, SqlDialect.MYSQL],
)
def test_valid_select_passes(dialect: SqlDialect) -> None:
    fw = SqlAstFirewall(dialect)
    res = fw.inspect(
        "SELECT c.company_name, SUM(o.total_amount) FROM customers c "
        "JOIN orders o ON o.customer_id = c.customer_id "
        "WHERE o.status = 'completed' GROUP BY c.company_name",
        allowed_operations={OperationType.SELECT},
    )
    assert res.operation == OperationType.SELECT
    assert set(res.referenced_tables) == {"customers", "orders"}
    assert len(res.ast_sha256) == 64


@pytest.mark.parametrize(
    "bad_sql,expected_code",
    [
        ("", "EMPTY_SQL"),
        ("   \n\t ", "EMPTY_SQL"),
        ("SELECT 1\x00 FROM orders", "NULL_BYTE"),
        ("SELECT * FROM orders; DROP TABLE orders", "MULTI_STATEMENT"),
        ("DROP TABLE customers", "FORBIDDEN_STATEMENT"),
        ("ALTER TABLE orders ADD COLUMN hack TEXT", "FORBIDDEN_STATEMENT"),
        ("TRUNCATE TABLE invoices", "FORBIDDEN_STATEMENT"),
        ("PRAGMA table_info(orders)", "FORBIDDEN_STATEMENT"),
        ("ATTACH DATABASE '/tmp/pwn.db' AS pwn", "FORBIDDEN_STATEMENT"),
        ("SELECT pg_sleep(10) FROM orders", "FORBIDDEN_FUNCTION"),
        ("SELECT load_file('/etc/passwd') FROM orders", "FORBIDDEN_FUNCTION"),
        ("SELECT * FROM sqlite_master", "FORBIDDEN_TABLE"),
        ("SELECT * FROM pg_catalog.pg_roles", "FORBIDDEN_SCHEMA"),
        ("SELECT * FROM _verisql_audit_log", "FORBIDDEN_TABLE"),
        (
            "WITH RECURSIVE bomb(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM bomb) SELECT * FROM bomb",
            "RECURSIVE_CTE_BLOCKED",
        ),
    ],
)
def test_dangerous_constructs_blocked(bad_sql: str, expected_code: str) -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    with pytest.raises(SQLFirewallError) as exc_info:
        fw.inspect(bad_sql)
    assert exc_info.value.code == expected_code


def test_write_inside_cte_bypass_blocked_postgres() -> None:
    fw = SqlAstFirewall(SqlDialect.POSTGRES)
    attack = "WITH wiped AS (DELETE FROM invoices WHERE invoice_id = 5001 RETURNING *) SELECT * FROM wiped"
    with pytest.raises(SQLFirewallError) as exc_info:
        fw.inspect(attack, allowed_operations={OperationType.SELECT})
    assert exc_info.value.code == "NESTED_MUTATION"


@pytest.mark.parametrize(
    "bad_write,expected_code",
    [
        ("UPDATE invoices SET status = 'paid'", "MISSING_WHERE"),
        ("DELETE FROM invoices", "MISSING_WHERE"),
        ("UPDATE invoices SET status = 'paid' WHERE 1 = 1", "TAUTOLOGICAL_WHERE"),
        ("DELETE FROM invoices WHERE 'a' = 'a'", "TAUTOLOGICAL_WHERE"),
        (
            "UPDATE invoices SET status = 'paid' WHERE invoice_id = 5001 OR 1 = 1",
            "TAUTOLOGICAL_WHERE",
        ),
        ("DELETE FROM invoices WHERE NOT (1 = 2)", "TAUTOLOGICAL_WHERE"),
        ("UPDATE invoices SET status = 'paid' WHERE invoice_id = invoice_id", "TAUTOLOGICAL_WHERE"),
        ("DELETE FROM invoices WHERE invoice_id IS NOT NULL", "OVERBROAD_WHERE"),
        ("UPDATE customers SET status = 'churned' WHERE company_name LIKE '%'", "OVERBROAD_WHERE"),
    ],
)
def test_unsafe_mutation_where_blocked(bad_write: str, expected_code: str) -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    with pytest.raises(SQLFirewallError) as exc_info:
        fw.inspect(bad_write, allowed_operations={OperationType.UPDATE, OperationType.DELETE})
    assert exc_info.value.code == expected_code


def test_valid_selective_update_passes() -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    res = fw.inspect(
        "UPDATE invoices SET status = 'escalated' WHERE invoice_id = 5002 AND status = 'overdue'",
        allowed_operations={OperationType.UPDATE},
    )
    assert res.operation == OperationType.UPDATE
    assert res.target_table == "invoices"
    assert "invoices" in res.referenced_tables


@settings(max_examples=80, deadline=None)
@given(payload=st.text(min_size=1, max_size=200))
def test_fuzz_firewall_never_crashes_or_allows_ddl(payload: str) -> None:
    """Property-based fuzz test: firewall either raises SQLFirewallError or returns strictly allowed op."""
    import sqlglot

    fw = SqlAstFirewall(SqlDialect.SQLITE)
    try:
        res = fw.inspect(payload, allowed_operations={OperationType.SELECT})
    except SQLFirewallError:
        return
    assert res.operation == OperationType.SELECT
    reparsed = [s for s in sqlglot.parse(res.canonical_sql, read="sqlite") if s is not None]
    assert len(reparsed) == 1
