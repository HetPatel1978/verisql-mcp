"""Comprehensive adversarial red-team regression suite covering all 6 audit perspectives."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import httpx
import jwt
import pytest
from pydantic import SecretStr
from sqlalchemy import text

from verisql_mcp.config import ServerSettings
from verisql_mcp.db.demo_seed import seed_demo_database
from verisql_mcp.models import OperationType, SqlDialect, UserIdentity
from verisql_mcp.mutation.engine import (
    MutationDeniedError,
    MutationTokenError,
)
from verisql_mcp.security.ast_firewall import SqlAstFirewall, SQLFirewallError
from verisql_mcp.security.policy_engine import PolicyViolationError
from verisql_mcp.server.mcp_server import create_http_app
from verisql_mcp.server.runtime import CostGuardError, VeriSQLRuntime


@pytest.mark.parametrize(
    "tautology_sql",
    [
        "UPDATE invoices SET status = 'paid' WHERE 1 + 1 = 2",
        "DELETE FROM invoices WHERE -1 != 0",
        "UPDATE invoices SET status = 'paid' WHERE CASE WHEN 1=1 THEN 1 ELSE 0 END = 1",
        "DELETE FROM invoices WHERE COALESCE(NULL, 1) = 1",
        "DELETE FROM invoices WHERE EXISTS (SELECT 1)",
        "UPDATE invoices SET status = 'paid' WHERE 1",
        "DELETE FROM invoices WHERE NOT FALSE",
    ],
)
def test_arithmetic_and_expression_tautologies_blocked(tautology_sql: str) -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    with pytest.raises(SQLFirewallError) as exc:
        fw.inspect(tautology_sql, allowed_operations={OperationType.UPDATE, OperationType.DELETE})
    assert exc.value.code == "TAUTOLOGICAL_WHERE"


@pytest.mark.parametrize(
    "overbroad_sql",
    [
        "DELETE FROM invoices WHERE invoice_id IS NOT NULL OR status = 'paid'",
        "UPDATE customers SET status = 'churned' WHERE company_name GLOB '*'",
        "UPDATE invoices SET status = 'paid' WHERE invoice_id IS NOT NULL AND status LIKE '%'",
    ],
)
def test_compound_overbroad_where_blocked(overbroad_sql: str) -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    with pytest.raises(SQLFirewallError) as exc:
        fw.inspect(overbroad_sql, allowed_operations={OperationType.UPDATE, OperationType.DELETE})
    assert exc.value.code == "OVERBROAD_WHERE"


@pytest.mark.parametrize(
    "attack_sql,expected_code",
    [
        ("SELECT * FROM pragma_table_info('employees')", "FORBIDDEN_TABLE_FUNCTION"),
        (
            "INSERT OR REPLACE INTO customers (customer_id, company_name, contact_name, email, segment, status, department, region, created_at) "
            "VALUES (104, 'Pwn', 'X', 'x@x.test', 'smb', 'active', 'sales', 'NA', '2026-12-30')",
            "UPSERT_BLOCKED",
        ),
        (
            "INSERT INTO customers (customer_id, company_name, contact_name, email, segment, status, department, region, created_at) "
            "VALUES (104, 'Pwn', 'X', 'x@x.test', 'smb', 'active', 'sales', 'NA', '2026-12-30') "
            "ON CONFLICT(customer_id) DO UPDATE SET department = 'sales'",
            "FORBIDDEN_CONSTRUCT",
        ),
        (
            "UPDATE invoices SET status = 'paid' FROM customers WHERE invoices.customer_id = customers.customer_id",
            "MULTI_TABLE_MUTATION_BLOCKED",
        ),
        ("SELECT * FROM orders NATURAL JOIN customers", "NATURAL_JOIN_BLOCKED"),
        ("SELECT * FROM main.employees", "FORBIDDEN_SCHEMA"),
    ],
)
def test_firewall_blocks_advanced_sqli_and_upsert_bypasses(
    attack_sql: str, expected_code: str
) -> None:
    fw = SqlAstFirewall(SqlDialect.SQLITE)
    with pytest.raises(SQLFirewallError) as exc:
        fw.inspect(attack_sql)
    assert exc.value.code == expected_code


@pytest.mark.asyncio
async def test_cte_name_shadowing_blocked(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    attack = (
        "WITH employees AS (SELECT ssn, salary FROM employees) "
        "SELECT e.ssn, e.salary FROM employees e JOIN departments d ON d.department_id = 'sales'"
    )
    with pytest.raises(PolicyViolationError) as exc:
        await demo_runtime.query_data(attack, sales_analyst)
    assert exc.value.code == "CTE_SHADOWING_BLOCKED"


@pytest.mark.asyncio
async def test_parenthesized_join_enforces_rls_and_strips_denied_columns(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    sql = "SELECT e.* FROM (employees AS e JOIN departments AS d ON e.department = d.department_id)"
    res = await demo_runtime.query_data(sql, sales_analyst)
    assert res["row_count"] == 2
    for row in res["rows"]:
        assert row["department"] == "sales"
        assert "ssn" not in row
        assert "salary" not in row


@pytest.mark.asyncio
async def test_table_alias_collision_cannot_bypass_column_denial(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    attack = (
        "SELECT departments.ssn, departments.salary "
        "FROM employees AS departments "
        "WHERE EXISTS (SELECT 1 FROM departments)"
    )
    with pytest.raises(PolicyViolationError) as exc:
        await demo_runtime.query_data(attack, sales_analyst)
    assert exc.value.code == "COLUMN_DENIED"


@pytest.mark.asyncio
async def test_pii_masking_holds_under_alias_and_blocks_expressions_and_predicates(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Column aliasing must NOT unmask email
    res = await demo_runtime.query_data(
        "SELECT customer_id, email AS contact_addr FROM customers ORDER BY customer_id",
        sales_analyst,
    )
    assert res["rows"][0]["contact_addr"] == "m***@acmeretail.example"

    # String slicing over masked PII must be blocked
    with pytest.raises(PolicyViolationError) as exc1:
        await demo_runtime.query_data(
            "SELECT SUBSTR(email, 1, 50) AS raw_email FROM customers", sales_analyst
        )
    assert exc1.value.code == "MASKED_COLUMN_IN_EXPRESSION"

    # Blind oracle LIKE over masked PII in WHERE must be blocked
    with pytest.raises(PolicyViolationError) as exc2:
        await demo_runtime.query_data(
            "SELECT customer_id FROM customers WHERE email LIKE 'm%'", sales_analyst
        )
    assert exc2.value.code == "MASKED_COLUMN_IN_PREDICATE"


@pytest.mark.asyncio
async def test_multi_role_viewer_plus_admin_preserves_ssn_masking(
    demo_runtime: VeriSQLRuntime,
) -> None:
    dual_user = UserIdentity(
        subject="dual-role-user",
        roles=("viewer", "data_admin"),
        department="sales",
        scopes=("verisql:read", "verisql:write"),
    )
    res = await demo_runtime.query_data(
        "SELECT employee_id, ssn FROM employees ORDER BY employee_id", dual_user
    )
    assert res["row_count"] == 4
    assert all(r["ssn"].startswith("***-") for r in res["rows"])


@pytest.mark.asyncio
async def test_insert_select_and_update_rls_column_bypasses_blocked(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # INSERT ... SELECT projecting 'finance' as sales user -> BLOCKED
    with pytest.raises(PolicyViolationError) as exc1:
        await demo_runtime.propose_mutation(
            "INSERT INTO customers (customer_id, company_name, contact_name, email, segment, status, department, region, created_at) "
            "SELECT 998, 'Evil', 'M', 'm@e.test', 'smb', 'active', 'finance', 'NA', '2026-12-30' FROM departments LIMIT 1",
            sales_analyst,
        )
    assert exc1.value.code == "INSERT_RLS_VIOLATION"

    # UPDATE moving row to another department -> BLOCKED
    with pytest.raises(PolicyViolationError) as exc2:
        await demo_runtime.propose_mutation(
            "UPDATE customers SET department = 'finance' WHERE customer_id = 101",
            sales_analyst,
        )
    assert exc2.value.code == "UPDATE_RLS_COLUMN_FORBIDDEN"


@pytest.mark.asyncio
async def test_colon_literal_and_aliased_update_and_cartesian_join(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Colon inside SQL string literal must NOT crash SQLAlchemy text() bind parser
    res = await demo_runtime.query_data(
        "SELECT department_id, 'status: :ok' AS label FROM departments", sales_analyst
    )
    assert res["rows"][0]["label"] == "status: :ok"

    # CROSS JOIN must be blocked by CostGuardError
    with pytest.raises(CostGuardError) as exc_cross:
        await demo_runtime.query_data(
            "SELECT o.order_id, c.customer_id FROM orders o CROSS JOIN customers c",
            sales_analyst,
        )
    assert exc_cross.value.code == "CARTESIAN_JOIN_BLOCKED"

    # Aliased UPDATE works cleanly through dry-run -> commit -> undo!
    prop = await demo_runtime.propose_mutation(
        "UPDATE orders AS o SET notes = 'Aliased ok' WHERE o.order_id = 1002",
        sales_analyst,
    )
    assert prop["affected_row_count"] == 1
    committed = await demo_runtime.commit_mutation(
        prop["proposal_id"], prop["approval_token"], sales_analyst
    )
    undone = await demo_runtime.rollback_mutation(committed["rollback_id"], sales_analyst)
    assert undone["status"] == "rolled_back"


@pytest.mark.asyncio
async def test_concurrent_double_commit_and_double_rollback_and_snapshot_tampering(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    prop = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'Race test' WHERE order_id = 1002", sales_analyst
    )

    # Concurrent double-commit race: exactly 1 succeeds, 1 fails with TOKEN_ALREADY_USED
    results = await asyncio.gather(
        demo_runtime.commit_mutation(prop["proposal_id"], prop["approval_token"], sales_analyst),
        demo_runtime.commit_mutation(prop["proposal_id"], prop["approval_token"], sales_analyst),
        return_exceptions=True,
    )
    successes = [r for r in results if isinstance(r, dict)]
    errors = [r for r in results if isinstance(r, MutationTokenError)]
    assert len(successes) == 1
    assert len(errors) == 1
    assert errors[0].code == "TOKEN_ALREADY_USED"
    rbk_id = successes[0]["rollback_id"]

    # Concurrent double-rollback race: exactly 1 succeeds, 1 fails with ALREADY_ROLLED_BACK
    rbk_results = await asyncio.gather(
        demo_runtime.rollback_mutation(rbk_id, sales_analyst),
        demo_runtime.rollback_mutation(rbk_id, sales_analyst),
        return_exceptions=True,
    )
    rbk_ok = [r for r in rbk_results if isinstance(r, dict)]
    rbk_err = [r for r in rbk_results if isinstance(r, MutationTokenError)]
    assert len(rbk_ok) == 1
    assert len(rbk_err) == 1
    assert rbk_err[0].code == "ALREADY_ROLLED_BACK"

    # Snapshot tampering in audit DB must be detected via HMAC MAC before SQL runs!
    prop2 = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'Tamper test' WHERE order_id = 1002", sales_analyst
    )
    commit2 = await demo_runtime.commit_mutation(
        prop2["proposal_id"], prop2["approval_token"], sales_analyst
    )
    async with demo_runtime.audit_ledger._engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE _verisql_undo_snapshots SET target_table = 'orders\" ; DROP TABLE orders --' "
                "WHERE rollback_id = :rid"
            ),
            {"rid": commit2["rollback_id"]},
        )
    with pytest.raises(MutationDeniedError) as tamper_exc:
        await demo_runtime.rollback_mutation(commit2["rollback_id"], sales_analyst)
    assert tamper_exc.value.code == "SNAPSHOT_INTEGRITY_FAILED"


@pytest.mark.asyncio
async def test_mcp_http_structured_errors_cors_rfc9728_subpath_scope_and_rate_limit(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "sec_demo.db"
    audit_file = tmp_path / "sec_audit.db"
    await seed_demo_database(db_file)
    secret = "http-redteam-oauth-secret-at-least-32-chars"

    settings = ServerSettings(
        dialect=SqlDialect.SQLITE,
        read_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        write_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        audit_database_url=f"sqlite+aiosqlite:///{audit_file.as_posix()}",
        hmac_secret=SecretStr("http-redteam-hmac-secret-at-least-32-chars"),
        transport="streamable-http",
        host="127.0.0.1",
        port=8000,
        auth_mode="oauth2",
        oauth_issuer="https://idp.acme.example",
        oauth_resource_url="http://127.0.0.1:8000/mcp",
        oauth_required_scopes=["verisql:read"],
        oauth_hs256_secret=SecretStr(secret),
        allowed_origins=["https://claude.ai"],
        rate_limit_requests_per_minute=5,
    )
    runtime = VeriSQLRuntime(settings)
    app = create_http_app(runtime)

    def _make_tok(sub: str, scope: str) -> str:
        return jwt.encode(
            {
                "sub": sub,
                "iss": "https://idp.acme.example",
                "aud": "http://127.0.0.1:8000/mcp",
                "exp": int(time.time()) + 300,
                "scope": scope,
                "roles": ["analyst_writer"],
                "department": "sales",
            },
            secret,
            algorithm="HS256",
        )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            # 1. RFC 9728 §3.1 path-inserted metadata & /readyz work publicly
            meta_sub = await client.get("/.well-known/oauth-protected-resource/mcp")
            assert meta_sub.status_code == 200
            assert meta_sub.headers.get("access-control-allow-origin") == "*"

            ready = await client.get("/readyz")
            assert ready.status_code == 200
            assert ready.json()["status"] == "ready"

            # 2. CORS OPTIONS preflight succeeds for allowed origin
            opt = await client.options("/mcp", headers={"Origin": "https://claude.ai"})
            assert opt.status_code == 204
            assert opt.headers.get("access-control-allow-origin") == "https://claude.ai"

            # 3. Tool error returns structured JSON error_code (NOT opaque mcp 2.x stripped text!)
            read_only_tok = _make_tok("alice-ro", "verisql:read")
            hdrs = {
                "Authorization": f"Bearer {read_only_tok}",
                "Origin": "https://claude.ai",
                "Accept": "application/json",
            }
            bad_sql_resp = await client.post(
                "/mcp",
                headers=hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "query_data", "arguments": {"sql": "DROP TABLE orders"}},
                },
            )
            assert bad_sql_resp.status_code == 200
            res_obj = bad_sql_resp.json()["result"]
            assert res_obj["isError"] is True
            err_payload = json.loads(res_obj["content"][0]["text"])
            assert err_payload["error_code"] == "FORBIDDEN_STATEMENT"

            # 4. Read-only OAuth token calling propose_mutation fails with INSUFFICIENT_SCOPE
            write_attempt = await client.post(
                "/mcp",
                headers=hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "propose_mutation",
                        "arguments": {"sql": "UPDATE orders SET notes='x' WHERE order_id=1002"},
                    },
                },
            )
            assert write_attempt.status_code == 200
            w_err = json.loads(write_attempt.json()["result"]["content"][0]["text"])
            assert w_err["error_code"] == "INSUFFICIENT_SCOPE"

            # 5. semantic://glossary resource strips denied columns (ssn, salary) for analyst
            gloss = await client.post(
                "/mcp",
                headers=hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "resources/read",
                    "params": {"uri": "semantic://glossary"},
                },
            )
            assert gloss.status_code == 200
            g_data = json.loads(gloss.json()["result"]["contents"][0]["text"])
            assert "ssn" not in g_data["tables"]["employees"]["columns"]
            assert "salary" not in g_data["tables"]["employees"]["columns"]

            # 6. Rate limiting hits HTTP 429 on 6th request for alice-ro
            for _ in range(2):
                r = await client.post(
                    "/mcp",
                    headers=hdrs,
                    json={"jsonrpc": "2.0", "id": 13, "method": "tools/list"},
                )
                assert r.status_code == 200
            r_limited = await client.post(
                "/mcp",
                headers=hdrs,
                json={"jsonrpc": "2.0", "id": 14, "method": "tools/list"},
            )
            assert r_limited.status_code == 429
