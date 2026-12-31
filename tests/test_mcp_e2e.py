"""End-to-end MCP protocol tests (MCPServer tool registration + Streamable HTTP + OAuth 2.1)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import jwt
import pytest
from pydantic import SecretStr

from verisql_mcp.config import ServerSettings
from verisql_mcp.db.demo_seed import seed_demo_database
from verisql_mcp.models import SqlDialect
from verisql_mcp.server.mcp_server import create_http_app, create_mcp_server
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.mark.asyncio
async def test_mcp_server_registers_all_tools_resources_and_prompts(
    demo_runtime: VeriSQLRuntime,
) -> None:
    mcp = create_mcp_server(demo_runtime)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "discover_schema",
        "list_business_metrics",
        "explain_and_validate_sql",
        "query_data",
        "propose_mutation",
        "commit_mutation",
        "rollback_mutation",
        "view_my_audit_history",
    }

    # Verify read-only vs destructive annotations are set accurately
    by_name = {t.name: t for t in tools}
    assert by_name["query_data"].annotations is not None
    assert by_name["query_data"].annotations.read_only_hint is True
    assert by_name["propose_mutation"].annotations is not None
    assert by_name["propose_mutation"].annotations.read_only_hint is True
    assert by_name["commit_mutation"].annotations is not None
    assert by_name["commit_mutation"].annotations.destructive_hint is True

    resources = await mcp.list_resources()
    assert len(resources) >= 2

    prompts = await mcp.list_prompts()
    assert {p.name for p in prompts} == {"analyze_data", "safe_data_edit", "undo_change"}


@pytest.mark.asyncio
async def test_streamable_http_oauth2_end_to_end(tmp_path: Path) -> None:
    db_file = tmp_path / "http_demo.db"
    audit_file = tmp_path / "http_audit.db"
    await seed_demo_database(db_file)
    secret = "e2e-oauth-secret-key-at-least-32-chars-long"

    settings = ServerSettings(
        dialect=SqlDialect.SQLITE,
        read_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        write_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        audit_database_url=f"sqlite+aiosqlite:///{audit_file.as_posix()}",
        hmac_secret=SecretStr("e2e-hmac-secret-at-least-32-chars-long"),
        transport="streamable-http",
        host="127.0.0.1",
        port=8000,
        auth_mode="oauth2",
        oauth_issuer="https://idp.acme.example",
        oauth_audience="http://127.0.0.1:8000/mcp",
        oauth_resource_url="http://127.0.0.1:8000/mcp",
        oauth_required_scopes=["verisql:read"],
        oauth_hs256_secret=SecretStr(secret),
        allowed_origins=["https://claude.ai", "http://localhost"],
    )
    runtime = VeriSQLRuntime(settings)
    app = create_http_app(runtime)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as client:
            # 1. Public health & RFC 9728 metadata endpoints work without auth
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            meta = await client.get("/.well-known/oauth-protected-resource")
            assert meta.status_code == 200
            assert meta.json()["resource"] == "http://127.0.0.1:8000/mcp"

            # 2. Unauthenticated MCP call -> 401 with RFC 9728 WWW-Authenticate header
            unauth = await client.post(
                "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            )
            assert unauth.status_code == 401
            assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")

            # 3. Evil Origin header -> 403 DNS rebinding guard
            evil = await client.post(
                "/mcp",
                headers={"Origin": "https://evil.attacker.test"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert evil.status_code == 403

            # 4. Authenticated MCP Streamable HTTP tools/call succeeds with verified identity!
            now = int(time.time())
            token = jwt.encode(
                {
                    "sub": "alice-sso",
                    "iss": "https://idp.acme.example",
                    "aud": "http://127.0.0.1:8000/mcp",
                    "exp": now + 300,
                    "scope": "verisql:read verisql:write",
                    "roles": ["analyst_writer"],
                    "department": "sales",
                },
                secret,
                algorithm="HS256",
            )
            auth_headers = {
                "Authorization": f"Bearer {token}",
                "Origin": "https://claude.ai",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            }
            call_resp = await client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "query_data",
                        "arguments": {
                            "sql": "SELECT customer_id, company_name, department FROM customers ORDER BY customer_id",
                            "natural_language_intent": "List my team's customers",
                        },
                    },
                },
            )
            assert call_resp.status_code == 200
            body = call_resp.json()
            text_payload = body["result"]["content"][0]["text"]
            parsed = json.loads(text_payload)
            assert parsed["row_count"] == 3
            assert all(r["department"] == "sales" for r in parsed["rows"])
