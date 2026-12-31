"""Shared pytest fixtures for VeriSQL MCP test suites."""

from __future__ import annotations

from pathlib import Path

import pytest
import pytest_asyncio
from pydantic import SecretStr

from verisql_mcp.config import ServerSettings
from verisql_mcp.db.demo_seed import seed_demo_database
from verisql_mcp.models import SqlDialect, UserIdentity
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.fixture
def sales_analyst() -> UserIdentity:
    return UserIdentity(
        subject="user-alice",
        email="alice@acme.internal",
        roles=("analyst_writer",),
        department="sales",
        tenant_id="acme-corp",
        scopes=("verisql:read", "verisql:write"),
    )


@pytest.fixture
def finance_viewer() -> UserIdentity:
    return UserIdentity(
        subject="user-carol",
        email="carol@acme.internal",
        roles=("viewer",),
        department="finance",
        tenant_id="acme-corp",
        scopes=("verisql:read",),
    )


@pytest.fixture
def data_admin() -> UserIdentity:
    return UserIdentity(
        subject="user-admin",
        email="admin@acme.internal",
        roles=("data_admin",),
        department="finance",
        tenant_id="acme-corp",
        scopes=("verisql:read", "verisql:write"),
    )


@pytest_asyncio.fixture
async def demo_runtime(tmp_path: Path) -> VeriSQLRuntime:
    db_file = tmp_path / "demo.db"
    audit_file = tmp_path / "audit.db"
    await seed_demo_database(db_file)
    settings = ServerSettings(
        dialect=SqlDialect.SQLITE,
        read_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        write_database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        audit_database_url=f"sqlite+aiosqlite:///{audit_file.as_posix()}",
        hmac_secret=SecretStr("test-hmac-secret-32-bytes-minimum-value"),
        auth_mode="local_dev",
    )
    rt = VeriSQLRuntime(settings)
    await rt.initialize()
    try:
        yield rt
    finally:
        await rt.close()
