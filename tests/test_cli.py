"""Tests for VeriSQL MCP CLI commands (init-demo, validate-config, audit-verify)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from sqlalchemy import text

from verisql_mcp.audit.ledger import AuditLedger
from verisql_mcp.cli import build_parser
from verisql_mcp.models import AuditRecord


def test_cli_init_demo_and_validate_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli_demo.db"
    parser = build_parser()

    args_init = parser.parse_args(["init-demo", "--path", str(db_path)])
    assert args_init.func(args_init) == 0
    assert db_path.exists()

    # Validate config with custom env
    monkeypatch.setenv("VERISQL_DIALECT", "sqlite")
    monkeypatch.setenv("VERISQL_READ_DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("VERISQL_AUTH_MODE", "local_dev")
    args_val = parser.parse_args(["validate-config"])
    assert args_val.func(args_val) == 0
    out = capsys.readouterr().out
    json_start = out.index("{")
    parsed = json.loads(out[json_start:])
    assert parsed["status"] == "valid"
    assert "analyst_writer" in parsed["roles_configured"]


def test_cli_audit_verify_valid_and_tampered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_path = tmp_path / "cli_audit.db"
    audit_url = f"sqlite+aiosqlite:///{audit_path.as_posix()}"

    async def _seed_audit() -> None:
        ledger = AuditLedger(audit_url)
        try:
            await ledger.append(
                AuditRecord(
                    audit_id="aud_cli_1",
                    actor_subject="alice",
                    action="query_data",
                    operation="select",
                )
            )
            await ledger.append(
                AuditRecord(
                    audit_id="aud_cli_2",
                    actor_subject="alice",
                    action="query_data",
                    operation="select",
                )
            )
        finally:
            await ledger.close()

    asyncio.run(_seed_audit())

    parser = build_parser()
    args_ok = parser.parse_args(["audit-verify", "--audit-url", audit_url])
    assert args_ok.func(args_ok) == 0
    res_ok = json.loads(capsys.readouterr().out)
    assert res_ok["chain_valid"] is True
    assert res_ok["entries_verified"] == 2

    # Tamper directly and verify exit code 1
    async def _tamper() -> None:
        ledger = AuditLedger(audit_url)
        try:
            async with ledger._engine.begin() as conn:
                await conn.execute(
                    text("UPDATE _verisql_audit_log SET status = 'forged' WHERE seq_id = 1")
                )
        finally:
            await ledger.close()

    asyncio.run(_tamper())
    assert args_ok.func(args_ok) == 1
    res_bad = json.loads(capsys.readouterr().out)
    assert res_bad["chain_valid"] is False
    assert res_bad["first_corrupted_seq_id"] == 1
