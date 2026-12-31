"""Tests for tamper-evident SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from verisql_mcp.models import UserIdentity
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.mark.asyncio
async def test_hash_chain_valid_and_detects_tampering(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    await demo_runtime.query_data("SELECT order_id FROM orders", sales_analyst)
    prop = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'Audited' WHERE order_id = 1002", sales_analyst
    )
    await demo_runtime.commit_mutation(prop["proposal_id"], prop["approval_token"], sales_analyst)

    valid, count, bad_seq = await demo_runtime.audit_ledger.verify_chain_integrity()
    assert valid is True
    assert count >= 3
    assert bad_seq is None

    # Simulate an attacker tampering with row #2 in the audit database directly
    async with demo_runtime.audit_ledger._engine.begin() as conn:
        await conn.execute(
            text("UPDATE _verisql_audit_log SET status = 'tampered' WHERE seq_id = 2")
        )

    valid_after, _, bad_seq_after = await demo_runtime.audit_ledger.verify_chain_integrity()
    assert valid_after is False
    assert bad_seq_after == 2
