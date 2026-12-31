"""Tests for Two-Phase Dry-Run Mutation Sandbox, HMAC Tokens, Concurrency, and Undo Rollback."""

from __future__ import annotations

import pytest

from verisql_mcp.models import RiskTier, UserIdentity
from verisql_mcp.mutation.engine import (
    ConcurrencyConflictError,
    MutationTokenError,
)
from verisql_mcp.server.runtime import VeriSQLRuntime


@pytest.mark.asyncio
async def test_two_phase_update_preview_commit_and_undo(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Phase 1: Dry-run proposal (MUST NOT modify DB yet!)
    prop = await demo_runtime.propose_mutation(
        "UPDATE invoices SET status = 'escalated' WHERE invoice_id = 5002",
        sales_analyst,
        natural_language_intent="Escalate Acme Retail overdue invoice 5002",
    )
    assert prop["status"] == "awaiting_human_approval"
    assert prop["affected_row_count"] == 1
    assert len(prop["preview_diffs"]) == 1
    assert prop["preview_diffs"][0]["before"]["status"] == "overdue"
    assert prop["preview_diffs"][0]["after"]["status"] == "escalated"

    # Verify DB is STILL untouched after Phase 1 dry-run
    check_before = await demo_runtime.query_data(
        "SELECT status FROM invoices WHERE invoice_id = 5002", sales_analyst
    )
    assert check_before["rows"][0]["status"] == "overdue"

    # Phase 2: Commit with valid HMAC token
    committed = await demo_runtime.commit_mutation(
        prop["proposal_id"], prop["approval_token"], sales_analyst
    )
    assert committed["status"] == "committed"
    assert committed["affected_rows"] == 1
    rollback_id = committed["rollback_id"]
    assert rollback_id.startswith("rbk_")

    # Verify DB updated
    check_after = await demo_runtime.query_data(
        "SELECT status FROM invoices WHERE invoice_id = 5002", sales_analyst
    )
    assert check_after["rows"][0]["status"] == "escalated"

    # Token replay MUST be blocked
    with pytest.raises(MutationTokenError) as replay_exc:
        await demo_runtime.commit_mutation(
            prop["proposal_id"], prop["approval_token"], sales_analyst
        )
    assert replay_exc.value.code == "TOKEN_ALREADY_USED"

    # Phase 3: Undo / Rollback restores exact pre-image
    undone = await demo_runtime.rollback_mutation(
        rollback_id, sales_analyst, reason="Wrong invoice escalated"
    )
    assert undone["status"] == "rolled_back"
    assert undone["reverted_rows"] == 1

    check_reverted = await demo_runtime.query_data(
        "SELECT status FROM invoices WHERE invoice_id = 5002", sales_analyst
    )
    assert check_reverted["rows"][0]["status"] == "overdue"


@pytest.mark.asyncio
async def test_rls_prevents_cross_department_update_in_dry_run(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # Invoice 5004 belongs to 'finance', not 'sales' -> RLS scopes it to 0 affected rows!
    prop = await demo_runtime.propose_mutation(
        "UPDATE invoices SET status = 'paid' WHERE invoice_id = 5004",
        sales_analyst,
    )
    assert prop["affected_row_count"] == 0


@pytest.mark.asyncio
async def test_optimistic_concurrency_aborts_stale_commit(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    prop1 = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'First update' WHERE order_id = 1002",
        sales_analyst,
    )
    prop2 = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'Second concurrent update' WHERE order_id = 1002",
        sales_analyst,
    )
    # Commit prop1 succeeds
    await demo_runtime.commit_mutation(prop1["proposal_id"], prop1["approval_token"], sales_analyst)

    # Committing prop2 MUST abort with ConcurrencyConflictError because row changed since dry-run
    with pytest.raises(ConcurrencyConflictError):
        await demo_runtime.commit_mutation(
            prop2["proposal_id"], prop2["approval_token"], sales_analyst
        )


@pytest.mark.asyncio
async def test_cross_user_token_theft_and_forged_token_blocked(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
    data_admin: UserIdentity,
) -> None:
    prop = await demo_runtime.propose_mutation(
        "UPDATE orders SET notes = 'Scoped edit' WHERE order_id = 1002",
        sales_analyst,
    )
    # Forged token rejected
    with pytest.raises(MutationTokenError) as forged:
        await demo_runtime.commit_mutation(
            prop["proposal_id"], "v1.9999999999.deadbeef", sales_analyst
        )
    assert forged.value.code == "INVALID_TOKEN"

    # Different user trying to redeem Alice's token rejected
    with pytest.raises(MutationTokenError) as stolen:
        await demo_runtime.commit_mutation(prop["proposal_id"], prop["approval_token"], data_admin)
    assert stolen.value.code == "ACTOR_MISMATCH"


@pytest.mark.asyncio
async def test_insert_and_delete_undo_lifecycle(
    demo_runtime: VeriSQLRuntime,
    sales_analyst: UserIdentity,
) -> None:
    # INSERT + undo deletes inserted row
    ins_prop = await demo_runtime.propose_mutation(
        "INSERT INTO orders (order_id, customer_id, department, order_date, status, total_amount, currency, notes) "
        "VALUES (1099, 101, 'sales', '2026-12-30', 'pending', 5000.0, 'USD', 'New Q1 expansion')",
        sales_analyst,
    )
    assert ins_prop["affected_row_count"] == 1
    ins_commit = await demo_runtime.commit_mutation(
        ins_prop["proposal_id"], ins_prop["approval_token"], sales_analyst
    )
    check = await demo_runtime.query_data(
        "SELECT order_id FROM orders WHERE order_id = 1099", sales_analyst
    )
    assert check["row_count"] == 1

    await demo_runtime.rollback_mutation(ins_commit["rollback_id"], sales_analyst)
    check_gone = await demo_runtime.query_data(
        "SELECT order_id FROM orders WHERE order_id = 1099", sales_analyst
    )
    assert check_gone["row_count"] == 0

    # DELETE on sensitive table 'invoices' classifies as Tier 2 and can be undone back to original row
    del_prop = await demo_runtime.propose_mutation(
        "DELETE FROM invoices WHERE invoice_id = 5003", sales_analyst
    )
    assert del_prop["risk_tier"] == RiskTier.TIER_2_ELEVATED_WRITE.value
    del_commit = await demo_runtime.commit_mutation(
        del_prop["proposal_id"], del_prop["approval_token"], sales_analyst
    )
    gone = await demo_runtime.query_data(
        "SELECT invoice_id FROM invoices WHERE invoice_id = 5003", sales_analyst
    )
    assert gone["row_count"] == 0

    await demo_runtime.rollback_mutation(del_commit["rollback_id"], sales_analyst)
    restored = await demo_runtime.query_data(
        "SELECT invoice_id, amount_due FROM invoices WHERE invoice_id = 5003", sales_analyst
    )
    assert restored["row_count"] == 1
    assert restored["rows"][0]["amount_due"] == 19500.0
