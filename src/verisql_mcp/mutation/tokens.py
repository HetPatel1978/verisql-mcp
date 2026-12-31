"""Canonical JSON HMAC-SHA256 proposal tokens, undo snapshot MACs, and concurrency checksums."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def compute_rows_checksum(rows: list[dict[str, Any]], primary_key_columns: list[str]) -> str:
    """
    Deterministically hash a set of rows ordered by primary key (or full canonical JSON).
    Used for optimistic concurrency control between dry-run proposal and commit/rollback.
    """

    def _sort_key(row: dict[str, Any]) -> str:
        if primary_key_columns:
            pk_vals = [row.get(c) for c in primary_key_columns]
            return json.dumps(pk_vals, sort_keys=True, default=str)
        return json.dumps(row, sort_keys=True, default=str)

    ordered = sorted(rows, key=_sort_key)
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def sign_proposal_token(
    *,
    secret: str,
    proposal_id: str,
    actor_subject: str,
    ast_sha256: str,
    pre_image_checksum: str,
    expires_at_epoch: int,
    actor_roles: tuple[str, ...] = (),
    actor_department: str | None = None,
    actor_tenant_id: str | None = None,
) -> str:
    """Mint an HMAC-SHA256 approval token using canonical JSON (immune to delimiter injection)."""
    payload = {
        "v": 2,
        "proposal_id": proposal_id,
        "actor_subject": actor_subject,
        "actor_roles": sorted(actor_roles),
        "actor_department": actor_department,
        "actor_tenant_id": actor_tenant_id,
        "ast_sha256": ast_sha256,
        "pre_image_checksum": pre_image_checksum,
        "expires_at_epoch": expires_at_epoch,
    }
    message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    digest = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return f"v2.{expires_at_epoch}.{digest}"


def verify_proposal_token(
    *,
    secret: str,
    token: str,
    proposal_id: str,
    actor_subject: str,
    ast_sha256: str,
    pre_image_checksum: str,
    expires_at_epoch: int,
    actor_roles: tuple[str, ...] = (),
    actor_department: str | None = None,
    actor_tenant_id: str | None = None,
) -> bool:
    """Constant-time verification of a proposal approval token."""
    expected = sign_proposal_token(
        secret=secret,
        proposal_id=proposal_id,
        actor_subject=actor_subject,
        ast_sha256=ast_sha256,
        pre_image_checksum=pre_image_checksum,
        expires_at_epoch=expires_at_epoch,
        actor_roles=actor_roles,
        actor_department=actor_department,
        actor_tenant_id=actor_tenant_id,
    )
    return hmac.compare_digest(token.strip(), expected)


def sign_undo_snapshot(
    *,
    secret: str,
    rollback_id: str,
    audit_id: str,
    actor_subject: str,
    target_table: str,
    operation: str,
    primary_key_columns: list[str],
    pre_image_rows: list[dict[str, Any]],
    post_image_rows: list[dict[str, Any]],
) -> str:
    """Compute an HMAC-SHA256 integrity MAC binding all undo snapshot fields against DB tampering."""
    payload = {
        "rollback_id": rollback_id,
        "audit_id": audit_id,
        "actor_subject": actor_subject,
        "target_table": target_table,
        "operation": operation,
        "primary_key_columns": primary_key_columns,
        "pre_image_rows": pre_image_rows,
        "post_image_rows": post_image_rows,
    }
    message = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def verify_undo_snapshot(
    *,
    secret: str,
    mac: str,
    rollback_id: str,
    audit_id: str,
    actor_subject: str,
    target_table: str,
    operation: str,
    primary_key_columns: list[str],
    pre_image_rows: list[dict[str, Any]],
    post_image_rows: list[dict[str, Any]],
) -> bool:
    if not mac:
        return False
    expected = sign_undo_snapshot(
        secret=secret,
        rollback_id=rollback_id,
        audit_id=audit_id,
        actor_subject=actor_subject,
        target_table=target_table,
        operation=operation,
        primary_key_columns=primary_key_columns,
        pre_image_rows=pre_image_rows,
        post_image_rows=post_image_rows,
    )
    return hmac.compare_digest(mac.strip(), expected)
