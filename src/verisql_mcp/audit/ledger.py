"""Tamper-evident SHA-256 hash-chained audit log & HMAC-protected undo snapshot store."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import uuid
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import event, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from verisql_mcp.models import AuditRecord

_GENESIS_HASH = "GENESIS"
_TYPE_TAG = "__verisql_type__"


def _encode_typed_value(obj: Any) -> Any:
    """Serialize Python DB types losslessly (date, datetime, Decimal, UUID, bytes)."""
    if isinstance(obj, datetime):
        return {_TYPE_TAG: "datetime", "v": obj.isoformat()}
    if isinstance(obj, date):
        return {_TYPE_TAG: "date", "v": obj.isoformat()}
    if isinstance(obj, Decimal):
        return {_TYPE_TAG: "decimal", "v": str(obj)}
    if isinstance(obj, uuid.UUID):
        return {_TYPE_TAG: "uuid", "v": str(obj)}
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return {_TYPE_TAG: "bytes", "v": base64.b64encode(bytes(obj)).decode("ascii")}
    if isinstance(obj, list):
        return [_encode_typed_value(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _encode_typed_value(v) for k, v in obj.items()}
    return obj


def _decode_typed_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        if _TYPE_TAG in obj and "v" in obj and len(obj) == 2:
            tag = obj[_TYPE_TAG]
            val = obj["v"]
            if tag == "datetime":
                return datetime.fromisoformat(str(val))
            if tag == "date":
                return date.fromisoformat(str(val))
            if tag == "decimal":
                return Decimal(str(val))
            if tag == "uuid":
                return uuid.UUID(str(val))
            if tag == "bytes":
                return base64.b64decode(str(val).encode("ascii"))
        return {k: _decode_typed_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_decode_typed_value(x) for x in obj]
    return obj


def serialize_rows_typed(rows: list[dict[str, Any]]) -> str:
    return json.dumps(_encode_typed_value(rows), sort_keys=True, separators=(",", ":"))


def deserialize_rows_typed(raw_json: str) -> list[dict[str, Any]]:
    decoded = _decode_typed_value(json.loads(raw_json))
    if not isinstance(decoded, list):
        return []
    return [dict(r) for r in decoded if isinstance(r, dict)]


class UndoSnapshot(BaseModel):
    rollback_id: str
    audit_id: str
    actor_subject: str
    target_table: str
    operation: str
    primary_key_columns: list[str] = Field(default_factory=list)
    pre_image_rows: list[dict[str, Any]] = Field(default_factory=list)
    post_image_rows: list[dict[str, Any]] = Field(default_factory=list)
    integrity_mac: str = ""
    rollback_status: str = "available"  # available | in_progress | rolled_back
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    rolled_back_at: datetime | None = None
    rolled_back_by: str | None = None


def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    material = f"{prev_hash}|{canonical}".encode()
    return hashlib.sha256(material).hexdigest()


class AuditLedger:
    """Append-only hash-chained audit ledger backed by an isolated database."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True)
        self._dialect_name = self._engine.dialect.name
        if self._dialect_name == "sqlite":
            sync_engine = self._engine.sync_engine

            @event.listens_for(sync_engine, "connect")
            def _on_sqlite_connect(dbapi_conn: Any, _rec: Any) -> None:
                dbapi_conn.isolation_level = None
                cur = dbapi_conn.cursor()
                try:
                    cur.execute("PRAGMA journal_mode = WAL")
                    cur.execute("PRAGMA busy_timeout = 10000")
                finally:
                    cur.close()

            @event.listens_for(sync_engine, "begin")
            def _on_sqlite_begin(conn: Connection) -> None:
                conn.exec_driver_sql("BEGIN IMMEDIATE")

        self._lock = asyncio.Lock()
        self._initialized = False

    def _build_ddl(self) -> tuple[str, ...]:
        if self._dialect_name == "postgresql":
            pk_col = "BIGSERIAL PRIMARY KEY"
            long_text = "TEXT"
        elif self._dialect_name == "mysql":
            pk_col = "BIGINT AUTO_INCREMENT PRIMARY KEY"
            long_text = "LONGTEXT"
        else:
            pk_col = "INTEGER PRIMARY KEY AUTOINCREMENT"
            long_text = "TEXT"

        return (
            f"""
            CREATE TABLE IF NOT EXISTS _verisql_audit_log (
                seq_id {pk_col},
                audit_id VARCHAR(64) NOT NULL UNIQUE,
                timestamp VARCHAR(64) NOT NULL,
                actor_subject VARCHAR(255) NOT NULL,
                actor_roles_json TEXT NOT NULL,
                action VARCHAR(64) NOT NULL,
                operation VARCHAR(64) NOT NULL,
                target_tables_json TEXT NOT NULL,
                natural_language_intent {long_text} NOT NULL,
                canonical_sql {long_text} NOT NULL,
                ast_sha256 VARCHAR(64) NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_tier VARCHAR(64) NOT NULL,
                affected_rows INTEGER NOT NULL,
                status VARCHAR(64) NOT NULL,
                approval_reference VARCHAR(255),
                rollback_id VARCHAR(64),
                error_message TEXT,
                prev_hash VARCHAR(64) NOT NULL UNIQUE,
                entry_hash VARCHAR(64) NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS _verisql_undo_snapshots (
                rollback_id VARCHAR(64) PRIMARY KEY,
                audit_id VARCHAR(64) NOT NULL,
                actor_subject VARCHAR(255) NOT NULL,
                target_table VARCHAR(128) NOT NULL,
                operation VARCHAR(32) NOT NULL,
                primary_key_columns_json TEXT NOT NULL,
                pre_image_json {long_text} NOT NULL,
                post_image_json {long_text} NOT NULL,
                integrity_mac VARCHAR(64) NOT NULL DEFAULT '',
                rollback_status VARCHAR(24) NOT NULL DEFAULT 'available',
                created_at VARCHAR(64) NOT NULL,
                rolled_back_at VARCHAR(64),
                rolled_back_by VARCHAR(255)
            )
            """,
        )

    async def initialize(self) -> None:
        if self._initialized:
            return
        async with self._lock:
            if self._initialized:
                return
            async with self._engine.begin() as conn:
                for stmt in self._build_ddl():
                    await conn.execute(text(stmt))
            self._initialized = True

    async def append(self, record: AuditRecord) -> AuditRecord:
        """Append a new hash-chained audit record atomically with cross-process DB serialization."""
        await self.initialize()
        async with self._lock:
            audit_id = record.audit_id or f"aud_{uuid.uuid4().hex[:16]}"
            ts_iso = record.timestamp.astimezone(UTC).isoformat()
            roles_json = json.dumps(record.actor_roles, sort_keys=True)
            tables_json = json.dumps(record.target_tables, sort_keys=True)

            async with self._engine.begin() as conn:
                if self._dialect_name == "postgresql":
                    await conn.execute(
                        text("SELECT pg_advisory_xact_lock(hashtext('_verisql_audit_log'))")
                    )

                res = await conn.execute(
                    text("SELECT entry_hash FROM _verisql_audit_log ORDER BY seq_id DESC LIMIT 1")
                )
                row = res.first()
                prev_hash = str(row[0]) if row else _GENESIS_HASH

                hash_payload = {
                    "audit_id": audit_id,
                    "timestamp": ts_iso,
                    "actor_subject": record.actor_subject,
                    "actor_roles_json": roles_json,
                    "action": record.action,
                    "operation": record.operation,
                    "target_tables_json": tables_json,
                    "natural_language_intent": record.natural_language_intent,
                    "canonical_sql": record.canonical_sql,
                    "ast_sha256": record.ast_sha256,
                    "risk_score": record.risk_score,
                    "risk_tier": record.risk_tier,
                    "affected_rows": record.affected_rows,
                    "status": record.status,
                    "approval_reference": record.approval_reference,
                    "rollback_id": record.rollback_id,
                    "error_message": record.error_message,
                }
                entry_hash = _compute_entry_hash(prev_hash, hash_payload)

                await conn.execute(
                    text(
                        """
                        INSERT INTO _verisql_audit_log (
                            audit_id, timestamp, actor_subject, actor_roles_json,
                            action, operation, target_tables_json, natural_language_intent,
                            canonical_sql, ast_sha256, risk_score, risk_tier,
                            affected_rows, status, approval_reference, rollback_id,
                            error_message, prev_hash, entry_hash
                        ) VALUES (
                            :audit_id, :timestamp, :actor_subject, :actor_roles_json,
                            :action, :operation, :target_tables_json, :natural_language_intent,
                            :canonical_sql, :ast_sha256, :risk_score, :risk_tier,
                            :affected_rows, :status, :approval_reference, :rollback_id,
                            :error_message, :prev_hash, :entry_hash
                        )
                        """
                    ),
                    {
                        **hash_payload,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                    },
                )

                seq_res = await conn.execute(
                    text("SELECT seq_id FROM _verisql_audit_log WHERE audit_id = :aid"),
                    {"aid": audit_id},
                )
                seq_row = seq_res.first()
                seq_id = int(seq_row[0]) if seq_row else None

            return record.model_copy(
                update={
                    "seq_id": seq_id,
                    "audit_id": audit_id,
                    "prev_hash": prev_hash,
                    "entry_hash": entry_hash,
                }
            )

    async def save_undo_snapshot(self, snapshot: UndoSnapshot) -> None:
        await self.initialize()
        async with self._lock, self._engine.begin() as conn:
            await conn.execute(
                text(
                    """
                        INSERT INTO _verisql_undo_snapshots (
                            rollback_id, audit_id, actor_subject, target_table,
                            operation, primary_key_columns_json, pre_image_json,
                            post_image_json, integrity_mac, rollback_status,
                            created_at, rolled_back_at, rolled_back_by
                        ) VALUES (
                            :rollback_id, :audit_id, :actor_subject, :target_table,
                            :operation, :pk_json, :pre_json, :post_json,
                            :mac, 'available', :created_at, NULL, NULL
                        )
                        """
                ),
                {
                    "rollback_id": snapshot.rollback_id,
                    "audit_id": snapshot.audit_id,
                    "actor_subject": snapshot.actor_subject,
                    "target_table": snapshot.target_table,
                    "operation": snapshot.operation,
                    "pk_json": json.dumps(snapshot.primary_key_columns),
                    "pre_json": serialize_rows_typed(snapshot.pre_image_rows),
                    "post_json": serialize_rows_typed(snapshot.post_image_rows),
                    "mac": snapshot.integrity_mac,
                    "created_at": snapshot.created_at.astimezone(UTC).isoformat(),
                },
            )

    async def get_undo_snapshot(self, rollback_id: str) -> UndoSnapshot | None:
        await self.initialize()
        async with self._engine.connect() as conn:
            res = await conn.execute(
                text(
                    """
                    SELECT rollback_id, audit_id, actor_subject, target_table, operation,
                           primary_key_columns_json, pre_image_json, post_image_json,
                           integrity_mac, rollback_status, created_at, rolled_back_at, rolled_back_by
                    FROM _verisql_undo_snapshots
                    WHERE rollback_id = :rid
                    """
                ),
                {"rid": rollback_id},
            )
            row = res.first()
            if row is None:
                return None
            return UndoSnapshot(
                rollback_id=str(row[0]),
                audit_id=str(row[1]),
                actor_subject=str(row[2]),
                target_table=str(row[3]),
                operation=str(row[4]),
                primary_key_columns=json.loads(str(row[5])),
                pre_image_rows=deserialize_rows_typed(str(row[6])),
                post_image_rows=deserialize_rows_typed(str(row[7])),
                integrity_mac=str(row[8] or ""),
                rollback_status=str(row[9] or "available"),
                created_at=datetime.fromisoformat(str(row[10])),
                rolled_back_at=datetime.fromisoformat(str(row[11])) if row[11] else None,
                rolled_back_by=str(row[12]) if row[12] else None,
            )

    async def claim_rollback(self, rollback_id: str, actor_subject: str) -> bool:
        """Atomically transition snapshot from 'available' -> 'in_progress' (blocks double-rollback race)."""
        await self.initialize()
        async with self._lock, self._engine.begin() as conn:
            res = await conn.execute(
                text(
                    """
                    UPDATE _verisql_undo_snapshots
                    SET rollback_status = 'in_progress', rolled_back_by = :actor
                    WHERE rollback_id = :rid AND rollback_status = 'available' AND rolled_back_at IS NULL
                    """
                ),
                {"actor": actor_subject, "rid": rollback_id},
            )
            return int(res.rowcount or 0) == 1

    async def finalize_rollback(self, rollback_id: str, actor_subject: str) -> None:
        await self.initialize()
        now_iso = datetime.now(UTC).isoformat()
        async with self._lock, self._engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    UPDATE _verisql_undo_snapshots
                    SET rollback_status = 'rolled_back', rolled_back_at = :ts, rolled_back_by = :actor
                    WHERE rollback_id = :rid
                    """
                ),
                {"ts": now_iso, "actor": actor_subject, "rid": rollback_id},
            )

    async def release_rollback_claim(self, rollback_id: str) -> None:
        """Reset an in-progress claim back to 'available' if compensation aborted before commit."""
        await self.initialize()
        async with self._lock, self._engine.begin() as conn:
            await conn.execute(
                text(
                    """
                        UPDATE _verisql_undo_snapshots
                        SET rollback_status = 'available', rolled_back_by = NULL
                        WHERE rollback_id = :rid AND rollback_status = 'in_progress'
                        """
                ),
                {"rid": rollback_id},
            )

    async def list_actor_history(
        self, actor_subject: str, *, limit: int = 20
    ) -> list[dict[str, Any]]:
        await self.initialize()
        safe_limit = max(1, min(int(limit), 100))
        async with self._engine.connect() as conn:
            res = await conn.execute(
                text(
                    """
                    SELECT seq_id, audit_id, timestamp, action, operation,
                           target_tables_json, natural_language_intent,
                           risk_score, risk_tier, affected_rows, status, rollback_id
                    FROM _verisql_audit_log
                    WHERE actor_subject = :actor
                    ORDER BY seq_id DESC
                    LIMIT :lim
                    """
                ),
                {"actor": actor_subject, "lim": safe_limit},
            )
            items: list[dict[str, Any]] = []
            for r in res.fetchall():
                items.append(
                    {
                        "seq_id": int(r[0]),
                        "audit_id": str(r[1]),
                        "timestamp": str(r[2]),
                        "action": str(r[3]),
                        "operation": str(r[4]),
                        "target_tables": json.loads(str(r[5])),
                        "intent": str(r[6]),
                        "risk_score": int(r[7]),
                        "risk_tier": str(r[8]),
                        "affected_rows": int(r[9]),
                        "status": str(r[10]),
                        "rollback_id": str(r[11]) if r[11] else None,
                    }
                )
            return items

    async def verify_chain_integrity(
        self, *, page_size: int = 1000
    ) -> tuple[bool, int, int | None]:
        """
        Cryptographically verify the entire hash chain from GENESIS using keyset pagination
        (constant memory regardless of ledger size).
        """
        await self.initialize()
        expected_prev = _GENESIS_HASH
        count = 0
        last_seq = 0
        safe_page = max(1, min(int(page_size), 5000))

        async with self._lock, self._engine.connect() as conn:
            while True:
                res = await conn.execute(
                    text(
                        """
                            SELECT seq_id, audit_id, timestamp, actor_subject, actor_roles_json,
                                   action, operation, target_tables_json, natural_language_intent,
                                   canonical_sql, ast_sha256, risk_score, risk_tier,
                                   affected_rows, status, approval_reference, rollback_id,
                                   error_message, prev_hash, entry_hash
                            FROM _verisql_audit_log
                            WHERE seq_id > :last_seq
                            ORDER BY seq_id ASC
                            LIMIT :lim
                            """
                    ),
                    {"last_seq": last_seq, "lim": safe_page},
                )
                rows = res.fetchall()
                if not rows:
                    break
                for r in rows:
                    count += 1
                    seq_id = int(r[0])
                    last_seq = seq_id
                    stored_prev = str(r[18])
                    stored_hash = str(r[19])
                    if stored_prev != expected_prev:
                        return False, count, seq_id
                    payload = {
                        "audit_id": str(r[1]),
                        "timestamp": str(r[2]),
                        "actor_subject": str(r[3]),
                        "actor_roles_json": str(r[4]),
                        "action": str(r[5]),
                        "operation": str(r[6]),
                        "target_tables_json": str(r[7]),
                        "natural_language_intent": str(r[8]),
                        "canonical_sql": str(r[9]),
                        "ast_sha256": str(r[10]),
                        "risk_score": int(r[11]),
                        "risk_tier": str(r[12]),
                        "affected_rows": int(r[13]),
                        "status": str(r[14]),
                        "approval_reference": r[15],
                        "rollback_id": r[16],
                        "error_message": r[17],
                    }
                    recomputed = _compute_entry_hash(stored_prev, payload)
                    if recomputed != stored_hash:
                        return False, count, seq_id
                    expected_prev = stored_hash
        return True, count, None

    async def close(self) -> None:
        await self._engine.dispose()
