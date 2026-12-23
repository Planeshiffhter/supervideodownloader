"""R13-F22: R11 CRDT Multiplayer Co-Editing & Presence service."""

from __future__ import annotations

import json
import math
from contextlib import closing
from datetime import UTC, datetime, timedelta
import secrets
import sqlite3
from typing import Any

from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F22"
CLOUDEVENT_TYPE = "com.aether.r13.r11_crdt_multiplayer_co_editing_presence.v1"

_SNAPSHOT_TABLE = "supervideodownloader_collab_crdt_snapshots_f22"
_PRESENCE_TABLE = "supervideodownloader_collab_presence_f22"
_MIN_EDITORS = 1
_MAX_EDITORS = 200
_MAX_CLOCK = 2**53 - 1
_MAX_STATE_BYTES = 262144
_PRESENCE_TTL = timedelta(seconds=60)


def _bounded_text(value, field, max_length=128):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_length
        or any(ord(c) < 32 for c in value)
    ):
        raise DomainValidationError(f"Invalid {field}.")
    return value.strip()


def _clock(value, *, minimum=1):
    if type(value) is not int or not minimum <= value <= _MAX_CLOCK:
        raise DomainValidationError("Invalid logical clock.")
    return value


def _bounded_json(value, max_bytes=_MAX_STATE_BYTES):
    pending = [(value, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if depth > 24 or visited > 16384:
            raise DomainValidationError("JSON is too complex.")
        if isinstance(item, dict):
            if any(not isinstance(k, str) for k in item):
                raise DomainValidationError("JSON keys must be strings.")
            pending.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, depth + 1) for v in item)
        elif item is None or type(item) in (str, bool):
            pass
        elif type(item) is int:
            if abs(item) > _MAX_CLOCK:
                raise DomainValidationError("Integer out of safe JSON range.")
        elif type(item) is not float or not math.isfinite(item):
            raise DomainValidationError("Invalid JSON value.")
    if len(canonical_json(value).encode("utf-8")) > max_bytes:
        raise DomainValidationError("JSON exceeds size limit.")


def _rank(entry):
    # Total order, including conflicting equal actor/clock updates. Deletion
    # wins ties and tombstones never retain the prior cleartext value.
    return (
        entry["clock"],
        entry["actor"],
        bool(entry.get("deleted", False)),
        canonical_json(entry.get("value")),
    )


def _cutoff():
    return (datetime.now(UTC) - _PRESENCE_TTL).isoformat().replace("+00:00", "Z")


class CrdtCoEditingService:
    """Tenant-scoped LWW-Register CRDT document store and multiplayer presence service."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch13SqliteDatabase) -> None:
        self.db = db

    def _serialize_presence(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "presence_id": row["presence_id"],
            "doc_id": row["doc_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "cursor": json.loads(row["cursor_json"]),
            "lamport_clock": int(row["lamport_clock"]),
            "last_seen_at": row["last_seen_at"],
        }

    def _serialize_doc(
        self,
        row: sqlite3.Row,
        *,
        active_editors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "doc_id": row["doc_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "room_slug": row["room_slug"],
            "title": row["title"],
            "state": json.loads(row["state_json"]),
            "vector_clock": json.loads(row["vector_clock_json"]),
            "state_sha256": row["state_sha256"],
            "max_concurrent_editors": int(row["max_concurrent_editors"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if active_editors is not None:
            doc["active_editors"] = active_editors
        return doc

    def _compute_state_sha256(self, state: dict[str, Any]) -> str:
        return sha256_hex(canonical_json(state).encode("utf-8"))

    def _sign_snapshot_digest(
        self,
        *,
        tenant_id: str,
        doc_id: str,
        version: int,
        state_sha256: str,
    ) -> str:
        return hmac_sha256_hex(
            self.db.signing_secret,
            f"{tenant_id}|{doc_id}|{version}|{state_sha256}",
        )

    def _fetch_active_editors(
        self, conn: sqlite3.Connection, tenant_id: str, doc_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            f"""
            SELECT presence_id, doc_id, tenant_id, actor_id, cursor_json,
                   lamport_clock, last_seen_at
            FROM {_PRESENCE_TABLE}
            WHERE tenant_id = ? AND doc_id = ? AND last_seen_at >= ?
            ORDER BY last_seen_at DESC, actor_id ASC
            """,
            (tenant_id, doc_id, _cutoff()),
        ).fetchall()
        return [self._serialize_presence(row) for row in rows]

    def list_docs(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all CRDT documents belonging to the given tenant."""
        with closing(self.db.connect()) as conn, conn:
            rows = conn.execute(
                f"""
                SELECT doc_id, tenant_id, actor_id, room_slug, title, state_json,
                       vector_clock_json, state_sha256, max_concurrent_editors,
                       status, version, created_at, updated_at
                FROM {_SNAPSHOT_TABLE}
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, doc_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_doc(row) for row in rows]

    def get_doc(self, tenant_id: str, doc_id: str) -> dict[str, Any]:
        """Fetch a single tenant-scoped CRDT document including active editors."""
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN")
            row = conn.execute(
                f"""
                SELECT doc_id, tenant_id, actor_id, room_slug, title, state_json,
                       vector_clock_json, state_sha256, max_concurrent_editors,
                       status, version, created_at, updated_at
                FROM {_SNAPSHOT_TABLE}
                WHERE tenant_id = ? AND doc_id = ?
                """,
                (tenant_id, doc_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"CRDT document '{doc_id}' not found for tenant '{tenant_id}'."
                )
            active_editors = self._fetch_active_editors(conn, tenant_id, doc_id)
        return self._serialize_doc(row, active_editors=active_editors)

    def create_doc(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        room_slug: str,
        title: str,
        initial_state: dict[str, Any] | None = None,
        max_concurrent_editors: int = 25,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a new LWW-Register CRDT document with optional idempotent replay."""
        self.db.enforce_guards(tenant_id)

        _bounded_text(tenant_id, "tenant")
        _bounded_text(actor_id, "actor")
        slug = _bounded_text(room_slug, "room_slug")
        clean_title = _bounded_text(title, "title", 256)
        if not slug:
            raise DomainValidationError(
                "room_slug must be a non-empty string.",
                code="INVALID_ROOM_SLUG",
            )
        if not clean_title:
            raise DomainValidationError(
                "title must be a non-empty string.",
                code="INVALID_TITLE",
            )
        if (
            isinstance(max_concurrent_editors, bool)
            or not isinstance(max_concurrent_editors, int)
            or not (_MIN_EDITORS <= max_concurrent_editors <= _MAX_EDITORS)
        ):
            raise DomainValidationError(
                f"max_concurrent_editors must be an integer between {_MIN_EDITORS} and {_MAX_EDITORS}.",
                code="INVALID_MAX_EDITORS",
            )
        if initial_state is not None and not isinstance(initial_state, dict):
            raise DomainValidationError(
                "initial_state must be a JSON object when provided.",
                code="INVALID_INITIAL_STATE",
            )

        _bounded_json(initial_state or {})
        state: dict[str, dict[str, Any]] = {}
        for key, value in (initial_state or {}).items():
            if not isinstance(key, str) or not key or len(key) > 256:
                raise DomainValidationError(
                    "initial_state keys must be non-empty strings.",
                    code="INVALID_STATE_KEY",
                )
            state[key] = {
                "value": value,
                "clock": 1,
                "actor": actor_id,
                "deleted": False,
            }

        _bounded_json(state)
        vector_clock: dict[str, int] = {actor_id: 1} if state else {}
        state_sha256 = self._compute_state_sha256(state)
        doc_id = f"doc_{secrets.token_hex(12)}"
        now = utc_now_iso()

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            request_payload = {
                "actor_id": actor_id,
                "room_slug": room_slug,
                "title": title,
                "initial_state": initial_state or {},
                "max_concurrent_editors": max_concurrent_editors,
            }
            cached = self.db.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=self.FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
            )
            if cached is not None:
                if (
                    conn.execute(
                        f"SELECT 1 FROM {_SNAPSHOT_TABLE} WHERE tenant_id=? AND doc_id=?",
                        (tenant_id, cached[1]["doc_id"]),
                    ).fetchone()
                    is None
                ):
                    raise ResourceNotFoundError("Document no longer exists.")
                return cached

            try:
                conn.execute(
                    f"""
                    INSERT INTO {_SNAPSHOT_TABLE} (
                        doc_id, tenant_id, actor_id, room_slug, title,
                        state_json, vector_clock_json, state_sha256,
                        max_concurrent_editors, status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        doc_id,
                        tenant_id,
                        actor_id,
                        slug,
                        clean_title,
                        canonical_json(state),
                        canonical_json(vector_clock),
                        state_sha256,
                        max_concurrent_editors,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    f"CRDT room_slug '{slug}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_ROOM_SLUG",
                ) from exc

            doc_dict: dict[str, Any] = {
                "doc_id": doc_id,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "room_slug": slug,
                "title": clean_title,
                "state": state,
                "vector_clock": vector_clock,
                "state_sha256": state_sha256,
                "max_concurrent_editors": max_concurrent_editors,
                "status": "active",
                "version": 1,
                "created_at": now,
                "updated_at": now,
                "active_editors": [],
            }

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                operation="create_doc",
                resource_id=doc_id,
                units=1.0,
                unit_type="document",
                metadata={"room_slug": slug, "state_sha256": state_sha256},
            )
            self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                event_type=self.CLOUDEVENT_TYPE,
                subject=doc_id,
                data={
                    "action": "doc.created",
                    "doc_id": doc_id,
                    "room_slug": slug,
                    "version": 1,
                    "state_sha256": state_sha256,
                    "snapshot_hmac": self._sign_snapshot_digest(
                        tenant_id=tenant_id,
                        doc_id=doc_id,
                        version=1,
                        state_sha256=state_sha256,
                    ),
                },
            )
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=self.FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                status_code=201,
                response_payload=doc_dict,
            )
        return 201, doc_dict

    def merge_delta(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        doc_id: str,
        operations: list[dict[str, Any]],
        expected_version: int,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Apply commutative, associative, idempotent LWW register operations with optimistic locking."""
        self.db.enforce_guards(tenant_id)

        _bounded_text(tenant_id, "tenant")
        _bounded_text(actor_id, "actor")
        _clock(expected_version)
        if not isinstance(operations, list) or not 1 <= len(operations) <= 128:
            raise DomainValidationError(
                "operations must be a list of CRDT register operations.",
                code="INVALID_OPERATIONS",
            )

        _bounded_json(operations)
        normalized_ops: list[dict[str, Any]] = []
        for idx, op in enumerate(operations):
            if not isinstance(op, dict) or set(op) - {
                "key",
                "value",
                "clock",
                "actor",
                "deleted",
            }:
                raise DomainValidationError(
                    f"operation at index {idx} must be a dict.",
                    code="INVALID_OPERATION",
                )
            key = op.get("key")
            if not isinstance(key, str) or not key or len(key) > 256:
                raise DomainValidationError(
                    f"operation at index {idx} must include a non-empty string 'key'.",
                    code="INVALID_OPERATION_KEY",
                )
            clock = op.get("clock")
            if type(clock) is not int or not 1 <= clock <= _MAX_CLOCK:
                raise DomainValidationError(
                    f"operation at index {idx} must include integer 'clock' >= 1.",
                    code="INVALID_OPERATION_CLOCK",
                )
            op_actor = op.get("actor", actor_id)
            if op_actor != actor_id:
                raise DomainValidationError(
                    f"operation at index {idx} has an invalid 'actor'.",
                    code="INVALID_OPERATION_ACTOR",
                )
            deleted = op.get("deleted", False)
            if type(deleted) is not bool or (not deleted and "value" not in op):
                raise DomainValidationError("Invalid register operation.")
            normalized_ops.append(
                {
                    "key": key,
                    "value": None if deleted else op["value"],
                    "clock": clock,
                    "actor": op_actor,
                    "deleted": deleted,
                }
            )

        now = utc_now_iso()
        applied_count = 0

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            request_payload = {
                "actor_id": actor_id,
                "doc_id": doc_id,
                "operations": operations,
                "expected_version": expected_version,
            }
            cached = self.db.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=self.FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
            )
            if cached is not None:
                if (
                    conn.execute(
                        f"SELECT 1 FROM {_SNAPSHOT_TABLE} WHERE tenant_id=? AND doc_id=?",
                        (tenant_id, doc_id),
                    ).fetchone()
                    is None
                ):
                    raise ResourceNotFoundError("Document no longer exists.")
                return cached

            row = conn.execute(
                f"""
                SELECT doc_id, tenant_id, actor_id, room_slug, title, state_json,
                       vector_clock_json, state_sha256, max_concurrent_editors,
                       status, version, created_at, updated_at
                FROM {_SNAPSHOT_TABLE}
                WHERE tenant_id = ? AND doc_id = ?
                """,
                (tenant_id, doc_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"CRDT document '{doc_id}' not found for tenant '{tenant_id}'."
                )

            if row["status"] != "active":
                raise DomainValidationError("Document is not active.")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for document '{doc_id}': expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            state: dict[str, dict[str, Any]] = json.loads(row["state_json"])
            vector_clock: dict[str, int] = {
                str(k): int(v) for k, v in json.loads(row["vector_clock_json"]).items()
            }

            for op in normalized_ops:
                key = op["key"]
                op_clock = op["clock"]
                op_actor = op["actor"]
                op_value = op["value"]
                op_deleted = op["deleted"]

                vector_clock[op_actor] = max(vector_clock.get(op_actor, 0), op_clock)

                cur_entry = state.get(key)
                candidate = {
                    "value": op_value,
                    "clock": op_clock,
                    "actor": op_actor,
                    "deleted": op_deleted,
                }
                if cur_entry is None or _rank(candidate) > _rank(cur_entry):
                    state[key] = candidate
                    applied_count += 1
            _bounded_json(state)
            _bounded_json(vector_clock)
            changed = (
                canonical_json(state) != row["state_json"]
                or canonical_json(vector_clock) != row["vector_clock_json"]
            )
            if not changed:
                result = self._serialize_doc(
                    row,
                    active_editors=self._fetch_active_editors(conn, tenant_id, doc_id),
                )
                self.db.save_idempotency(
                    connection=conn,
                    tenant_id=tenant_id,
                    feature_code=self.FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=request_payload,
                    status_code=200,
                    response_payload=result,
                )
                return 200, result
            new_version = current_version + 1
            state_sha256 = self._compute_state_sha256(state)
            cursor = conn.execute(
                f"""
                UPDATE {_SNAPSHOT_TABLE}
                SET state_json = ?,
                    vector_clock_json = ?,
                    state_sha256 = ?,
                    version = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND doc_id = ? AND version = ?
                """,
                (
                    canonical_json(state),
                    canonical_json(vector_clock),
                    state_sha256,
                    new_version,
                    now,
                    tenant_id,
                    doc_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    f"SELECT version FROM {_SNAPSHOT_TABLE} WHERE tenant_id = ? AND doc_id = ?",
                    (tenant_id, doc_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent modification detected for document '{doc_id}'.",
                    current_version=latest_version,
                )
            active_editors = self._fetch_active_editors(conn, tenant_id, doc_id)

            doc_dict: dict[str, Any] = {
                "doc_id": doc_id,
                "tenant_id": tenant_id,
                "actor_id": row["actor_id"],
                "room_slug": row["room_slug"],
                "title": row["title"],
                "state": state,
                "vector_clock": vector_clock,
                "state_sha256": state_sha256,
                "max_concurrent_editors": int(row["max_concurrent_editors"]),
                "status": row["status"],
                "version": new_version,
                "created_at": row["created_at"],
                "updated_at": now,
                "active_editors": active_editors,
            }

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                operation="merge_delta",
                resource_id=doc_id,
                units=float(max(1, len(normalized_ops))),
                unit_type="operation",
                metadata={
                    "applied_count": applied_count,
                    "version": new_version,
                    "state_sha256": state_sha256,
                },
            )
            self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                event_type=self.CLOUDEVENT_TYPE,
                subject=doc_id,
                data={
                    "action": "doc.merged",
                    "doc_id": doc_id,
                    "version": new_version,
                    "operations_received": len(normalized_ops),
                    "operations_applied": applied_count,
                    "state_sha256": state_sha256,
                    "snapshot_hmac": self._sign_snapshot_digest(
                        tenant_id=tenant_id,
                        doc_id=doc_id,
                        version=new_version,
                        state_sha256=state_sha256,
                    ),
                },
            )
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=self.FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                status_code=200,
                response_payload=doc_dict,
            )
        return 200, doc_dict

    def heartbeat_presence(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        doc_id: str,
        cursor: dict[str, Any],
        lamport_clock: int = 0,
    ) -> dict[str, Any]:
        """Upsert an editor's presence heartbeat while enforcing max_concurrent_editors."""
        self.db.enforce_guards(tenant_id)

        if not isinstance(cursor, dict):
            raise DomainValidationError(
                "cursor must be a JSON object.",
                code="INVALID_CURSOR",
            )
        if (
            isinstance(lamport_clock, bool)
            or not isinstance(lamport_clock, int)
            or lamport_clock < 0
        ):
            raise DomainValidationError(
                "lamport_clock must be a non-negative integer.",
                code="INVALID_LAMPORT_CLOCK",
            )

        _bounded_text(actor_id, "actor")
        _clock(lamport_clock, minimum=0)
        _bounded_json(cursor, 4096)
        now = utc_now_iso()
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            doc_row = conn.execute(
                f"""
                SELECT doc_id, max_concurrent_editors, status
                FROM {_SNAPSHOT_TABLE}
                WHERE tenant_id = ? AND doc_id = ?
                """,
                (tenant_id, doc_id),
            ).fetchone()
            if doc_row is None:
                raise ResourceNotFoundError(
                    f"CRDT document '{doc_id}' not found for tenant '{tenant_id}'."
                )

            if doc_row["status"] != "active":
                raise DomainValidationError("Document is not active.")
            conn.execute(
                f"DELETE FROM {_PRESENCE_TABLE} WHERE tenant_id=? AND doc_id=? AND last_seen_at<?",
                (tenant_id, doc_id, _cutoff()),
            )
            existing = conn.execute(
                f"""
                SELECT presence_id, lamport_clock, cursor_json
                FROM {_PRESENCE_TABLE}
                WHERE tenant_id = ? AND doc_id = ? AND actor_id = ?
                """,
                (tenant_id, doc_id, actor_id),
            ).fetchone()

            if existing is None:
                count_row = conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt
                    FROM {_PRESENCE_TABLE}
                    WHERE tenant_id = ? AND doc_id = ?
                    """,
                    (tenant_id, doc_id),
                ).fetchone()
                current_editors = int(count_row["cnt"]) if count_row else 0
                max_editors = int(doc_row["max_concurrent_editors"])
                if current_editors >= max_editors:
                    raise DomainValidationError(
                        f"Maximum concurrent editors ({max_editors}) reached for document '{doc_id}'.",
                        code="MAX_CONCURRENT_EDITORS_EXCEEDED",
                    )
                presence_id = f"prs_{secrets.token_hex(12)}"
                effective_clock = lamport_clock
                conn.execute(
                    f"""
                    INSERT INTO {_PRESENCE_TABLE} (
                        presence_id, doc_id, tenant_id, actor_id,
                        cursor_json, lamport_clock, last_seen_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        presence_id,
                        doc_id,
                        tenant_id,
                        actor_id,
                        canonical_json(cursor),
                        effective_clock,
                        now,
                    ),
                )
            else:
                presence_id = str(existing["presence_id"])
                effective_clock = max(int(existing["lamport_clock"]), lamport_clock)
                if lamport_clock <= int(existing["lamport_clock"]):
                    cursor = json.loads(existing["cursor_json"])
                conn.execute(
                    f"""
                    UPDATE {_PRESENCE_TABLE}
                    SET cursor_json = ?, lamport_clock = ?, last_seen_at = ?
                    WHERE tenant_id = ? AND doc_id = ? AND actor_id = ?
                    """,
                    (
                        canonical_json(cursor),
                        effective_clock,
                        now,
                        tenant_id,
                        doc_id,
                        actor_id,
                    ),
                )

        return {
            "presence_id": presence_id,
            "doc_id": doc_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "cursor": cursor,
            "lamport_clock": effective_clock,
            "last_seen_at": now,
        }

    def delete_doc(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        doc_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Delete a CRDT document with optimistic locking and cascading presence cleanup."""
        self.db.enforce_guards(tenant_id)
        _clock(expected_version)

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                f"""
                SELECT doc_id, room_slug, version, state_sha256
                FROM {_SNAPSHOT_TABLE}
                WHERE tenant_id = ? AND doc_id = ?
                """,
                (tenant_id, doc_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"CRDT document '{doc_id}' not found for tenant '{tenant_id}'."
                )

            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for document '{doc_id}': expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            presence_cursor = conn.execute(
                f"DELETE FROM {_PRESENCE_TABLE} WHERE tenant_id = ? AND doc_id = ?",
                (tenant_id, doc_id),
            )
            deleted_presence = int(presence_cursor.rowcount)

            doc_cursor = conn.execute(
                f"DELETE FROM {_SNAPSHOT_TABLE} WHERE tenant_id = ? AND doc_id = ? AND version = ?",
                (tenant_id, doc_id, expected_version),
            )
            if doc_cursor.rowcount == 0:
                latest = conn.execute(
                    f"SELECT version FROM {_SNAPSHOT_TABLE} WHERE tenant_id = ? AND doc_id = ?",
                    (tenant_id, doc_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent modification detected for document '{doc_id}'.",
                    current_version=latest_version,
                )

            result: dict[str, Any] = {
                "doc_id": doc_id,
                "tenant_id": tenant_id,
                "room_slug": row["room_slug"],
                "deleted": True,
                "deleted_version": current_version,
                "deleted_presence_count": deleted_presence,
            }

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                operation="delete_doc",
                resource_id=doc_id,
                units=1.0,
                unit_type="document",
                metadata={
                    "room_slug": row["room_slug"],
                    "deleted_version": current_version,
                    "deleted_presence_count": deleted_presence,
                },
            )
            self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                event_type=self.CLOUDEVENT_TYPE,
                subject=doc_id,
                data={
                    "action": "doc.deleted",
                    "doc_id": doc_id,
                    "room_slug": row["room_slug"],
                    "deleted_version": current_version,
                    "deleted_presence_count": deleted_presence,
                },
            )
        return result
