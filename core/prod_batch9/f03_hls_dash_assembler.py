"""R13-F03: HLS/DASH Encrypted Stream Assembler (Batch 9 production upgrade)."""

from __future__ import annotations

import json
import secrets
import sqlite3
from typing import Any

from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F03"
CLOUDEVENT_TYPE = "com.aether.r13.hls_dash_encrypted_stream_assembler.v1"
CLOUDEVENT_SOURCE = "/svd/batch9/r13-f03/hls-dash-assembler"
ALLOWED_STREAM_FORMATS = frozenset({"hls", "dash"})
IDEMPOTENCY_SCOPE = "r13_f03.create_session"


def _compute_audit_checksum(
    *,
    session_id: str,
    tenant_id: str,
    manifest_url: str,
    stream_format: str,
    key_fingerprint: str,
    lamport_clock: int,
    compacted_segments: int,
    status: str,
    version: int,
    payload: dict[str, Any],
) -> str:
    body = canonical_json(
        {
            "compacted_segments": compacted_segments,
            "id": session_id,
            "key_fingerprint": key_fingerprint,
            "lamport_clock": lamport_clock,
            "manifest_url": manifest_url,
            "payload": payload,
            "status": status,
            "stream_format": stream_format,
            "tenant_id": tenant_id,
            "version": version,
        }
    )
    return sha256_hex(body.encode())


def _delta_mac_message(
    *,
    tenant_id: str,
    session_id: str,
    sequence_num: int,
    lamport_clock: int,
    segment_sha256: str,
    byte_length: int,
) -> str:
    return (
        f"{tenant_id}|{session_id}|{sequence_num}"
        f"|{lamport_clock}|{segment_sha256}|{byte_length}"
    )


def _row_to_session(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "idempotency_key": row["idempotency_key"],
        "manifest_url": row["manifest_url"],
        "stream_format": row["stream_format"],
        "key_fingerprint": row["key_fingerprint"],
        "lamport_clock": row["lamport_clock"],
        "compacted_segments": row["compacted_segments"],
        "status": row["status"],
        "payload": json.loads(row["payload_json"]),
        "audit_checksum": row["audit_checksum"],
        "version": row["version"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_delta(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "delta_id": row["delta_id"],
        "session_id": row["session_id"],
        "tenant_id": row["tenant_id"],
        "sequence_num": row["sequence_num"],
        "lamport_clock": row["lamport_clock"],
        "segment_sha256": row["segment_sha256"],
        "mac_hmac": row["mac_hmac"],
        "byte_length": row["byte_length"],
        "compacted": bool(row["compacted"]),
        "created_at": row["created_at"],
    }


def _validate_non_empty_str(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


class HlsDashAssemblerService:
    """Tenant-isolated HLS/DASH encrypted stream assembly service."""

    def __init__(self, db: Batch9SqliteDatabase) -> None:
        self.db = db

    def _guard(self, tenant_id: str) -> str:
        cleaned_tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        self.db.circuit_breaker.check(cleaned_tenant)
        self.db.rate_limiter.consume(cleaned_tenant)
        return cleaned_tenant

    def create_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        manifest_url: str,
        stream_format: str = "hls",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        cleaned_tenant = self._guard(tenant_id)
        cleaned_actor = _validate_non_empty_str(actor_id, "actor_id")
        cleaned_url = validate_public_https_url(manifest_url)
        cleaned_format = _validate_non_empty_str(stream_format, "stream_format").lower()
        if cleaned_format not in ALLOWED_STREAM_FORMATS:
            raise DomainValidationError(
                f"Unsupported stream_format '{stream_format}'; expected one of: hls, dash.",
                code="INVALID_STREAM_FORMAT",
            )

        request_payload = {
            "manifest_url": cleaned_url,
            "stream_format": cleaned_format,
        }
        cached = self.db.check_idempotency(
            tenant_id=cleaned_tenant,
            scope=IDEMPOTENCY_SCOPE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        session_id = f"hlsdash_{secrets.token_hex(12)}"
        now = utc_now_iso()
        salt = f"{cleaned_tenant}|{session_id}|{cleaned_url}".encode()
        key_fingerprint = pbkdf2_sha256_hex(self.db.encryption_key, salt)
        payload: dict[str, Any] = {
            "created_by": cleaned_actor,
            "manifest_url": cleaned_url,
            "stream_format": cleaned_format,
        }
        audit_checksum = _compute_audit_checksum(
            session_id=session_id,
            tenant_id=cleaned_tenant,
            manifest_url=cleaned_url,
            stream_format=cleaned_format,
            key_fingerprint=key_fingerprint,
            lamport_clock=0,
            compacted_segments=0,
            status="initialized",
            version=1,
            payload=payload,
        )

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_core_f03_state_f03 (
                        id, tenant_id, idempotency_key, manifest_url, stream_format,
                        key_fingerprint, lamport_clock, compacted_segments, status,
                        payload_json, audit_checksum, version, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'initialized', ?, ?, 1, ?, ?)
                    """,
                    (
                        session_id,
                        cleaned_tenant,
                        idempotency_key,
                        cleaned_url,
                        cleaned_format,
                        key_fingerprint,
                        canonical_json(payload),
                        audit_checksum,
                        now,
                        now,
                    ),
                )
        except Exception:
            self.db.circuit_breaker.record_failure(cleaned_tenant)
            raise

        self.db.circuit_breaker.record_success(cleaned_tenant)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=session_id,
            operation="create_session",
            units=1.0,
            unit_kind="session",
            metadata={"stream_format": cleaned_format},
        )
        session = {
            "id": session_id,
            "tenant_id": cleaned_tenant,
            "idempotency_key": idempotency_key,
            "manifest_url": cleaned_url,
            "stream_format": cleaned_format,
            "key_fingerprint": key_fingerprint,
            "lamport_clock": 0,
            "compacted_segments": 0,
            "status": "initialized",
            "payload": payload,
            "audit_checksum": audit_checksum,
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "deltas": [],
        }
        event = self.db.emit_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=CLOUDEVENT_SOURCE,
            subject=session_id,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "action": "session_created",
                "key_fingerprint": key_fingerprint,
                "session_id": session_id,
                "stream_format": cleaned_format,
            },
        )
        response = {"session": session, "event": event}
        self.db.save_idempotency(
            tenant_id=cleaned_tenant,
            scope=IDEMPOTENCY_SCOPE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=response,
        )
        return 201, response

    def list_sessions(self, *, tenant_id: str) -> list[dict[str, Any]]:
        cleaned_tenant = self._guard(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f03_state_f03
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (cleaned_tenant,),
            ).fetchall()
        return [_row_to_session(row) for row in rows]

    def get_session(self, *, tenant_id: str, session_id: str) -> dict[str, Any]:
        cleaned_tenant = self._guard(tenant_id)
        cleaned_session_id = _validate_non_empty_str(session_id, "session_id")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f03_state_f03
                WHERE tenant_id = ? AND id = ?
                """,
                (cleaned_tenant, cleaned_session_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Assembler session '{cleaned_session_id}' not found."
                )
            delta_rows = conn.execute(
                """
                SELECT * FROM svd_b9_f03_stream_deltas
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY sequence_num ASC, lamport_clock ASC, delta_id ASC
                """,
                (cleaned_tenant, cleaned_session_id),
            ).fetchall()
        session = _row_to_session(row)
        session["deltas"] = [_row_to_delta(delta) for delta in delta_rows]
        return session

    def append_delta(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        sequence_num: int,
        incoming_lamport_clock: int,
        segment_bytes: bytes,
    ) -> dict[str, Any]:
        cleaned_tenant = self._guard(tenant_id)
        cleaned_actor = _validate_non_empty_str(actor_id, "actor_id")
        cleaned_session_id = _validate_non_empty_str(session_id, "session_id")
        if (
            isinstance(sequence_num, bool)
            or not isinstance(sequence_num, int)
            or sequence_num < 0
        ):
            raise DomainValidationError(
                "sequence_num must be a non-negative integer.",
                code="INVALID_SEQUENCE_NUM",
            )
        if (
            isinstance(incoming_lamport_clock, bool)
            or not isinstance(incoming_lamport_clock, int)
            or incoming_lamport_clock < 0
        ):
            raise DomainValidationError(
                "incoming_lamport_clock must be a non-negative integer.",
                code="INVALID_LAMPORT_CLOCK",
            )
        if not isinstance(segment_bytes, bytes) or not segment_bytes:
            raise DomainValidationError(
                "segment_bytes must be a non-empty bytes object.",
                code="EMPTY_SEGMENT",
            )

        segment_sha256 = sha256_hex(segment_bytes)
        byte_length = len(segment_bytes)
        delta_id = f"delta_{secrets.token_hex(12)}"
        now = utc_now_iso()

        try:
            with self.db.connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_core_f03_state_f03
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                ).fetchone()
                if row is None:
                    raise ResourceNotFoundError(
                        f"Assembler session '{cleaned_session_id}' not found."
                    )

                new_clock = max(row["lamport_clock"], incoming_lamport_clock) + 1
                new_version = row["version"] + 1
                payload = json.loads(row["payload_json"])
                mac_hmac = hmac_sha256_hex(
                    self.db.signing_secret,
                    _delta_mac_message(
                        tenant_id=cleaned_tenant,
                        session_id=cleaned_session_id,
                        sequence_num=sequence_num,
                        lamport_clock=new_clock,
                        segment_sha256=segment_sha256,
                        byte_length=byte_length,
                    ),
                )
                new_checksum = _compute_audit_checksum(
                    session_id=cleaned_session_id,
                    tenant_id=cleaned_tenant,
                    manifest_url=row["manifest_url"],
                    stream_format=row["stream_format"],
                    key_fingerprint=row["key_fingerprint"],
                    lamport_clock=new_clock,
                    compacted_segments=row["compacted_segments"],
                    status="assembling",
                    version=new_version,
                    payload=payload,
                )

                conn.execute(
                    """
                    INSERT INTO svd_b9_f03_stream_deltas (
                        delta_id, session_id, tenant_id, sequence_num, lamport_clock,
                        segment_sha256, mac_hmac, byte_length, compacted, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        delta_id,
                        cleaned_session_id,
                        cleaned_tenant,
                        sequence_num,
                        new_clock,
                        segment_sha256,
                        mac_hmac,
                        byte_length,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE supervideodownloader_core_f03_state_f03
                    SET lamport_clock = ?, status = 'assembling',
                        audit_checksum = ?, version = ?, updated_at = ?
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (
                        new_clock,
                        new_checksum,
                        new_version,
                        now,
                        cleaned_tenant,
                        cleaned_session_id,
                    ),
                )
        except ResourceNotFoundError:
            raise
        except Exception:
            self.db.circuit_breaker.record_failure(cleaned_tenant)
            raise

        self.db.circuit_breaker.record_success(cleaned_tenant)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_session_id,
            operation="append_delta",
            units=float(byte_length),
            unit_kind="bytes",
            metadata={"delta_id": delta_id, "sequence_num": sequence_num},
        )
        event = self.db.emit_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=CLOUDEVENT_SOURCE,
            subject=cleaned_session_id,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "action": "delta_appended",
                "byte_length": byte_length,
                "delta_id": delta_id,
                "lamport_clock": new_clock,
                "segment_sha256": segment_sha256,
                "sequence_num": sequence_num,
                "session_id": cleaned_session_id,
            },
        )
        return {
            "delta": {
                "delta_id": delta_id,
                "session_id": cleaned_session_id,
                "tenant_id": cleaned_tenant,
                "sequence_num": sequence_num,
                "lamport_clock": new_clock,
                "segment_sha256": segment_sha256,
                "mac_hmac": mac_hmac,
                "byte_length": byte_length,
                "compacted": False,
                "created_at": now,
            },
            "lamport_clock": new_clock,
            "status": "assembling",
            "version": new_version,
            "audit_checksum": new_checksum,
            "event": event,
        }

    def compact_snapshot(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        cleaned_tenant = self._guard(tenant_id)
        cleaned_actor = _validate_non_empty_str(actor_id, "actor_id")
        cleaned_session_id = _validate_non_empty_str(session_id, "session_id")
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise DomainValidationError(
                "expected_version must be a positive integer.",
                code="INVALID_VERSION",
            )

        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_core_f03_state_f03
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                ).fetchone()
                if row is None:
                    raise ResourceNotFoundError(
                        f"Assembler session '{cleaned_session_id}' not found."
                    )

                current_version = row["version"]
                if current_version != expected_version:
                    raise OptimisticLockError(
                        (
                            f"Version mismatch for session '{cleaned_session_id}': "
                            f"expected {expected_version}, found {current_version}."
                        ),
                        current_version=current_version,
                    )

                cur = conn.execute(
                    """
                    UPDATE svd_b9_f03_stream_deltas
                    SET compacted = 1
                    WHERE tenant_id = ? AND session_id = ? AND compacted = 0
                    """,
                    (cleaned_tenant, cleaned_session_id),
                )
                newly_compacted = cur.rowcount
                total_compacted = row["compacted_segments"] + newly_compacted
                new_version = current_version + 1
                payload = json.loads(row["payload_json"])
                new_checksum = _compute_audit_checksum(
                    session_id=cleaned_session_id,
                    tenant_id=cleaned_tenant,
                    manifest_url=row["manifest_url"],
                    stream_format=row["stream_format"],
                    key_fingerprint=row["key_fingerprint"],
                    lamport_clock=row["lamport_clock"],
                    compacted_segments=total_compacted,
                    status="compacted",
                    version=new_version,
                    payload=payload,
                )
                conn.execute(
                    """
                    UPDATE supervideodownloader_core_f03_state_f03
                    SET compacted_segments = ?, status = 'compacted',
                        audit_checksum = ?, version = ?, updated_at = ?
                    WHERE tenant_id = ? AND id = ? AND version = ?
                    """,
                    (
                        total_compacted,
                        new_checksum,
                        new_version,
                        now,
                        cleaned_tenant,
                        cleaned_session_id,
                        expected_version,
                    ),
                )
                updated_row = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_core_f03_state_f03
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                ).fetchone()
        except (ResourceNotFoundError, OptimisticLockError):
            raise
        except Exception:
            self.db.circuit_breaker.record_failure(cleaned_tenant)
            raise

        self.db.circuit_breaker.record_success(cleaned_tenant)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_session_id,
            operation="compact_snapshot",
            units=float(max(1, newly_compacted)),
            unit_kind="segments",
            metadata={
                "newly_compacted": newly_compacted,
                "total_compacted": total_compacted,
            },
        )
        event = self.db.emit_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=CLOUDEVENT_SOURCE,
            subject=cleaned_session_id,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "action": "snapshot_compacted",
                "compacted_segments": total_compacted,
                "newly_compacted": newly_compacted,
                "session_id": cleaned_session_id,
                "version": new_version,
            },
        )
        session = _row_to_session(updated_row)
        return {
            "session": session,
            "newly_compacted": newly_compacted,
            "compacted_segments": total_compacted,
            "event": event,
        }

    def delete_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
    ) -> dict[str, Any]:
        cleaned_tenant = self._guard(tenant_id)
        cleaned_actor = _validate_non_empty_str(actor_id, "actor_id")
        cleaned_session_id = _validate_non_empty_str(session_id, "session_id")

        try:
            with self.db.connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT id FROM supervideodownloader_core_f03_state_f03
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                ).fetchone()
                if row is None:
                    raise ResourceNotFoundError(
                        f"Assembler session '{cleaned_session_id}' not found."
                    )
                delta_count_row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM svd_b9_f03_stream_deltas
                    WHERE tenant_id = ? AND session_id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                ).fetchone()
                deleted_deltas = delta_count_row["cnt"]
                conn.execute(
                    """
                    DELETE FROM supervideodownloader_core_f03_state_f03
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (cleaned_tenant, cleaned_session_id),
                )
        except ResourceNotFoundError:
            raise
        except Exception:
            self.db.circuit_breaker.record_failure(cleaned_tenant)
            raise

        self.db.circuit_breaker.record_success(cleaned_tenant)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_session_id,
            operation="delete_session",
            units=1.0,
            unit_kind="session",
            metadata={"deleted_deltas": deleted_deltas},
        )
        event = self.db.emit_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=CLOUDEVENT_SOURCE,
            subject=cleaned_session_id,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "action": "session_deleted",
                "deleted_deltas": deleted_deltas,
                "session_id": cleaned_session_id,
            },
        )
        return {
            "deleted": True,
            "session_id": cleaned_session_id,
            "deleted_deltas": deleted_deltas,
            "event": event,
        }
