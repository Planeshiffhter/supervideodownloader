"""R13-F48 — Growing-File Live Stream Ingest service."""

from __future__ import annotations

import os
import secrets
import sqlite3
import struct
import time
from pathlib import Path
from typing import Any

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F48"
EVENT_TYPE = "com.aether.r13.growing_file_live_stream_ingest.v1"
INGEST_TO_EDIT_SLA_MS = 2000.0
MIN_STREAM_TOKEN_LEN = 16
_MAX_UINT32 = 0xFFFFFFFF
_MIN_BOX_HEADER_BYTES = 8
_MFHD_BOX_BYTES = 16
_MIN_MOOF_BOX_BYTES = _MIN_BOX_HEADER_BYTES + _MFHD_BOX_BYTES


def build_mp4_moof_segment(moof_sequence: int, media_payload: bytes) -> bytes:
    """Build a big-endian ISO-BMFF MP4 moof (with mfhd fullbox) + mdat segment."""
    if moof_sequence < 0 or moof_sequence > _MAX_UINT32:
        raise DomainValidationError(
            "moof_sequence must be an unsigned 32-bit integer.",
            code="INVALID_MOOF_SEQUENCE",
        )
    mfhd_body = struct.pack(">II", 0, moof_sequence)
    mfhd_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(mfhd_body), b"mfhd") + mfhd_body
    )
    moof_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(mfhd_box), b"moof") + mfhd_box
    )
    mdat_box = (
        struct.pack(">I4s", _MIN_BOX_HEADER_BYTES + len(media_payload), b"mdat")
        + media_payload
    )
    return moof_box + mdat_box


def parse_mp4_moof_segment(payload_bytes: bytes) -> tuple[bool, int | None, str]:
    """Parse top-level ISO-BMFF moof+mdat box headers or classify raw segments."""
    total_len = len(payload_bytes)
    if total_len < _MIN_BOX_HEADER_BYTES:
        return False, None, "truncated_segment"

    if payload_bytes[4:8] != b"moof":
        return True, None, "raw_segment"

    moof_size, _ = struct.unpack(">I4s", payload_bytes[0:8])
    if moof_size < _MIN_MOOF_BOX_BYTES or moof_size > total_len:
        return False, None, "corrupted_mp4_moof_box"

    mfhd_sequence: int | None = None
    offset = _MIN_BOX_HEADER_BYTES
    while offset < moof_size:
        if moof_size - offset < _MIN_BOX_HEADER_BYTES:
            return False, None, "corrupted_mp4_moof_box"
        child_size, child_type = struct.unpack(
            ">I4s", payload_bytes[offset : offset + 8]
        )
        if child_size < _MIN_BOX_HEADER_BYTES or offset + child_size > moof_size:
            return False, None, "corrupted_mp4_moof_box"
        if child_type == b"mfhd":
            if child_size < _MFHD_BOX_BYTES:
                return False, None, "corrupted_mp4_moof_box"
            _, mfhd_sequence = struct.unpack(
                ">II", payload_bytes[offset + 8 : offset + 16]
            )
        offset += child_size

    if mfhd_sequence is None or offset != moof_size:
        return False, None, "corrupted_mp4_moof_box"

    mdat_offset = moof_size
    if total_len - mdat_offset < _MIN_BOX_HEADER_BYTES:
        return False, None, "corrupted_mp4_moof_box"

    mdat_size, mdat_type = struct.unpack(
        ">I4s", payload_bytes[mdat_offset : mdat_offset + 8]
    )
    if mdat_type != b"mdat" or mdat_size < _MIN_BOX_HEADER_BYTES:
        return False, None, "corrupted_mp4_moof_box"
    if mdat_offset + mdat_size != total_len:
        return False, None, "corrupted_mp4_moof_box"

    return True, mfhd_sequence, "iso_bmff_moof"


def detect_moof_qc_glitch(
    payload_bytes: bytes,
    *,
    expected_min_bytes: int = 8,
) -> tuple[bool, str]:
    """Detect truncated or corrupted fMP4 moof fragment payloads."""
    if len(payload_bytes) < expected_min_bytes:
        return (
            True,
            f"Truncated moof fragment: {len(payload_bytes)} bytes < {expected_min_bytes} minimum.",
        )
    if all(byte == 0 for byte in payload_bytes):
        return True, "All-zero null moof fragment detected."
    if all(byte == 0xFF for byte in payload_bytes):
        return True, "All-0xFF corrupted moof fragment detected."
    return False, ""


class LiveStreamIngestService:
    """Tenant-scoped growing-file live stream ingest with chained moof checkpoints."""

    def __init__(
        self,
        db: Batch2SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "ingest_id": str(row["ingest_id"]),
            "tenant_id": str(row["tenant_id"]),
            "stream_name": str(row["stream_name"]),
            "source_url": str(row["source_url"]),
            "token_hash": str(row["token_hash"]),
            "moof_sequence": int(row["moof_sequence"]),
            "committed_bytes": int(row["committed_bytes"]),
            "checkpoint_sha256": str(row["checkpoint_sha256"]),
            "ingest_to_edit_ms": float(row["ingest_to_edit_ms"]),
            "qc_glitch_flagged": bool(row["qc_glitch_flagged"]),
            "qc_notes": str(row["qc_notes"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _segment_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "segment_id": str(row["segment_id"]),
            "ingest_id": str(row["ingest_id"]),
            "tenant_id": str(row["tenant_id"]),
            "moof_sequence": int(row["moof_sequence"]),
            "byte_offset": int(row["byte_offset"]),
            "byte_length": int(row["byte_length"]),
            "box_format": str(row["box_format"]),
            "segment_sha256": str(row["segment_sha256"]),
            "qc_passed": bool(row["qc_passed"]),
            "created_at": str(row["created_at"]),
        }

    def get_growing_file_path(self, tenant_id: str, ingest_id: str) -> Path:
        """Return the tenant-isolated on-disk path for an ingest's growing MP4 file."""
        return self._db.storage_root / tenant_id / "live_ingests" / f"{ingest_id}.mp4"

    @staticmethod
    def _atomic_append_growing_file(target_path: Path, payload_bytes: bytes) -> int:
        """Atomically append payload_bytes to target_path via staging .tmp + fsync + os.replace."""
        target_path.parent.mkdir(parents=True, exist_ok=True)
        existing_bytes = target_path.read_bytes() if target_path.exists() else b""
        byte_offset = len(existing_bytes)
        tmp_path = target_path.with_name(
            f".{target_path.name}.{secrets.token_hex(6)}.tmp"
        )
        try:
            with tmp_path.open("wb") as handle:
                if existing_bytes:
                    handle.write(existing_bytes)
                handle.write(payload_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            raise
        return byte_offset

    def _get_active_row(self, tenant_id: str, ingest_id: str) -> sqlite3.Row:
        row = self._db.conn.execute(
            """
            SELECT ingest_id, tenant_id, stream_name, source_url, token_hash,
                   moof_sequence, committed_bytes, checkpoint_sha256,
                   ingest_to_edit_ms, qc_glitch_flagged, qc_notes, status,
                   version, deleted, created_at, updated_at
            FROM svd_b2_live_ingests
            WHERE tenant_id = ? AND ingest_id = ? AND deleted = 0
            """,
            (tenant_id, ingest_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Live ingest '{ingest_id}' not found for tenant '{tenant_id}'."
            )
        return row

    def create_ingest(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        stream_name: str,
        source_url: str,
        stream_token: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a new growing-file live stream ingest session."""
        cleaned_tenant = tenant_id.strip()
        cleaned_actor = actor_id.strip()
        if not cleaned_tenant or not cleaned_actor:
            raise DomainValidationError(
                "tenant_id and actor_id must be non-empty.",
                code="INVALID_ACTOR_OR_TENANT",
            )

        cleaned_name = stream_name.strip()
        if not cleaned_name or ".." in cleaned_name or "\x00" in cleaned_name:
            raise DomainValidationError(
                "stream_name must be non-empty and must not contain path traversal ('..').",
                code="INVALID_STREAM_NAME",
            )

        validated_url = validate_public_https_url(source_url)

        if len(stream_token) < MIN_STREAM_TOKEN_LEN or not stream_token.strip():
            raise DomainValidationError(
                f"stream_token must be at least {MIN_STREAM_TOKEN_LEN} characters long.",
                code="WEAK_STREAM_TOKEN",
            )

        token_hash = hmac_sha256_hex(self._db.signing_secret, stream_token)
        request_payload = {
            "stream_name": cleaned_name,
            "source_url": validated_url,
            "token_hash": token_hash,
        }

        hit = self._db.check_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        self._limiter.consume(cleaned_tenant)

        ingest_id = f"ing_{secrets.token_hex(8)}"
        now = utc_now_iso()
        initial_checkpoint = sha256_hex(b"")

        self._db.conn.execute(
            """
            INSERT INTO svd_b2_live_ingests (
                ingest_id, tenant_id, stream_name, source_url, token_hash,
                moof_sequence, committed_bytes, checkpoint_sha256,
                ingest_to_edit_ms, qc_glitch_flagged, qc_notes, status,
                version, deleted, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, 0, 0, ?, 0.0, 0, '', 'ingesting', 1, 0, ?, ?)
            """,
            (
                ingest_id,
                cleaned_tenant,
                cleaned_name,
                validated_url,
                token_hash,
                initial_checkpoint,
                now,
                now,
            ),
        )
        self._db.conn.commit()

        record = self.get_ingest(cleaned_tenant, ingest_id)

        self._db.append_usage_ledger(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            resource_id=ingest_id,
            actor_id=cleaned_actor,
            bytes_transferred=0,
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=f"ingest/{ingest_id}",
            data={
                "action": "created",
                "ingest_id": ingest_id,
                "stream_name": cleaned_name,
                "source_url": validated_url,
                "moof_sequence": 0,
                "committed_bytes": 0,
                "checkpoint_sha256": initial_checkpoint,
                "status": "ingesting",
                "version": 1,
                "actor_id": cleaned_actor,
            },
        )

        self._db.save_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )

        return 201, record

    def list_ingests(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active (non-deleted) live ingests for a tenant."""
        rows = self._db.conn.execute(
            """
            SELECT ingest_id, tenant_id, stream_name, source_url, token_hash,
                   moof_sequence, committed_bytes, checkpoint_sha256,
                   ingest_to_edit_ms, qc_glitch_flagged, qc_notes, status,
                   version, deleted, created_at, updated_at
            FROM svd_b2_live_ingests
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_ingest(self, tenant_id: str, ingest_id: str) -> dict[str, Any]:
        """Retrieve a single active live ingest scoped to a tenant."""
        row = self._get_active_row(tenant_id, ingest_id)
        return self._row_to_dict(row)

    def list_segments(self, tenant_id: str, ingest_id: str) -> list[dict[str, Any]]:
        """List all committed segments for an active tenant-scoped live ingest."""
        self._get_active_row(tenant_id, ingest_id)
        rows = self._db.conn.execute(
            """
            SELECT segment_id, ingest_id, tenant_id, moof_sequence,
                   byte_offset, byte_length, box_format, segment_sha256,
                   qc_passed, created_at
            FROM svd_b2_live_segments
            WHERE tenant_id = ? AND ingest_id = ?
            ORDER BY moof_sequence ASC
            """,
            (tenant_id, ingest_id),
        ).fetchall()
        return [self._segment_row_to_dict(row) for row in rows]

    def append_moof_checkpoint(
        self,
        tenant_id: str,
        actor_id: str,
        ingest_id: str,
        *,
        payload_bytes: bytes,
        moof_sequence: int,
        expected_version: int,
        corrupt_tail: bool = False,
    ) -> dict[str, Any]:
        """Append a monotonic fMP4 moof checkpoint or atomically roll back a corrupt tail."""
        started = time.perf_counter()
        self._limiter.consume(tenant_id)

        row = self._get_active_row(tenant_id, ingest_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for ingest '{ingest_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        current_seq = int(row["moof_sequence"])
        if moof_sequence <= current_seq:
            raise DomainValidationError(
                f"moof_sequence ({moof_sequence}) must be greater than current ({current_seq}).",
                code="NON_MONOTONIC_MOOF_SEQUENCE",
            )

        parsed_ok, parsed_seq, box_format = parse_mp4_moof_segment(payload_bytes)
        glitch_flagged, glitch_note = detect_moof_qc_glitch(payload_bytes)
        seq_mismatch = (
            parsed_ok and parsed_seq is not None and parsed_seq != moof_sequence
        )
        is_corrupt = corrupt_tail or glitch_flagged or not parsed_ok or seq_mismatch
        now = utc_now_iso()
        next_version = current_version + 1

        if is_corrupt:
            reasons: list[str] = []
            if corrupt_tail:
                reasons.append("Corrupt tail rolled back.")
            if not parsed_ok:
                reasons.append(f"Invalid MP4 moof segment ({box_format}).")
            if seq_mismatch:
                reasons.append(
                    f"MP4 mfhd sequence ({parsed_seq}) does not match moof_sequence ({moof_sequence})."
                )
            if glitch_flagged and glitch_note:
                reasons.append(glitch_note)
            qc_notes = " ".join(reasons)

            opened = self._breaker.record_failure(tenant_id)
            next_status = (
                "degraded"
                if opened or self._breaker.is_degraded(tenant_id)
                else str(row["status"])
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

            cur = self._db.conn.execute(
                """
                UPDATE svd_b2_live_ingests
                SET ingest_to_edit_ms = ?,
                    qc_glitch_flagged = 1,
                    qc_notes = ?,
                    status = ?,
                    version = ?,
                    updated_at = ?
                WHERE ingest_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
                """,
                (
                    elapsed_ms,
                    qc_notes,
                    next_status,
                    next_version,
                    now,
                    ingest_id,
                    tenant_id,
                    current_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update conflict for ingest '{ingest_id}'.",
                    current_version=current_version,
                )
            self._db.conn.commit()

            updated = self.get_ingest(tenant_id, ingest_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=f"ingest/{ingest_id}",
                data={
                    "action": "moof_rollback",
                    "ingest_id": ingest_id,
                    "attempted_moof_sequence": moof_sequence,
                    "moof_sequence": updated["moof_sequence"],
                    "committed_bytes": updated["committed_bytes"],
                    "checkpoint_sha256": updated["checkpoint_sha256"],
                    "box_format": box_format,
                    "qc_glitch_flagged": True,
                    "qc_notes": qc_notes,
                    "circuit_degraded": self._breaker.is_degraded(tenant_id),
                    "status": updated["status"],
                    "version": updated["version"],
                    "actor_id": actor_id,
                },
            )
            return updated

        prev_sha = str(row["checkpoint_sha256"])
        new_sha = sha256_hex(f"{prev_sha}:{moof_sequence}:".encode() + payload_bytes)
        segment_sha = sha256_hex(payload_bytes)
        byte_offset = self._atomic_append_growing_file(
            self.get_growing_file_path(tenant_id, ingest_id),
            payload_bytes,
        )
        new_committed_bytes = int(row["committed_bytes"]) + len(payload_bytes)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        segment_id = f"seg_{secrets.token_hex(8)}"

        self._breaker.record_success(tenant_id)

        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_live_ingests
            SET moof_sequence = ?,
                committed_bytes = ?,
                checkpoint_sha256 = ?,
                ingest_to_edit_ms = ?,
                qc_glitch_flagged = 0,
                qc_notes = '',
                status = 'ingesting',
                version = ?,
                updated_at = ?
            WHERE ingest_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (
                moof_sequence,
                new_committed_bytes,
                new_sha,
                elapsed_ms,
                next_version,
                now,
                ingest_id,
                tenant_id,
                current_version,
            ),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent update conflict for ingest '{ingest_id}'.",
                current_version=current_version,
            )

        self._db.conn.execute(
            """
            INSERT INTO svd_b2_live_segments (
                segment_id, ingest_id, tenant_id, moof_sequence,
                byte_offset, byte_length, box_format, segment_sha256,
                qc_passed, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                segment_id,
                ingest_id,
                tenant_id,
                moof_sequence,
                byte_offset,
                len(payload_bytes),
                box_format,
                segment_sha,
                now,
            ),
        )
        self._db.conn.commit()

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=ingest_id,
            actor_id=actor_id,
            bytes_transferred=len(payload_bytes),
            units_consumed=1,
        )

        updated = self.get_ingest(tenant_id, ingest_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"ingest/{ingest_id}",
            data={
                "action": "moof_checkpoint",
                "ingest_id": ingest_id,
                "segment_id": segment_id,
                "moof_sequence": moof_sequence,
                "box_format": box_format,
                "committed_bytes": new_committed_bytes,
                "checkpoint_sha256": new_sha,
                "ingest_to_edit_ms": elapsed_ms,
                "within_sla": elapsed_ms < INGEST_TO_EDIT_SLA_MS,
                "qc_glitch_flagged": False,
                "version": updated["version"],
                "actor_id": actor_id,
            },
        )
        return updated

    def delete_ingest(
        self,
        tenant_id: str,
        actor_id: str,
        ingest_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Soft-delete a live ingest session, remove its growing file, and preserve the ledger."""
        self._limiter.consume(tenant_id)
        row = self._get_active_row(tenant_id, ingest_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for ingest '{ingest_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        now = utc_now_iso()
        next_version = current_version + 1
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_live_ingests
            SET deleted = 1,
                status = 'deleted',
                version = ?,
                updated_at = ?
            WHERE ingest_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (next_version, now, ingest_id, tenant_id, current_version),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent delete conflict for ingest '{ingest_id}'.",
                current_version=current_version,
            )
        self._db.conn.commit()

        self.get_growing_file_path(tenant_id, ingest_id).unlink(missing_ok=True)

        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"ingest/{ingest_id}",
            data={
                "action": "deleted",
                "ingest_id": ingest_id,
                "version": next_version,
                "actor_id": actor_id,
            },
        )

        return {"deleted": True, "ingest_id": ingest_id}
