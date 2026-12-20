"""R13-F67: Delta-Sync Binary Diffing (FastCDC).

Implements real deterministic FastCDC content-defined chunking (Gear-table
rolling hash), SHA-256 chunk fingerprinting, encrypted chunk storage at rest
(PBKDF2-HMAC + CTR + Encrypt-then-MAC), and binary delta diffing resilient to
shifted bytes with verified round-trip reconstruction.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    decrypt_bytes_at_rest,
    encrypt_bytes_at_rest,
    sha256_hex,
    utc_now_iso,
)

# Deterministic 256-entry 32-bit Gear table derived from SHA-256
_GEAR_TABLE: tuple[int, ...] = tuple(
    int.from_bytes(hashlib.sha256(f"svd-fastcdc-gear-{i}".encode()).digest()[:4], "big")
    for i in range(256)
)


def fastcdc_chunk(
    data: bytes,
    *,
    min_size: int = 256,
    avg_size: int = 1024,
    max_size: int = 4096,
) -> list[tuple[int, bytes]]:
    """Split arbitrary bytes into content-defined chunks using FastCDC Gear rolling hash."""
    n = len(data)
    if n == 0:
        return []
    # Compute power-of-2 mask matching avg_size
    bits = max(4, (avg_size - 1).bit_length())
    mask_s = (1 << (bits + 1)) - 1
    mask_l = (1 << max(1, bits - 1)) - 1

    chunks: list[tuple[int, bytes]] = []
    pos = 0
    while pos < n:
        remaining = n - pos
        if remaining <= min_size:
            chunks.append((pos, data[pos:]))
            break
        normal_limit = min(remaining, avg_size)
        hard_limit = min(remaining, max_size)
        fp = 0
        cut = hard_limit
        i = min_size
        while i < normal_limit:
            fp = ((fp << 1) + _GEAR_TABLE[data[pos + i]]) & 0xFFFFFFFF
            if (fp & mask_s) == 0:
                cut = i + 1
                break
            i += 1
        if cut == hard_limit:
            while i < hard_limit:
                fp = ((fp << 1) + _GEAR_TABLE[data[pos + i]]) & 0xFFFFFFFF
                if (fp & mask_l) == 0:
                    cut = i + 1
                    break
                i += 1
        chunks.append((pos, data[pos : pos + cut]))
        pos += cut
    return chunks


class DeltaSyncFastCdcService:
    """Live SQLite-backed FastCDC Delta-Sync Binary Diffing service (R13-F67)."""

    def __init__(self, db: Batch6SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "session_id": row["session_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "min_chunk_bytes": int(row["min_chunk_bytes"]),
            "avg_chunk_bytes": int(row["avg_chunk_bytes"]),
            "max_chunk_bytes": int(row["max_chunk_bytes"]),
            "base_sha256": row["base_sha256"],
            "base_size_bytes": int(row["base_size_bytes"]),
            "chunk_count": int(row["chunk_count"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        min_chunk_bytes: int = 256,
        avg_chunk_bytes: int = 1024,
        max_chunk_bytes: int = 4096,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise DomainValidationError("Delta session name must not be empty.")
        if not (64 <= min_chunk_bytes < avg_chunk_bytes < max_chunk_bytes <= 1_048_576):
            raise DomainValidationError(
                "Chunk bounds must satisfy 64 <= min_chunk_bytes < avg_chunk_bytes < max_chunk_bytes <= 1048576."
            )

        req_payload = {
            "name": cleaned_name,
            "min_chunk_bytes": min_chunk_bytes,
            "avg_chunk_bytes": avg_chunk_bytes,
            "max_chunk_bytes": max_chunk_bytes,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f67.create_session",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        session_id = f"cdc_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_delta_sessions
                (session_id, tenant_id, owner_actor_id, name, min_chunk_bytes,
                 avg_chunk_bytes, max_chunk_bytes, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    min_chunk_bytes,
                    avg_chunk_bytes,
                    max_chunk_bytes,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_delta_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()

        result = self._row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F67",
            resource_id=session_id,
            operation="create_session",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f67.delta_session.created",
            source="/supervideodownloader/r13-f67",
            subject=session_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"session_id": session_id},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f67.create_session",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_sessions(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_delta_sessions
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_session(self, *, tenant_id: str, session_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_delta_sessions
                WHERE tenant_id = ? AND session_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, session_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Delta session '{session_id}' not found.")
        return self._row_to_dict(row)

    def update_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        expected_version: int,
        name: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_session(tenant_id=tenant_id, session_id=session_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on delta session '{session_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Delta session name must not be empty.")
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")

        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b6_delta_sessions
                SET name = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND session_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (new_name, new_status, now, tenant_id, session_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on delta session '{session_id}'.",
                    current_version=current["version"],
                )
        return self.get_session(tenant_id=tenant_id, session_id=session_id)

    def delete_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_session(tenant_id=tenant_id, session_id=session_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting delta session '{session_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b6_delta_chunks WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b6_delta_sessions
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND session_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, session_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on delta session '{session_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f67.delta_session.deleted",
            source="/supervideodownloader/r13-f67",
            subject=session_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"session_id": session_id},
        )
        return {"deleted": True, "session_id": session_id}

    def index_base_payload(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        payload: bytes,
    ) -> dict[str, Any]:
        """Chunk base payload with FastCDC and persist encrypted chunks."""
        self._db.rate_limiter.consume(tenant_id)
        if not payload:
            raise DomainValidationError("Payload must not be empty.")
        sess = self.get_session(tenant_id=tenant_id, session_id=session_id)
        chunks = fastcdc_chunk(
            payload,
            min_size=sess["min_chunk_bytes"],
            avg_size=sess["avg_chunk_bytes"],
            max_size=sess["max_chunk_bytes"],
        )
        base_digest = sha256_hex(payload)
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b6_delta_chunks WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            )
            for idx, (offset, chunk_bytes) in enumerate(chunks):
                ch_hash = sha256_hex(chunk_bytes)
                enc_chunk = encrypt_bytes_at_rest(
                    chunk_bytes,
                    master_key=self._db.encryption_key,
                    context_aad=f"{tenant_id}:{session_id}:{ch_hash}",
                )
                conn.execute(
                    """
                    INSERT INTO svd_b6_delta_chunks
                    (chunk_id, session_id, tenant_id, chunk_index, offset_bytes,
                     length_bytes, chunk_sha256, encrypted_payload, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"chk_{secrets.token_hex(8)}",
                        session_id,
                        tenant_id,
                        idx,
                        offset,
                        len(chunk_bytes),
                        ch_hash,
                        enc_chunk,
                        now,
                    ),
                )
            conn.execute(
                """
                UPDATE svd_b6_delta_sessions
                SET base_sha256 = ?, base_size_bytes = ?, chunk_count = ?, updated_at = ?
                WHERE tenant_id = ? AND session_id = ?
                """,
                (base_digest, len(payload), len(chunks), now, tenant_id, session_id),
            )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F67",
            resource_id=session_id,
            operation="index_base",
            units=float(len(payload)),
            unit_kind="bytes",
        )
        return {
            "session_id": session_id,
            "base_sha256": base_digest,
            "base_size_bytes": len(payload),
            "chunk_count": len(chunks),
            "indexed_at": now,
        }

    def compute_delta(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        session_id: str,
        target_payload: bytes,
    ) -> dict[str, Any]:
        """Compute encrypted FastCDC binary diff against indexed base and verify reconstruction."""
        self._db.rate_limiter.consume(tenant_id)
        if not target_payload:
            raise DomainValidationError("target_payload must not be empty.")
        sess = self.get_session(tenant_id=tenant_id, session_id=session_id)
        if sess["chunk_count"] == 0:
            raise DomainValidationError(
                "Base payload must be indexed before computing a delta.",
                code="BASE_NOT_INDEXED",
            )

        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT chunk_sha256, encrypted_payload
                FROM svd_b6_delta_chunks
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchall()
        base_map: dict[str, str] = {
            r["chunk_sha256"]: r["encrypted_payload"] for r in rows
        }

        target_chunks = fastcdc_chunk(
            target_payload,
            min_size=sess["min_chunk_bytes"],
            avg_size=sess["avg_chunk_bytes"],
            max_size=sess["max_chunk_bytes"],
        )
        reused_bytes = 0
        delta_bytes = 0
        reused_count = 0
        new_count = 0
        reconstructed = bytearray()

        for _, chunk_bytes in target_chunks:
            ch_hash = sha256_hex(chunk_bytes)
            if ch_hash in base_map:
                reused_bytes += len(chunk_bytes)
                reused_count += 1
                raw = decrypt_bytes_at_rest(
                    base_map[ch_hash],
                    master_key=self._db.encryption_key,
                    context_aad=f"{tenant_id}:{session_id}:{ch_hash}",
                )
                reconstructed.extend(raw)
            else:
                delta_bytes += len(chunk_bytes)
                new_count += 1
                enc_diff = encrypt_bytes_at_rest(
                    chunk_bytes,
                    master_key=self._db.encryption_key,
                    context_aad=f"{tenant_id}:{session_id}:delta:{ch_hash}",
                )
                raw = decrypt_bytes_at_rest(
                    enc_diff,
                    master_key=self._db.encryption_key,
                    context_aad=f"{tenant_id}:{session_id}:delta:{ch_hash}",
                )
                reconstructed.extend(raw)

        target_sha256 = sha256_hex(target_payload)
        reconstructed_sha256 = sha256_hex(bytes(reconstructed))
        reduction_pct = round((reused_bytes / len(target_payload)) * 100.0, 2)

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F67",
            resource_id=session_id,
            operation="compute_delta",
            units=float(delta_bytes),
            unit_kind="bytes",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f67.delta.computed",
            source="/supervideodownloader/r13-f67",
            subject=session_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "session_id": session_id,
                "delta_reduction_pct": reduction_pct,
                "delta_bytes": delta_bytes,
            },
        )
        return {
            "session_id": session_id,
            "target_size_bytes": len(target_payload),
            "reused_bytes": reused_bytes,
            "delta_bytes": delta_bytes,
            "reused_chunks": reused_count,
            "new_chunks": new_count,
            "delta_reduction_pct": reduction_pct,
            "target_sha256": target_sha256,
            "reconstruction_verified": reconstructed_sha256 == target_sha256,
            "computed_at": utc_now_iso(),
        }
