"""Feature R13-F45: BLAKE3 Content-Hash Deduplicator with SHA-256 collision confirmation."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

try:
    import blake3 as _blake3_module  # type: ignore[import-not-found]
except ImportError:
    _blake3_module = None

FEATURE_ID = "R13-F45"
CLOUDEVENT_TYPE = "com.aether.r13.blake3_content_hash_deduplicator.v1"
_BLAKE2B_PERSON = b"svd-r13-f45-b3"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$")

__all__ = [
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "Blake3DeduplicatorService",
    "compute_blake3_hex",
]


def compute_blake3_hex(data: bytes) -> str:
    """Compute a 256-bit BLAKE3 digest, falling back to keyed BLAKE2b-256."""
    if _blake3_module is not None:
        return str(_blake3_module.blake3(data).hexdigest())
    return hashlib.blake2b(data, digest_size=32, person=_BLAKE2B_PERSON).hexdigest()


def _require_non_empty(value: str, field_name: str, *, code: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(
            f"{field_name} must be a non-empty string.", code=code
        )
    return value.strip()


def _validate_storage_uri(storage_uri: str) -> str:
    cleaned = _require_non_empty(storage_uri, "storage_uri", code="INVALID_STORAGE_URI")
    if not _URI_SCHEME_RE.match(cleaned):
        raise DomainValidationError(
            "storage_uri must include a valid URI scheme (for example, s3://bucket/key).",
            code="INVALID_STORAGE_URI",
        )
    return cleaned


def _validate_hex64(digest: str) -> str:
    if not isinstance(digest, str) or not _HEX64_RE.match(digest.strip()):
        raise DomainValidationError(
            "blake3_hex_override must be a 64-character hexadecimal string.",
            code="INVALID_HASH",
        )
    return digest.strip().lower()


def _row_to_chunk_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "chunk_id": str(row["chunk_id"]),
        "tenant_id": str(row["tenant_id"]),
        "blake3_hex": str(row["blake3_hex"]),
        "sha256_hex": str(row["sha256_hex"]),
        "byte_size": int(row["byte_size"]),
        "ref_count": int(row["ref_count"]),
        "storage_uri": str(row["storage_uri"]),
        "version": int(row["version"]),
        "deleted": bool(row["deleted"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


class Blake3DeduplicatorService:
    """Tenant-isolated BLAKE3 content-hash deduplicator backed by SQLite WAL."""

    def __init__(
        self,
        db: Batch1SqliteDatabase,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def _guard_tenant(self, tenant_id: str) -> str:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id", code="INVALID_TENANT")
        if self._breaker.is_degraded(clean_tenant):
            raise RateLimitExceededError(
                f"Deduplicator circuit breaker is open for tenant '{clean_tenant}'.",
                retry_after_seconds=30.0,
            )
        self._limiter.consume(clean_tenant)
        return clean_tenant

    def ingest_chunk(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        data_bytes: bytes,
        storage_uri: str,
        blake3_hex_override: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Ingest a content chunk with dual-hash (BLAKE3 + SHA-256) collision confirmation."""
        clean_tenant = self._guard_tenant(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id", code="INVALID_ACTOR")
        clean_uri = _validate_storage_uri(storage_uri)

        if not isinstance(data_bytes, (bytes, bytearray, memoryview)):
            raise DomainValidationError(
                "data_bytes must be raw bytes.", code="INVALID_CHUNK_DATA"
            )
        raw_bytes = bytes(data_bytes)
        byte_size = len(raw_bytes)
        if byte_size == 0:
            raise DomainValidationError(
                "data_bytes must not be empty.", code="EMPTY_CHUNK"
            )

        blake3_digest = (
            _validate_hex64(blake3_hex_override)
            if blake3_hex_override is not None
            else compute_blake3_hex(raw_bytes)
        )
        content_sha256 = sha256_hex(raw_bytes)

        request_payload = {
            "actor_id": clean_actor,
            "blake3_hex": blake3_digest,
            "byte_size": byte_size,
            "sha256_hex": content_sha256,
            "storage_uri": clean_uri,
        }
        hit = self._db.check_idempotency(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        try:
            existing = self._db.conn.execute(
                """
                SELECT chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                       ref_count, storage_uri, version, deleted, created_at, updated_at
                FROM svd_b1_blake3_chunks
                WHERE tenant_id = ? AND blake3_hex = ? AND deleted = 0
                """,
                (clean_tenant, blake3_digest),
            ).fetchone()
        except sqlite3.Error as exc:
            self._breaker.record_failure(clean_tenant)
            raise DomainValidationError(
                f"Failed to query deduplication index: {exc}",
                code="STORAGE_QUERY_FAILED",
            ) from exc

        now = utc_now_iso()

        if existing is not None:
            if not hmac.compare_digest(str(existing["sha256_hex"]), content_sha256):
                raise DomainValidationError(
                    "BLAKE3 collision rejected by SHA-256 confirmation",
                    code="HASH_COLLISION_DETECTED",
                )

            chunk_id = str(existing["chunk_id"])
            current_version = int(existing["version"])
            try:
                cursor = self._db.conn.execute(
                    """
                    UPDATE svd_b1_blake3_chunks
                    SET ref_count = ref_count + 1,
                        version = version + 1,
                        updated_at = ?
                    WHERE tenant_id = ? AND chunk_id = ? AND version = ? AND deleted = 0
                    """,
                    (now, clean_tenant, chunk_id, current_version),
                )
                if cursor.rowcount != 1:
                    raise OptimisticLockError(
                        f"Concurrent modification detected for chunk '{chunk_id}'.",
                        current_version=current_version,
                    )
                self._db.conn.commit()
                updated = self._db.conn.execute(
                    """
                    SELECT chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                           ref_count, storage_uri, version, deleted, created_at, updated_at
                    FROM svd_b1_blake3_chunks
                    WHERE tenant_id = ? AND chunk_id = ?
                    """,
                    (clean_tenant, chunk_id),
                ).fetchone()
            except sqlite3.Error as exc:
                self._breaker.record_failure(clean_tenant)
                raise DomainValidationError(
                    f"Failed to update deduplicated chunk: {exc}",
                    code="STORAGE_WRITE_FAILED",
                ) from exc

            self._db.append_usage_ledger(
                tenant_id=clean_tenant,
                feature_id=FEATURE_ID,
                resource_id=chunk_id,
                actor_id=clean_actor,
                bytes_transferred=0,
                bytes_saved=byte_size,
                units_consumed=1,
            )
            record = _row_to_chunk_dict(updated)
            record["deduplicated"] = True
            event = self._db.emit_cloudevent(
                tenant_id=clean_tenant,
                event_type=CLOUDEVENT_TYPE,
                subject=chunk_id,
                data={
                    "action": "deduplicated",
                    "actor_id": clean_actor,
                    "blake3_hex": blake3_digest,
                    "byte_size": byte_size,
                    "bytes_saved": byte_size,
                    "chunk_id": chunk_id,
                    "deduplicated": True,
                    "ref_count": record["ref_count"],
                    "sha256_hex": content_sha256,
                    "storage_uri": record["storage_uri"],
                    "version": record["version"],
                },
            )
            record["event_id"] = str(event["id"])
            self._db.save_idempotency(
                tenant_id=clean_tenant,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                response_status=200,
                response_body=record,
            )
            self._breaker.record_success(clean_tenant)
            return 200, record

        chunk_id = f"chk_{secrets.token_hex(8)}"
        try:
            # Prune any previously soft-deleted tombstone holding the unique (tenant_id, blake3_hex) key.
            self._db.conn.execute(
                """
                DELETE FROM svd_b1_blake3_chunks
                WHERE tenant_id = ? AND blake3_hex = ? AND deleted = 1
                """,
                (clean_tenant, blake3_digest),
            )
            self._db.conn.execute(
                """
                INSERT INTO svd_b1_blake3_chunks (
                    chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                    ref_count, storage_uri, version, deleted, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 1, ?, 1, 0, ?, ?)
                """,
                (
                    chunk_id,
                    clean_tenant,
                    blake3_digest,
                    content_sha256,
                    byte_size,
                    clean_uri,
                    now,
                    now,
                ),
            )
            self._db.conn.commit()
            inserted = self._db.conn.execute(
                """
                SELECT chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                       ref_count, storage_uri, version, deleted, created_at, updated_at
                FROM svd_b1_blake3_chunks
                WHERE tenant_id = ? AND chunk_id = ?
                """,
                (clean_tenant, chunk_id),
            ).fetchone()
        except sqlite3.Error as exc:
            self._breaker.record_failure(clean_tenant)
            raise DomainValidationError(
                f"Failed to persist new chunk: {exc}",
                code="STORAGE_WRITE_FAILED",
            ) from exc

        self._db.append_usage_ledger(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            resource_id=chunk_id,
            actor_id=clean_actor,
            bytes_transferred=byte_size,
            bytes_saved=0,
            units_consumed=1,
        )
        record = _row_to_chunk_dict(inserted)
        record["deduplicated"] = False
        event = self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=chunk_id,
            data={
                "action": "ingested",
                "actor_id": clean_actor,
                "blake3_hex": blake3_digest,
                "byte_size": byte_size,
                "bytes_transferred": byte_size,
                "chunk_id": chunk_id,
                "deduplicated": False,
                "ref_count": record["ref_count"],
                "sha256_hex": content_sha256,
                "storage_uri": clean_uri,
                "version": record["version"],
            },
        )
        record["event_id"] = str(event["id"])
        self._db.save_idempotency(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )
        self._breaker.record_success(clean_tenant)
        return 201, record

    def list_chunks(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active (non-deleted) chunks for a tenant."""
        clean_tenant = _require_non_empty(tenant_id, "tenant_id", code="INVALID_TENANT")
        rows = self._db.conn.execute(
            """
            SELECT chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                   ref_count, storage_uri, version, deleted, created_at, updated_at
            FROM svd_b1_blake3_chunks
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at ASC, chunk_id ASC
            """,
            (clean_tenant,),
        ).fetchall()
        return [_row_to_chunk_dict(row) for row in rows]

    def get_chunk(self, tenant_id: str, chunk_id: str) -> dict[str, Any]:
        """Fetch a single active chunk scoped strictly to tenant_id."""
        clean_tenant = _require_non_empty(tenant_id, "tenant_id", code="INVALID_TENANT")
        clean_chunk = _require_non_empty(chunk_id, "chunk_id", code="INVALID_CHUNK_ID")
        row = self._db.conn.execute(
            """
            SELECT chunk_id, tenant_id, blake3_hex, sha256_hex, byte_size,
                   ref_count, storage_uri, version, deleted, created_at, updated_at
            FROM svd_b1_blake3_chunks
            WHERE tenant_id = ? AND chunk_id = ? AND deleted = 0
            """,
            (clean_tenant, clean_chunk),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Chunk '{clean_chunk}' not found for tenant '{clean_tenant}'."
            )
        return _row_to_chunk_dict(row)

    def get_savings_summary(self, tenant_id: str) -> dict[str, Any]:
        """Compute exact transfer, savings, and savings ratio from the immutable usage ledger."""
        clean_tenant = _require_non_empty(tenant_id, "tenant_id", code="INVALID_TENANT")
        ledger = self._db.sum_usage_ledger(
            tenant_id=clean_tenant, feature_id=FEATURE_ID
        )
        bytes_transferred = ledger["bytes_transferred"]
        bytes_saved = ledger["bytes_saved"]
        total_logical_bytes = bytes_transferred + bytes_saved
        savings_ratio_pct = (
            round((bytes_saved / total_logical_bytes) * 100.0, 2)
            if total_logical_bytes > 0
            else 0.0
        )
        stats = self._db.conn.execute(
            """
            SELECT COUNT(*) AS active_chunks,
                   COALESCE(SUM(ref_count), 0) AS total_references
            FROM svd_b1_blake3_chunks
            WHERE tenant_id = ? AND deleted = 0
            """,
            (clean_tenant,),
        ).fetchone()
        return {
            "tenant_id": clean_tenant,
            "feature_id": FEATURE_ID,
            "bytes_transferred": bytes_transferred,
            "bytes_saved": bytes_saved,
            "total_logical_bytes": total_logical_bytes,
            "savings_ratio_pct": savings_ratio_pct,
            "active_chunks": int(stats["active_chunks"]),
            "total_references": int(stats["total_references"]),
            "ledger_entries": ledger["entries"],
        }

    def delete_chunk(
        self,
        tenant_id: str,
        actor_id: str,
        chunk_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Soft-delete a chunk with optimistic locking without refunding immutable usage ledger."""
        clean_tenant = self._guard_tenant(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id", code="INVALID_ACTOR")
        clean_chunk = _require_non_empty(chunk_id, "chunk_id", code="INVALID_CHUNK_ID")
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise DomainValidationError(
                "expected_version must be an integer >= 1.",
                code="INVALID_VERSION",
            )

        row = self._db.conn.execute(
            """
            SELECT chunk_id, blake3_hex, sha256_hex, version, deleted
            FROM svd_b1_blake3_chunks
            WHERE tenant_id = ? AND chunk_id = ?
            """,
            (clean_tenant, clean_chunk),
        ).fetchone()
        if row is None or int(row["deleted"]) == 1:
            raise ResourceNotFoundError(
                f"Chunk '{clean_chunk}' not found for tenant '{clean_tenant}'."
            )

        current_version = int(row["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Version conflict for chunk '{clean_chunk}': expected {expected_version}, found {current_version}.",
                current_version=current_version,
            )

        now = utc_now_iso()
        cursor = self._db.conn.execute(
            """
            UPDATE svd_b1_blake3_chunks
            SET deleted = 1,
                version = version + 1,
                updated_at = ?
            WHERE tenant_id = ? AND chunk_id = ? AND version = ? AND deleted = 0
            """,
            (now, clean_tenant, clean_chunk, expected_version),
        )
        if cursor.rowcount != 1:
            raise OptimisticLockError(
                f"Concurrent update conflict while deleting chunk '{clean_chunk}'.",
                current_version=current_version,
            )
        self._db.conn.commit()

        new_version = current_version + 1
        event = self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=clean_chunk,
            data={
                "action": "deleted",
                "actor_id": clean_actor,
                "blake3_hex": str(row["blake3_hex"]),
                "chunk_id": clean_chunk,
                "deleted": True,
                "sha256_hex": str(row["sha256_hex"]),
                "version": new_version,
            },
        )
        self._breaker.record_success(clean_tenant)
        return {
            "chunk_id": clean_chunk,
            "tenant_id": clean_tenant,
            "deleted": True,
            "version": new_version,
            "updated_at": now,
            "event_id": str(event["id"]),
        }
