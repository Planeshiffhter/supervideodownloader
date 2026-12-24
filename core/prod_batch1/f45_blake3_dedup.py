"""F45: private local dual-hash metadata receipts, never storage or release grants."""

from __future__ import annotations

import hmac
import re
import secrets
import sqlite3
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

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
    import blake3 as _blake3_module
except ImportError:
    _blake3_module = None

FEATURE_ID = "R13-F45"
CLOUDEVENT_TYPE = "com.aether.r13.blake3_content_hash_deduplicator.v1"
MAX_CHUNK = 8 * 1024 * 1024
_TABLE = "svd_b1_f45_hash_receipts"


def compute_blake3_hex(data: bytes) -> str:
    if _blake3_module is None:
        raise DomainValidationError("BLAKE3 is unavailable.", code="BLAKE3_UNAVAILABLE")
    return _blake3_module.blake3(data).hexdigest()


def _identifier(value: str, field: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise DomainValidationError(f"Invalid {field}.", code="INVALID_IDENTIFIER")
    return value


def _uri_digest(value: str) -> str:
    # The caller's locator is inert and only binds the replay request.
    try:
        if (
            not isinstance(value, str)
            or len(value) > 2048
            or not value.isascii()
            or any(c.isspace() for c in value)
        ):
            raise ValueError
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"s3", "https"}
            or not parsed.hostname
            or not parsed.path
            or not re.fullmatch(r"[A-Za-z0-9.-]+", parsed.netloc)
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError
    except ValueError:
        raise DomainValidationError(
            "Invalid inert storage locator.", code="INVALID_STORAGE_URI"
        ) from None
    return sha256_hex(value.encode())


def _record(row):
    return dict(row) | {
        "deleted": bool(row["deleted"]),
        "evidence_source": "local_dual_hash",
        "storage_verified": False,
        "release_authorized": False,
        "network_bytes_saved": 0,
    }


class Blake3DeduplicatorService:
    def __init__(self, db: Batch1SqliteDatabase, limiter=None, breaker=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def _guard_tenant(self, tenant_id):
        _identifier(tenant_id, "tenant")
        if self._breaker.is_degraded(tenant_id):
            raise RateLimitExceededError(
                "Deduplication circuit is open.", retry_after_seconds=30.0
            )
        self._limiter.consume(tenant_id)

    @contextmanager
    def _write(self, tenant):
        try:
            with self._db.transaction() as conn:
                yield conn
        except sqlite3.Error:
            self._breaker.record_failure(tenant)
            raise DomainValidationError(
                "Local receipt persistence failed.", code="STORAGE_WRITE_FAILED"
            ) from None
        else:
            self._breaker.record_success(tenant)

    def _row(self, conn, tenant, actor, chunk):
        row = conn.execute(
            f"SELECT * FROM {_TABLE} WHERE tenant_id=? AND actor_id=? AND chunk_id=? AND deleted=0",
            (tenant, actor, chunk),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Local hash receipt not found.")
        return row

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
        self._guard_tenant(tenant_id)
        _identifier(actor_id, "actor")
        locator = _uri_digest(storage_uri)
        if not isinstance(data_bytes, bytes):
            raise DomainValidationError("Expected bytes.", code="INVALID_CHUNK_DATA")
        if not data_bytes:
            raise DomainValidationError("Empty chunk.", code="EMPTY_CHUNK")
        if len(data_bytes) > MAX_CHUNK:
            raise DomainValidationError(
                "Chunk exceeds local review limit.", code="CHUNK_TOO_LARGE"
            )
        if idempotency_key is not None:
            _identifier(idempotency_key, "idempotency key")
            idempotency_key = sha256_hex(f"f45-v2\0{actor_id}\0{idempotency_key}")
        digest = compute_blake3_hex(data_bytes)
        if blake3_hex_override is not None and (
            not isinstance(blake3_hex_override, str)
            or not re.fullmatch(r"[0-9a-fA-F]{64}", blake3_hex_override)
            or not hmac.compare_digest(digest, blake3_hex_override.lower())
        ):
            raise DomainValidationError(
                "BLAKE3 claim does not match local bytes.", code="INVALID_HASH"
            )
        sha = sha256_hex(data_bytes)
        size = len(data_bytes)
        payload = {
            "actor_id": actor_id,
            "blake3_hex": digest,
            "sha256_hex": sha,
            "byte_size": size,
            "locator_digest": locator,
            "receipt_version": 2,
        }
        with self._write(tenant_id) as conn:
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
            )
            if hit is not None:
                try:
                    self._row(conn, tenant_id, actor_id, hit.body["chunk_id"])
                except ResourceNotFoundError:
                    raise DomainValidationError(
                        "Receipt is no longer active.", code="STALE_RECEIPT"
                    ) from None
                return hit.status, hit.body
            old = conn.execute(
                f"SELECT * FROM {_TABLE} WHERE tenant_id=? AND actor_id=? AND blake3_hex=? AND deleted=0",
                (tenant_id, actor_id, digest),
            ).fetchone()
            now = utc_now_iso()
            if old is not None:
                if (
                    not hmac.compare_digest(old["sha256_hex"], sha)
                    or old["byte_size"] != size
                ):
                    raise DomainValidationError(
                        "BLAKE3 match failed SHA-256/size confirmation.",
                        code="HASH_COLLISION_DETECTED",
                    )
                chunk = old["chunk_id"]
                conn.execute(
                    f"UPDATE {_TABLE} SET ref_count=ref_count+1, version=version+1, updated_at=? WHERE tenant_id=? AND chunk_id=?",
                    (now, tenant_id, chunk),
                )
                status = 200
            else:
                chunk = "chk_" + secrets.token_hex(16)
                conn.execute(
                    f"INSERT INTO {_TABLE} (tenant_id,actor_id,chunk_id,blake3_hex,sha256_hex,byte_size,ref_count,version,deleted,created_at,updated_at) VALUES (?,?,?,?,?,?,1,1,0,?,?)",
                    (tenant_id, actor_id, chunk, digest, sha, size, now, now),
                )
                status = 201
            record = _record(self._row(conn, tenant_id, actor_id, chunk))
            record["deduplicated"] = old is not None
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=chunk,
                actor_id=actor_id,
                bytes_transferred=0,
                bytes_saved=0,
                units_consumed=0,
            )
            event = self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=CLOUDEVENT_TYPE,
                subject=chunk,
                data={
                    "action": "local_hash_review",
                    "actor_id": actor_id,
                    "deduplicated": old is not None,
                    "version": record["version"],
                },
            )
            record["event_id"] = event["id"]
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
                response_status=status,
                response_body=record,
            )
        return status, record

    def get_chunk(self, tenant_id: str, chunk_id: str, *, actor_id: str):
        return _record(
            self._row(
                self._db.conn,
                _identifier(tenant_id, "tenant"),
                _identifier(actor_id, "actor"),
                _identifier(chunk_id, "chunk"),
            )
        )

    def list_chunks(self, tenant_id: str, *, actor_id: str):
        rows = self._db.conn.execute(
            f"SELECT * FROM {_TABLE} WHERE tenant_id=? AND actor_id=? AND deleted=0 ORDER BY created_at, chunk_id LIMIT 250",
            (_identifier(tenant_id, "tenant"), _identifier(actor_id, "actor")),
        ).fetchall()
        return [_record(row) for row in rows]

    def get_savings_summary(self, tenant_id: str, *, actor_id: str):
        row = self._db.conn.execute(
            f"""SELECT COUNT(*) AS active,
                COALESCE(SUM(ref_count),0) AS refs,
                COALESCE(SUM(ref_count * byte_size),0) AS logical,
                COALESCE(SUM((ref_count - 1) * byte_size),0) AS repeated
                FROM {_TABLE} WHERE tenant_id=? AND actor_id=? AND deleted=0""",
            (_identifier(tenant_id, "tenant"), _identifier(actor_id, "actor")),
        ).fetchone()
        return {
            "tenant_id": tenant_id,
            "feature_id": FEATURE_ID,
            "active_chunks": row["active"],
            "total_references": row["refs"],
            "total_logical_bytes": row["logical"],
            "repeated_local_bytes": row["repeated"],
            "bytes_transferred": 0,
            "bytes_saved": 0,
            "savings_ratio_pct": None,
            "storage_verified": False,
        }

    def delete_chunk(
        self, tenant_id: str, actor_id: str, chunk_id: str, *, expected_version: int
    ):
        self._guard_tenant(tenant_id)
        _identifier(actor_id, "actor")
        _identifier(chunk_id, "chunk")
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Invalid version.", code="INVALID_VERSION")
        with self._write(tenant_id) as conn:
            row = self._row(conn, tenant_id, actor_id, chunk_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Receipt changed.", current_version=row["version"]
                )
            now = utc_now_iso()
            conn.execute(
                f"UPDATE {_TABLE} SET deleted=1, version=version+1, updated_at=? WHERE tenant_id=? AND chunk_id=?",
                (now, tenant_id, chunk_id),
            )
            event = self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=CLOUDEVENT_TYPE,
                subject=chunk_id,
                data={
                    "action": "local_receipt_retired",
                    "actor_id": actor_id,
                    "version": expected_version + 1,
                },
            )
            return {
                "chunk_id": chunk_id,
                "tenant_id": tenant_id,
                "deleted": True,
                "version": expected_version + 1,
                "updated_at": now,
                "event_id": event["id"],
            }
