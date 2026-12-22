"""R13-F43: S3/R2/GCS Multipart Accelerator 4-layer production service."""

from __future__ import annotations

import json
import math
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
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

__all__ = [
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "MAX_CHUNK_SIZE_BYTES",
    "MAX_OBJECT_BYTES",
    "MAX_PARTS",
    "MIN_CHUNK_SIZE_BYTES",
    "SUPPORTED_PROVIDERS",
    "RateLimitExceededError",
    "S3MultipartService",
    "recommend_chunk_size_bytes",
]

FEATURE_ID = "R13-F43"
CLOUDEVENT_TYPE = "com.aether.r13.s3_r2_gcs_multipart_accelerator.v1"
SUPPORTED_PROVIDERS = frozenset({"s3", "r2", "gcs"})

MIB_BYTES = 1024 * 1024
MIN_CHUNK_SIZE_BYTES = 5 * MIB_BYTES
MAX_CHUNK_SIZE_BYTES = 512 * MIB_BYTES
MAX_PARTS = 10_000
MAX_OBJECT_BYTES = MAX_CHUNK_SIZE_BYTES * MAX_PARTS

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _validate_non_empty(
    value: str, field_name: str, *, code: str = "VALIDATION_ERROR"
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(
            f"{field_name} must be a non-empty string.", code=code
        )
    return value.strip()


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise DomainValidationError(f"{field_name} must be a positive integer.")
    return value


def _validate_provider(provider: str) -> str:
    cleaned = _validate_non_empty(provider, "provider", code="INVALID_PROVIDER").lower()
    if cleaned not in SUPPORTED_PROVIDERS:
        allowed = ", ".join(sorted(SUPPORTED_PROVIDERS))
        raise DomainValidationError(
            f"Unsupported provider '{provider}'. Allowed providers: {allowed}.",
            code="INVALID_PROVIDER",
        )
    return cleaned


def _validate_bucket(bucket: str) -> str:
    cleaned = _validate_non_empty(bucket, "bucket", code="INVALID_BUCKET")
    if (
        not _BUCKET_RE.fullmatch(cleaned)
        or ".." in cleaned
        or ".-" in cleaned
        or "-." in cleaned
        or _IPV4_RE.fullmatch(cleaned)
    ):
        raise DomainValidationError(
            f"Invalid bucket name '{bucket}'. Must be 3-63 lowercase DNS-safe characters.",
            code="INVALID_BUCKET",
        )
    return cleaned


def _validate_object_key(object_key: str) -> str:
    cleaned = _validate_non_empty(object_key, "object_key", code="INVALID_OBJECT_KEY")
    if (
        len(cleaned.encode("utf-8")) > 1024
        or cleaned.startswith("/")
        or "\x00" in cleaned
    ):
        raise DomainValidationError(
            "Invalid object_key. Must be <= 1024 UTF-8 bytes without leading '/' or NUL.",
            code="INVALID_OBJECT_KEY",
        )
    segments = cleaned.split("/")
    if any(seg in {"", ".", ".."} for seg in segments):
        raise DomainValidationError(
            "Invalid object_key. Path traversal or empty path segments are not allowed.",
            code="INVALID_OBJECT_KEY",
        )
    return cleaned


def _validate_etag_sha256(etag_sha256: str) -> str:
    if not isinstance(etag_sha256, str) or not _SHA256_HEX_RE.fullmatch(
        etag_sha256.strip()
    ):
        raise DomainValidationError(
            "etag_sha256 must be a valid 64-character hexadecimal SHA-256 digest.",
            code="INVALID_ETAG_SHA256",
        )
    return etag_sha256.strip().lower()


def recommend_chunk_size_bytes(total_bytes: int, target_gbps: float = 10.0) -> int:
    """Return an optimal S3/R2/GCS multipart chunk size in bytes.

    Enforces provider bounds of 5 MiB..512 MiB and guarantees <= 10,000 parts.
    """
    _validate_positive_int(total_bytes, "total_bytes")
    if total_bytes > MAX_OBJECT_BYTES:
        raise DomainValidationError(
            f"total_bytes ({total_bytes}) exceeds max multipart object size ({MAX_OBJECT_BYTES}).",
            code="OBJECT_TOO_LARGE",
        )
    if (
        isinstance(target_gbps, bool)
        or not isinstance(target_gbps, (int, float))
        or not math.isfinite(target_gbps)
        or target_gbps <= 0.0
    ):
        raise DomainValidationError(
            "target_gbps must be a finite positive number.",
            code="INVALID_TARGET_GBPS",
        )

    throughput_mib = max(5, round(target_gbps * 8.0))
    throughput_bytes = throughput_mib * MIB_BYTES
    min_for_parts = math.ceil(total_bytes / MAX_PARTS)
    min_for_parts_aligned = math.ceil(min_for_parts / MIB_BYTES) * MIB_BYTES

    chosen = max(MIN_CHUNK_SIZE_BYTES, throughput_bytes, min_for_parts_aligned)
    return min(chosen, MAX_CHUNK_SIZE_BYTES)


class S3MultipartService:
    """Tenant-isolated S3/R2/GCS multipart upload session accelerator."""

    def __init__(
        self,
        db: Batch1SqliteDatabase,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )
        self._clock = clock if clock is not None else time.monotonic
        self._upload_started_mono: dict[tuple[str, str], float] = {}

    def _ensure_not_degraded(self, tenant_id: str) -> None:
        if self._breaker.is_degraded(tenant_id):
            raise DomainValidationError(
                f"Multipart accelerator circuit breaker is open for tenant '{tenant_id}'.",
                code="CIRCUIT_BREAKER_OPEN",
            )

    def _measure_ingress_gbps(
        self,
        *,
        tenant_id: str,
        upload_id: str,
        created_at_iso: str,
        total_completed_bytes: int,
    ) -> float:
        started = self._upload_started_mono.get((tenant_id, upload_id))
        if started is not None:
            elapsed = max(self._clock() - started, 0.001)
        else:
            created_dt = datetime.fromisoformat(created_at_iso)
            elapsed = max((datetime.now(UTC) - created_dt).total_seconds(), 0.001)
        gbps = (total_completed_bytes * 8.0) / (elapsed * 1_000_000_000.0)
        return round(gbps, 6)

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        completed_parts: dict[str, dict[str, Any]] = json.loads(
            row["completed_parts_json"]
        )
        exact_size = self._db.conn.execute(
            "SELECT total_bytes FROM svd_b1_multipart_sizes WHERE tenant_id=? AND upload_id=?",
            (row["tenant_id"], row["upload_id"]),
        ).fetchone()
        total_parts = int(row["total_parts"])
        composite_sha256: str | None = None
        if (
            exact_size is not None
            and len(completed_parts) == total_parts
            and total_parts > 0
        ):
            ordered = "".join(
                str(completed_parts[str(idx)]["etag_sha256"])
                for idx in range(1, total_parts + 1)
                if str(idx) in completed_parts
            )
            if len(ordered) == total_parts * 64:
                composite_sha256 = sha256_hex(ordered)

        return {
            "upload_id": str(row["upload_id"]),
            "tenant_id": str(row["tenant_id"]),
            "provider": str(row["provider"]),
            "bucket": str(row["bucket"]),
            "object_key": str(row["object_key"]),
            "chunk_size_bytes": int(row["chunk_size_bytes"]),
            "total_parts": total_parts,
            "total_bytes": int(exact_size["total_bytes"]) if exact_size else None,
            "completed_parts": completed_parts,
            "completed_parts_count": len(completed_parts),
            "remaining_parts": max(0, total_parts - len(completed_parts)),
            "composite_sha256": composite_sha256,
            "status": str(row["status"]),
            "ingress_gbps": float(row["ingress_gbps"]),
            "ingress_is_estimate": True,
            "provider_verified": False,
            "version": int(row["version"]),
            "deleted": bool(row["deleted"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_upload(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        provider: str,
        bucket: str,
        object_key: str,
        total_bytes: int,
        chunk_size_bytes: int | None = None,
        target_gbps: float = 10.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._db.transaction():
            tenant = _validate_non_empty(tenant_id, "tenant_id")
            actor = _validate_non_empty(actor_id, "actor_id")
            self._limiter.consume(tenant)
            self._ensure_not_degraded(tenant)

            request_payload = {
                "actor_id": actor,
                "provider": provider.strip().lower()
                if isinstance(provider, str)
                else provider,
                "bucket": bucket.strip() if isinstance(bucket, str) else bucket,
                "object_key": object_key.strip()
                if isinstance(object_key, str)
                else object_key,
                "total_bytes": total_bytes,
                "chunk_size_bytes": chunk_size_bytes,
                "target_gbps": target_gbps,
            }
            hit = self._db.check_idempotency(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
            )
            if hit is not None:
                return hit.status, hit.body

            norm_provider = _validate_provider(provider)
            norm_bucket = _validate_bucket(bucket)
            norm_key = _validate_object_key(object_key)
            valid_total_bytes = _validate_positive_int(total_bytes, "total_bytes")
            if valid_total_bytes > MAX_OBJECT_BYTES:
                raise DomainValidationError(
                    "Object exceeds maximum multipart size.", code="OBJECT_TOO_LARGE"
                )

            if chunk_size_bytes is None:
                resolved_chunk_size = recommend_chunk_size_bytes(
                    valid_total_bytes, target_gbps
                )
            else:
                resolved_chunk_size = _validate_positive_int(
                    chunk_size_bytes, "chunk_size_bytes"
                )
                if not (
                    MIN_CHUNK_SIZE_BYTES <= resolved_chunk_size <= MAX_CHUNK_SIZE_BYTES
                ):
                    raise DomainValidationError(
                        f"chunk_size_bytes must be between {MIN_CHUNK_SIZE_BYTES} and {MAX_CHUNK_SIZE_BYTES}.",
                        code="INVALID_CHUNK_SIZE",
                    )

            total_parts = (
                valid_total_bytes + resolved_chunk_size - 1
            ) // resolved_chunk_size
            if total_parts > MAX_PARTS:
                raise DomainValidationError(
                    f"Computed total_parts ({total_parts}) exceeds S3/R2/GCS limit of {MAX_PARTS}.",
                    code="TOO_MANY_PARTS",
                )

            upload_id = f"mpu_{secrets.token_hex(12)}"
            now = utc_now_iso()
            self._db.conn.execute(
                """
                INSERT INTO svd_b1_s3_multiparts (
                    upload_id, tenant_id, provider, bucket, object_key,
                    chunk_size_bytes, total_parts, completed_parts_json,
                    status, ingress_gbps, version, deleted, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    upload_id,
                    tenant,
                    norm_provider,
                    norm_bucket,
                    norm_key,
                    resolved_chunk_size,
                    total_parts,
                    "{}",
                    "in_progress",
                    0.0,
                    1,
                    0,
                    now,
                    now,
                ),
            )
            self._db.conn.execute(
                "INSERT INTO svd_b1_multipart_sizes(tenant_id, upload_id, total_bytes) VALUES (?, ?, ?)",
                (tenant, upload_id, valid_total_bytes),
            )

            self._db.append_usage_ledger(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                resource_id=upload_id,
                actor_id=actor,
                bytes_transferred=0,
                bytes_saved=0,
                units_consumed=1,
            )

            record = self.get_upload(tenant, upload_id)
            self._db.emit_cloudevent(
                tenant_id=tenant,
                event_type=CLOUDEVENT_TYPE,
                subject=f"uploads/{upload_id}",
                data={
                    "action": "upload.created",
                    "upload_id": upload_id,
                    "provider": norm_provider,
                    "bucket": norm_bucket,
                    "object_key": norm_key,
                    "chunk_size_bytes": resolved_chunk_size,
                    "total_parts": total_parts,
                    "actor_id": actor,
                    "version": 1,
                },
            )
            self._db.save_idempotency(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                response_status=201,
                response_body=record,
            )
        self._upload_started_mono[(tenant, upload_id)] = self._clock()
        self._breaker.record_success(tenant)
        return 201, record

    def list_uploads(self, tenant_id: str) -> list[dict[str, Any]]:
        tenant = _validate_non_empty(tenant_id, "tenant_id")
        rows = self._db.conn.execute(
            """
            SELECT upload_id, tenant_id, provider, bucket, object_key,
                   chunk_size_bytes, total_parts, completed_parts_json,
                   status, ingress_gbps, version, deleted, created_at, updated_at
            FROM svd_b1_s3_multiparts
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC, upload_id DESC
            """,
            (tenant,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_upload(self, tenant_id: str, upload_id: str) -> dict[str, Any]:
        tenant = _validate_non_empty(tenant_id, "tenant_id")
        uid = _validate_non_empty(upload_id, "upload_id")
        row = self._db.conn.execute(
            """
            SELECT upload_id, tenant_id, provider, bucket, object_key,
                   chunk_size_bytes, total_parts, completed_parts_json,
                   status, ingress_gbps, version, deleted, created_at, updated_at
            FROM svd_b1_s3_multiparts
            WHERE tenant_id = ? AND upload_id = ? AND deleted = 0
            """,
            (tenant, uid),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Multipart upload '{uid}' not found for tenant '{tenant}'."
            )
        return self._row_to_dict(row)

    def complete_part(
        self,
        tenant_id: str,
        actor_id: str,
        upload_id: str,
        *,
        part_number: int,
        etag_sha256: str,
        part_bytes: int,
        expected_version: int,
    ) -> dict[str, Any]:
        with self._db.transaction():
            tenant = _validate_non_empty(tenant_id, "tenant_id")
            actor = _validate_non_empty(actor_id, "actor_id")
            uid = _validate_non_empty(upload_id, "upload_id")
            self._limiter.consume(tenant)
            self._ensure_not_degraded(tenant)

            valid_expected = _validate_positive_int(
                expected_version, "expected_version"
            )
            valid_part_num = _validate_positive_int(part_number, "part_number")
            norm_etag = _validate_etag_sha256(etag_sha256)
            valid_part_bytes = _validate_positive_int(part_bytes, "part_bytes")

            row = self._db.conn.execute(
                """
                SELECT upload_id, tenant_id, provider, bucket, object_key,
                       chunk_size_bytes, total_parts, completed_parts_json,
                       status, ingress_gbps, version, deleted, created_at, updated_at
                FROM svd_b1_s3_multiparts
                WHERE tenant_id = ? AND upload_id = ? AND deleted = 0
                """,
                (tenant, uid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Multipart upload '{uid}' not found for tenant '{tenant}'."
                )

            current_version = int(row["version"])
            if valid_expected > current_version:
                raise OptimisticLockError(
                    "Expected version is newer than the current upload.",
                    current_version=current_version,
                )
            exact_size = self._db.conn.execute(
                "SELECT total_bytes FROM svd_b1_multipart_sizes WHERE tenant_id=? AND upload_id=?",
                (tenant, uid),
            ).fetchone()
            if exact_size is None:
                raise DomainValidationError(
                    "Legacy session has no verified declared size; start a new upload.",
                    code="UPLOAD_SIZE_UNKNOWN",
                )
            completed_parts: dict[str, dict[str, Any]] = json.loads(
                row["completed_parts_json"]
            )
            previous = completed_parts.get(str(valid_part_num))
            if previous is not None:
                if (
                    previous["etag_sha256"] != norm_etag
                    or previous["part_bytes"] != valid_part_bytes
                ):
                    raise DomainValidationError(
                        "Completed part cannot be replaced with a different receipt.",
                        code="PART_RECEIPT_CONFLICT",
                    )
                return self._row_to_dict(row)
            if current_version != valid_expected:
                raise OptimisticLockError(
                    f"Version mismatch for upload '{uid}': expected {valid_expected}, current {current_version}.",
                    current_version=current_version,
                )
            if str(row["status"]) != "in_progress":
                raise DomainValidationError(
                    "Upload is not in progress.", code="UPLOAD_ALREADY_COMPLETED"
                )

            total_parts = int(row["total_parts"])
            if valid_part_num > total_parts:
                raise DomainValidationError(
                    f"part_number ({valid_part_num}) must be between 1 and {total_parts}.",
                    code="INVALID_PART_NUMBER",
                )

            chunk_size_bytes = int(row["chunk_size_bytes"])
            if valid_part_bytes > chunk_size_bytes:
                raise DomainValidationError(
                    f"part_bytes ({valid_part_bytes}) exceeds chunk_size_bytes ({chunk_size_bytes}).",
                    code="PART_TOO_LARGE",
                )

            declared_size = int(exact_size["total_bytes"])
            expected_part_size = min(
                chunk_size_bytes,
                declared_size - (valid_part_num - 1) * chunk_size_bytes,
            )
            if valid_part_bytes != expected_part_size:
                raise DomainValidationError(
                    "Part size must match the declared byte range.",
                    code="PART_SIZE_MISMATCH",
                )
            now = utc_now_iso()
            completed_parts[str(valid_part_num)] = {
                "etag_sha256": norm_etag,
                "part_bytes": valid_part_bytes,
                "completed_at": now,
            }

            total_completed_bytes = sum(
                int(item["part_bytes"]) for item in completed_parts.values()
            )
            ingress_gbps = self._measure_ingress_gbps(
                tenant_id=tenant,
                upload_id=uid,
                created_at_iso=str(row["created_at"]),
                total_completed_bytes=total_completed_bytes,
            )
            new_status = (
                "completed" if len(completed_parts) == total_parts else "in_progress"
            )
            new_version = valid_expected + 1

            cursor = self._db.conn.execute(
                """
                UPDATE svd_b1_s3_multiparts
                SET completed_parts_json = ?, status = ?, ingress_gbps = ?, version = ?, updated_at = ?
                WHERE tenant_id = ? AND upload_id = ? AND deleted = 0 AND version = ?
                """,
                (
                    json.dumps(completed_parts, sort_keys=True),
                    new_status,
                    ingress_gbps,
                    new_version,
                    now,
                    tenant,
                    uid,
                    valid_expected,
                ),
            )
            if cursor.rowcount != 1:
                latest = self._db.conn.execute(
                    "SELECT version FROM svd_b1_s3_multiparts WHERE tenant_id = ? AND upload_id = ?",
                    (tenant, uid),
                ).fetchone()
                latest_ver = (
                    int(latest["version"]) if latest is not None else current_version
                )
                raise OptimisticLockError(
                    f"Concurrent update conflict on upload '{uid}'.",
                    current_version=latest_ver,
                )

            self._db.append_usage_ledger(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                resource_id=uid,
                actor_id=actor,
                bytes_transferred=valid_part_bytes,
                bytes_saved=0,
                units_consumed=1,
            )

            record = self.get_upload(tenant, uid)
            event_data: dict[str, Any] = {
                "action": "upload.completed"
                if new_status == "completed"
                else "part.completed",
                "upload_id": uid,
                "part_number": valid_part_num,
                "etag_sha256": norm_etag,
                "part_bytes": valid_part_bytes,
                "status": new_status,
                "ingress_gbps": ingress_gbps,
                "completed_parts_count": record["completed_parts_count"],
                "total_parts": total_parts,
                "actor_id": actor,
                "version": new_version,
            }
            if record["composite_sha256"] is not None:
                event_data["composite_sha256"] = record["composite_sha256"]

            self._db.emit_cloudevent(
                tenant_id=tenant,
                event_type=CLOUDEVENT_TYPE,
                subject=f"uploads/{uid}",
                data=event_data,
            )
            self._breaker.record_success(tenant)
            return record

    def delete_upload(
        self,
        tenant_id: str,
        actor_id: str,
        upload_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        with self._db.transaction():
            tenant = _validate_non_empty(tenant_id, "tenant_id")
            actor = _validate_non_empty(actor_id, "actor_id")
            uid = _validate_non_empty(upload_id, "upload_id")
            self._limiter.consume(tenant)
            valid_expected = _validate_positive_int(
                expected_version, "expected_version"
            )

            row = self._db.conn.execute(
                """
                SELECT upload_id, tenant_id, provider, bucket, object_key,
                       chunk_size_bytes, total_parts, completed_parts_json,
                       status, ingress_gbps, version, deleted, created_at, updated_at
                FROM svd_b1_s3_multiparts
                WHERE tenant_id = ? AND upload_id = ? AND deleted = 0
                """,
                (tenant, uid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Multipart upload '{uid}' not found for tenant '{tenant}'."
                )

            current_version = int(row["version"])
            if current_version != valid_expected:
                raise OptimisticLockError(
                    f"Version mismatch for upload '{uid}': expected {valid_expected}, current {current_version}.",
                    current_version=current_version,
                )

            now = utc_now_iso()
            new_version = valid_expected + 1
            cursor = self._db.conn.execute(
                """
                UPDATE svd_b1_s3_multiparts
                SET deleted = 1, status = 'deleted', version = ?, updated_at = ?
                WHERE tenant_id = ? AND upload_id = ? AND deleted = 0 AND version = ?
                """,
                (new_version, now, tenant, uid, valid_expected),
            )
            if cursor.rowcount != 1:
                latest = self._db.conn.execute(
                    "SELECT version FROM svd_b1_s3_multiparts WHERE tenant_id = ? AND upload_id = ?",
                    (tenant, uid),
                ).fetchone()
                latest_ver = (
                    int(latest["version"]) if latest is not None else current_version
                )
                raise OptimisticLockError(
                    f"Concurrent delete conflict on upload '{uid}'.",
                    current_version=latest_ver,
                )
            self._upload_started_mono.pop((tenant, uid), None)

            deleted_row = self._db.conn.execute(
                """
                SELECT upload_id, tenant_id, provider, bucket, object_key,
                       chunk_size_bytes, total_parts, completed_parts_json,
                       status, ingress_gbps, version, deleted, created_at, updated_at
                FROM svd_b1_s3_multiparts
                WHERE tenant_id = ? AND upload_id = ?
                """,
                (tenant, uid),
            ).fetchone()
            record = self._row_to_dict(deleted_row)

            self._db.emit_cloudevent(
                tenant_id=tenant,
                event_type=CLOUDEVENT_TYPE,
                subject=f"uploads/{uid}",
                data={
                    "action": "upload.deleted",
                    "upload_id": uid,
                    "provider": record["provider"],
                    "bucket": record["bucket"],
                    "object_key": record["object_key"],
                    "actor_id": actor,
                    "version": new_version,
                },
            )
            return record
