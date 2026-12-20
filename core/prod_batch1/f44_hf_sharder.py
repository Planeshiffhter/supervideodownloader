"""Feature R13-F44: HuggingFace & Safetensors Sharder (4-layer production service)."""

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

__all__ = [
    "ALLOWED_SHARD_EXTENSIONS",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "MIRROR_ALLOWLIST",
    "HuggingFaceSharderService",
    "RateLimitExceededError",
]

FEATURE_ID = "R13-F44"
CLOUDEVENT_TYPE = "com.aether.r13.huggingface_safetensors_sharder.v1"
MIRROR_ALLOWLIST: tuple[str, ...] = (
    "https://huggingface.co",
    "https://hf-mirror.com",
    "https://cdn-lfs.hf.co",
)
ALLOWED_SHARD_EXTENSIONS: tuple[str, ...] = (".safetensors", ".bin", ".gguf")

_REPO_ID_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
)
_REVISION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FILENAME_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")


def _validate_identifier(value: str, *, field_name: str, code: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(f"{field_name} must be a string.", code=code)
    cleaned = value.strip()
    if not cleaned or not _IDENTIFIER_RE.fullmatch(cleaned):
        raise DomainValidationError(
            f"{field_name} must be a valid non-empty identifier.",
            code=code,
        )
    return cleaned


def _validate_repo_id(repo_id: str) -> str:
    if not isinstance(repo_id, str):
        raise DomainValidationError("repo_id must be a string.", code="INVALID_REPO_ID")
    cleaned = repo_id.strip()
    if ".." in cleaned or not _REPO_ID_RE.fullmatch(cleaned):
        raise DomainValidationError(
            "repo_id must follow 'org/model' format without path traversal.",
            code="INVALID_REPO_ID",
        )
    return cleaned


def _validate_revision(revision: str) -> str:
    if not isinstance(revision, str):
        raise DomainValidationError(
            "revision must be a string.", code="INVALID_REVISION"
        )
    cleaned = revision.strip()
    if (
        not cleaned
        or ".." in cleaned
        or cleaned.endswith("/")
        or "//" in cleaned
        or not _REVISION_RE.fullmatch(cleaned)
    ):
        raise DomainValidationError(
            "revision must be a valid git ref or commit hash.",
            code="INVALID_REVISION",
        )
    return cleaned


def _validate_shard_filename(shard_filename: str) -> str:
    if not isinstance(shard_filename, str):
        raise DomainValidationError(
            "shard_filename must be a string.",
            code="INVALID_SHARD_FILENAME",
        )
    cleaned = shard_filename.strip()
    if not cleaned:
        raise DomainValidationError(
            "shard_filename must not be empty.",
            code="INVALID_SHARD_FILENAME",
        )
    if (
        "\x00" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
    ):
        raise DomainValidationError(
            "shard_filename contains forbidden path traversal characters.",
            code="PATH_TRAVERSAL_BLOCKED",
        )
    segments = cleaned.split("/")
    for segment in segments:
        if segment in {"", ".", ".."}:
            raise DomainValidationError(
                "shard_filename contains forbidden relative path segments.",
                code="PATH_TRAVERSAL_BLOCKED",
            )
        if not _FILENAME_SEGMENT_RE.fullmatch(segment):
            raise DomainValidationError(
                f"shard_filename segment '{segment}' contains invalid characters.",
                code="INVALID_SHARD_FILENAME",
            )
    if not cleaned.lower().endswith(ALLOWED_SHARD_EXTENSIONS):
        raise DomainValidationError(
            "shard_filename must end with .safetensors, .bin, or .gguf.",
            code="INVALID_SHARD_FILENAME",
        )
    return cleaned


def _validate_sha256_hex(expected_sha256: str) -> str:
    if not isinstance(expected_sha256, str):
        raise DomainValidationError(
            "expected_sha256 must be a 64-character hex string.",
            code="INVALID_SHA256",
        )
    cleaned = expected_sha256.strip().lower()
    if not _SHA256_HEX_RE.fullmatch(cleaned):
        raise DomainValidationError(
            "expected_sha256 must be a strict 64-character hexadecimal SHA-256 digest.",
            code="INVALID_SHA256",
        )
    return cleaned


def _validate_expected_version(expected_version: int) -> int:
    if (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 1
    ):
        raise DomainValidationError(
            "expected_version must be a positive integer.",
            code="INVALID_VERSION",
        )
    return expected_version


def _next_mirror(current_mirror: str) -> str:
    if current_mirror in MIRROR_ALLOWLIST:
        idx = MIRROR_ALLOWLIST.index(current_mirror)
        return MIRROR_ALLOWLIST[(idx + 1) % len(MIRROR_ALLOWLIST)]
    return MIRROR_ALLOWLIST[0]


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    active_mirror = str(row["active_mirror"])
    repo_id = str(row["repo_id"])
    revision = str(row["revision"])
    shard_filename = str(row["shard_filename"])
    return {
        "job_id": str(row["job_id"]),
        "tenant_id": str(row["tenant_id"]),
        "repo_id": repo_id,
        "revision": revision,
        "shard_filename": shard_filename,
        "expected_sha256": str(row["expected_sha256"]),
        "verified_sha256": str(row["verified_sha256"])
        if row["verified_sha256"] is not None
        else None,
        "active_mirror": active_mirror,
        "download_url": f"{active_mirror}/{repo_id}/resolve/{revision}/{shard_filename}",
        "failover_count": int(row["failover_count"]),
        "status": str(row["status"]),
        "version": int(row["version"]),
        "deleted": bool(row["deleted"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


class HuggingFaceSharderService:
    """Tenant-scoped HuggingFace & Safetensors shard job orchestration with mirror failover."""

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

    def _fetch_active_row(self, tenant_id: str, job_id: str) -> sqlite3.Row:
        row = self._db.conn.execute(
            """
            SELECT job_id, tenant_id, repo_id, revision, shard_filename,
                   expected_sha256, verified_sha256, active_mirror, failover_count,
                   status, version, deleted, created_at, updated_at
            FROM svd_b1_hf_shards
            WHERE tenant_id = ? AND job_id = ? AND deleted = 0
            """,
            (tenant_id, job_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Shard job '{job_id}' was not found for tenant '{tenant_id}'.",
                code="SHARD_JOB_NOT_FOUND",
            )
        return row

    def select_mirror(
        self,
        tenant_id: str,
        *,
        current_mirror: str | None = None,
        upstream_status: int | None = None,
    ) -> str:
        """Deterministically choose the active allowlisted mirror for a tenant."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        degraded = self._breaker.is_degraded(clean_tenant)
        if current_mirror is None:
            if degraded or upstream_status == 429:
                return MIRROR_ALLOWLIST[1]
            return MIRROR_ALLOWLIST[0]
        if current_mirror not in MIRROR_ALLOWLIST:
            raise DomainValidationError(
                f"Mirror '{current_mirror}' is not in the approved allowlist.",
                code="MIRROR_NOT_ALLOWED",
            )
        if degraded or upstream_status == 429:
            return _next_mirror(current_mirror)
        return current_mirror

    def create_shard_job(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        repo_id: str,
        revision: str,
        shard_filename: str,
        expected_sha256: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a tenant-scoped HuggingFace shard download & verification job."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        clean_actor = _validate_identifier(
            actor_id, field_name="actor_id", code="INVALID_ACTOR"
        )
        self._limiter.consume(clean_tenant)

        clean_repo = _validate_repo_id(repo_id)
        clean_revision = _validate_revision(revision)
        clean_filename = _validate_shard_filename(shard_filename)
        clean_sha256 = _validate_sha256_hex(expected_sha256)

        request_payload = {
            "repo_id": clean_repo,
            "revision": clean_revision,
            "shard_filename": clean_filename,
            "expected_sha256": clean_sha256,
        }
        hit = self._db.check_idempotency(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        job_id = f"hf_{secrets.token_hex(8)}"
        now = utc_now_iso()
        degraded = self._breaker.is_degraded(clean_tenant)
        active_mirror = MIRROR_ALLOWLIST[1] if degraded else MIRROR_ALLOWLIST[0]
        failover_count = 1 if degraded else 0

        self._db.conn.execute(
            """
            INSERT INTO svd_b1_hf_shards (
                job_id, tenant_id, repo_id, revision, shard_filename,
                expected_sha256, verified_sha256, active_mirror, failover_count,
                status, version, deleted, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, 'queued', 1, 0, ?, ?)
            """,
            (
                job_id,
                clean_tenant,
                clean_repo,
                clean_revision,
                clean_filename,
                clean_sha256,
                active_mirror,
                failover_count,
                now,
                now,
            ),
        )
        self._db.conn.commit()

        self._db.append_usage_ledger(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            resource_id=job_id,
            actor_id=clean_actor,
            bytes_transferred=0,
            bytes_saved=0,
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=f"hf_shard/{job_id}",
            data={
                "action": "shard_job_created",
                "job_id": job_id,
                "actor_id": clean_actor,
                "repo_id": clean_repo,
                "revision": clean_revision,
                "shard_filename": clean_filename,
                "expected_sha256": clean_sha256,
                "active_mirror": active_mirror,
                "failover_count": failover_count,
                "status": "queued",
                "version": 1,
                "request_fingerprint": sha256_hex(
                    f"{clean_repo}@{clean_revision}:{clean_filename}"
                ),
            },
        )

        result = self.get_shard_job(clean_tenant, job_id)
        self._db.save_idempotency(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=result,
        )
        return 201, result

    def list_shard_jobs(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active (non-deleted) shard jobs for a tenant."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        rows = self._db.conn.execute(
            """
            SELECT job_id, tenant_id, repo_id, revision, shard_filename,
                   expected_sha256, verified_sha256, active_mirror, failover_count,
                   status, version, deleted, created_at, updated_at
            FROM svd_b1_hf_shards
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC, job_id ASC
            """,
            (clean_tenant,),
        ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def get_shard_job(self, tenant_id: str, job_id: str) -> dict[str, Any]:
        """Fetch a single active shard job scoped to the tenant."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        clean_job_id = _validate_identifier(
            job_id, field_name="job_id", code="INVALID_JOB_ID"
        )
        return _row_to_dict(self._fetch_active_row(clean_tenant, clean_job_id))

    def verify_and_complete_shard(
        self,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        *,
        payload_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        """Verify downloaded shard bytes with SHA-256 and transition to verified or corrupted."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        clean_actor = _validate_identifier(
            actor_id, field_name="actor_id", code="INVALID_ACTOR"
        )
        clean_job_id = _validate_identifier(
            job_id, field_name="job_id", code="INVALID_JOB_ID"
        )
        clean_version = _validate_expected_version(expected_version)
        if not isinstance(payload_bytes, (bytes, bytearray)):
            raise DomainValidationError(
                "payload_bytes must be a bytes-like object.",
                code="INVALID_PAYLOAD",
            )
        raw_bytes = bytes(payload_bytes)

        self._limiter.consume(clean_tenant)
        row = self._fetch_active_row(clean_tenant, clean_job_id)
        current_version = int(row["version"])
        if current_version != clean_version:
            raise OptimisticLockError(
                f"Version conflict for shard job '{clean_job_id}': "
                f"expected {clean_version}, found {current_version}.",
                current_version=current_version,
            )

        computed_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        expected_sha256 = str(row["expected_sha256"])
        now = utc_now_iso()
        new_version = current_version + 1

        if not hmac.compare_digest(computed_sha256, expected_sha256):
            cur = self._db.conn.execute(
                """
                UPDATE svd_b1_hf_shards
                SET status = 'corrupted',
                    verified_sha256 = NULL,
                    version = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND job_id = ? AND deleted = 0 AND version = ?
                """,
                (new_version, now, clean_tenant, clean_job_id, clean_version),
            )
            if cur.rowcount != 1:
                latest = self._fetch_active_row(clean_tenant, clean_job_id)
                raise OptimisticLockError(
                    f"Concurrent modification detected for shard job '{clean_job_id}'.",
                    current_version=int(latest["version"]),
                )
            self._db.conn.commit()
            self._db.emit_cloudevent(
                tenant_id=clean_tenant,
                event_type=CLOUDEVENT_TYPE,
                subject=f"hf_shard/{clean_job_id}",
                data={
                    "action": "shard_corrupted",
                    "job_id": clean_job_id,
                    "actor_id": clean_actor,
                    "expected_sha256": expected_sha256,
                    "computed_sha256": computed_sha256,
                    "active_mirror": str(row["active_mirror"]),
                    "status": "corrupted",
                    "version": new_version,
                },
            )
            raise DomainValidationError(
                f"Weight SHA-256 mismatch for shard job '{clean_job_id}'.",
                code="WEIGHT_HASH_MISMATCH",
            )

        cur = self._db.conn.execute(
            """
            UPDATE svd_b1_hf_shards
            SET status = 'verified',
                verified_sha256 = ?,
                version = ?,
                updated_at = ?
            WHERE tenant_id = ? AND job_id = ? AND deleted = 0 AND version = ?
            """,
            (
                computed_sha256,
                new_version,
                now,
                clean_tenant,
                clean_job_id,
                clean_version,
            ),
        )
        if cur.rowcount != 1:
            latest = self._fetch_active_row(clean_tenant, clean_job_id)
            raise OptimisticLockError(
                f"Concurrent modification detected for shard job '{clean_job_id}'.",
                current_version=int(latest["version"]),
            )
        self._db.conn.commit()
        self._breaker.record_success(clean_tenant)

        self._db.append_usage_ledger(
            tenant_id=clean_tenant,
            feature_id=FEATURE_ID,
            resource_id=clean_job_id,
            actor_id=clean_actor,
            bytes_transferred=len(raw_bytes),
            bytes_saved=0,
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=f"hf_shard/{clean_job_id}",
            data={
                "action": "shard_verified",
                "job_id": clean_job_id,
                "actor_id": clean_actor,
                "verified_sha256": computed_sha256,
                "bytes_transferred": len(raw_bytes),
                "active_mirror": str(row["active_mirror"]),
                "status": "verified",
                "version": new_version,
            },
        )
        return self.get_shard_job(clean_tenant, clean_job_id)

    def trigger_mirror_failover(
        self,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        *,
        reason: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Rotate active_mirror to the next allowlisted mirror and record circuit-breaker failure."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        clean_actor = _validate_identifier(
            actor_id, field_name="actor_id", code="INVALID_ACTOR"
        )
        clean_job_id = _validate_identifier(
            job_id, field_name="job_id", code="INVALID_JOB_ID"
        )
        clean_version = _validate_expected_version(expected_version)
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason.strip()) > 256
        ):
            raise DomainValidationError(
                "reason must be a non-empty string up to 256 characters.",
                code="INVALID_FAILOVER_REASON",
            )
        clean_reason = reason.strip()

        self._limiter.consume(clean_tenant)
        row = self._fetch_active_row(clean_tenant, clean_job_id)
        current_version = int(row["version"])
        if current_version != clean_version:
            raise OptimisticLockError(
                f"Version conflict for shard job '{clean_job_id}': "
                f"expected {clean_version}, found {current_version}.",
                current_version=current_version,
            )
        if str(row["status"]) == "verified":
            raise DomainValidationError(
                f"Shard job '{clean_job_id}' is already verified and cannot failover.",
                code="INVALID_STATE_TRANSITION",
            )

        previous_mirror = str(row["active_mirror"])
        next_mirror = _next_mirror(previous_mirror)
        new_failover_count = int(row["failover_count"]) + 1
        new_version = current_version + 1
        now = utc_now_iso()

        cur = self._db.conn.execute(
            """
            UPDATE svd_b1_hf_shards
            SET active_mirror = ?,
                failover_count = ?,
                status = 'failover_retrying',
                version = ?,
                updated_at = ?
            WHERE tenant_id = ? AND job_id = ? AND deleted = 0 AND version = ?
            """,
            (
                next_mirror,
                new_failover_count,
                new_version,
                now,
                clean_tenant,
                clean_job_id,
                clean_version,
            ),
        )
        if cur.rowcount != 1:
            latest = self._fetch_active_row(clean_tenant, clean_job_id)
            raise OptimisticLockError(
                f"Concurrent modification detected for shard job '{clean_job_id}'.",
                current_version=int(latest["version"]),
            )
        self._db.conn.commit()

        circuit_opened = self._breaker.record_failure(clean_tenant)

        self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=f"hf_shard/{clean_job_id}",
            data={
                "action": "mirror_failover",
                "job_id": clean_job_id,
                "actor_id": clean_actor,
                "previous_mirror": previous_mirror,
                "active_mirror": next_mirror,
                "failover_count": new_failover_count,
                "reason": clean_reason,
                "circuit_opened": circuit_opened,
                "status": "failover_retrying",
                "version": new_version,
            },
        )
        return self.get_shard_job(clean_tenant, clean_job_id)

    def delete_shard_job(
        self,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Soft-delete a shard job with optimistic locking without refunding usage ledger."""
        clean_tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        clean_actor = _validate_identifier(
            actor_id, field_name="actor_id", code="INVALID_ACTOR"
        )
        clean_job_id = _validate_identifier(
            job_id, field_name="job_id", code="INVALID_JOB_ID"
        )
        clean_version = _validate_expected_version(expected_version)

        self._limiter.consume(clean_tenant)
        row = self._fetch_active_row(clean_tenant, clean_job_id)
        current_version = int(row["version"])
        if current_version != clean_version:
            raise OptimisticLockError(
                f"Version conflict for shard job '{clean_job_id}': "
                f"expected {clean_version}, found {current_version}.",
                current_version=current_version,
            )

        new_version = current_version + 1
        now = utc_now_iso()
        cur = self._db.conn.execute(
            """
            UPDATE svd_b1_hf_shards
            SET deleted = 1,
                status = 'deleted',
                version = ?,
                updated_at = ?
            WHERE tenant_id = ? AND job_id = ? AND deleted = 0 AND version = ?
            """,
            (new_version, now, clean_tenant, clean_job_id, clean_version),
        )
        if cur.rowcount != 1:
            latest = self._fetch_active_row(clean_tenant, clean_job_id)
            raise OptimisticLockError(
                f"Concurrent modification detected for shard job '{clean_job_id}'.",
                current_version=int(latest["version"]),
            )
        self._db.conn.commit()

        self._db.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=f"hf_shard/{clean_job_id}",
            data={
                "action": "shard_job_deleted",
                "job_id": clean_job_id,
                "actor_id": clean_actor,
                "status": "deleted",
                "version": new_version,
            },
        )
        return {
            "job_id": clean_job_id,
            "tenant_id": clean_tenant,
            "status": "deleted",
            "deleted": True,
            "version": new_version,
            "updated_at": now,
        }
