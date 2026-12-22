"""R13-F02: Resumable BLAKE3 Weight/Dataset Fetcher (Batch 9, Tracker #1 4-layer production upgrade)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing, nullcontext
from typing import Any, BinaryIO

from blake3 import blake3

from core.prod_batch9.f02_https_range import ApprovedHttpsRangeReader, MAX_RANGE_BYTES
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
    blake2b_256_hex,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F02"
CLOUDEVENT_TYPE = "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1"
CLOUDEVENT_SOURCE = "/aether/batch9/r13-f02/resumable-blake3-fetcher"
IDEMPOTENCY_SCOPE_CREATE = "r13_f02:create_fetch"

MIN_WORKER_CONCURRENCY = 1
MAX_WORKER_CONCURRENCY = 128
MAX_RANGES_PER_PASS = 16
HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ALLOWED_STATUSES = frozenset(
    {
        "queued",
        "streaming",
        "paused",
        "backpressured",
        "completed",
        "failed",
        "cancelled",
    }
)


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise DomainValidationError(f"{field_name} must be a positive integer.")
    return value


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DomainValidationError(f"{field_name} must be a non-negative integer.")
    return value


def _validate_worker_concurrency(value: Any) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not (MIN_WORKER_CONCURRENCY <= value <= MAX_WORKER_CONCURRENCY)
    ):
        raise DomainValidationError(
            f"worker_concurrency must be an integer between "
            f"{MIN_WORKER_CONCURRENCY} and {MAX_WORKER_CONCURRENCY}."
        )
    return value


def _validate_hex64(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(f"{field_name} must be a 64-character hex string.")
    cleaned = value.strip().lower()
    if not HEX_64_RE.fullmatch(cleaned):
        raise DomainValidationError(f"{field_name} must be a 64-character hex string.")
    return cleaned


def _decode_expected_digest(stored: str) -> tuple[str, str]:
    """Read a tagged BLAKE3 digest or the legacy untagged BLAKE2b digest.

    The existing non-null TEXT column remains compatible with old databases.
    A legacy worker cannot mistake the tagged value for its 64-hex digest.
    """
    if isinstance(stored, str) and stored.startswith("blake3:"):
        return "blake3", _validate_hex64(stored[7:], "expected_blake3")
    return "blake2b-256", _validate_hex64(stored, "expected_blake2b_256")


def _expected_fields(stored: str) -> dict[str, str]:
    algorithm, digest = _decode_expected_digest(stored)
    return {
        "expected_blake3" if algorithm == "blake3" else "expected_blake2b_256": digest
    }


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _matches_checkpoint(artifact: BinaryIO, checkpoint: dict[str, Any]) -> bool:
    artifact.seek(checkpoint["byte_offset"])
    remaining = checkpoint["byte_length"]
    digest = hashlib.blake2b(digest_size=32)
    while remaining:
        read_size = min(remaining, 1024**2)
        chunk = artifact.read(read_size)
        if not isinstance(chunk, bytes) or not 0 < len(chunk) <= read_size:
            return False
        digest.update(chunk)
        remaining -= len(chunk)
    return hmac.compare_digest(digest.hexdigest(), checkpoint["blake2b_256"])


class ResumableBlake3FetcherService:
    """Tenant-isolated service for resumable BLAKE3/BLAKE2b-256 weight and dataset fetching."""

    def __init__(self, db: Batch9SqliteDatabase) -> None:
        self._db = db

    def _compute_audit_checksum(
        self,
        *,
        fetch_id: str,
        tenant_id: str,
        source_url: str,
        dataset_name: str,
        total_bytes: int,
        chunk_size_bytes: int,
        worker_concurrency: int,
        expected_blake2b_256: str,
        bytes_verified: int,
        status: str,
        version: int,
    ) -> str:
        envelope = {
            "id": fetch_id,
            "tenant_id": tenant_id,
            "source_url": source_url,
            "dataset_name": dataset_name,
            "total_bytes": total_bytes,
            "chunk_size_bytes": chunk_size_bytes,
            "worker_concurrency": worker_concurrency,
            "expected_blake2b_256": expected_blake2b_256,
            "bytes_verified": bytes_verified,
            "status": status,
            "version": version,
        }
        return sha256_hex(canonical_json(envelope).encode())

    def _row_to_fetch(
        self, row: Any, *, checkpoints: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
        result: dict[str, Any] = {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "source_url": row["source_url"],
            "dataset_name": row["dataset_name"],
            "total_bytes": row["total_bytes"],
            "chunk_size_bytes": row["chunk_size_bytes"],
            "worker_concurrency": row["worker_concurrency"],
            **_expected_fields(row["expected_blake2b_256"]),
            "bytes_verified": row["bytes_verified"],
            "status": row["status"],
            "payload": payload,
            "audit_checksum": row["audit_checksum"],
            "version": row["version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if checkpoints is not None:
            result["checkpoints"] = checkpoints
        return result

    def _row_to_checkpoint(self, row: Any) -> dict[str, Any]:
        return {
            "checkpoint_id": row["checkpoint_id"],
            "fetch_id": row["fetch_id"],
            "tenant_id": row["tenant_id"],
            "chunk_index": row["chunk_index"],
            "byte_offset": row["byte_offset"],
            "byte_length": row["byte_length"],
            "blake2b_256": row["blake2b_256"],
            "sha256_hex": row["sha256_hex"],
            "verified": bool(row["verified"]),
            "updated_at": row["updated_at"],
        }

    def _fetch_checkpoints(
        self,
        tenant_id: str,
        fetch_id: str,
        *,
        connection: sqlite3.Connection | None = None,
    ) -> list[dict[str, Any]]:
        with (
            closing(self._db.connect())
            if connection is None
            else nullcontext(connection) as conn
        ):
            rows = conn.execute(
                """
                SELECT checkpoint_id, fetch_id, tenant_id, chunk_index, byte_offset,
                       byte_length, blake2b_256, sha256_hex, verified, updated_at
                FROM svd_b9_f02_chunk_checkpoints
                WHERE tenant_id = ? AND fetch_id = ?
                ORDER BY chunk_index ASC
                """,
                (tenant_id, fetch_id),
            ).fetchall()
        return [self._row_to_checkpoint(r) for r in rows]

    def create_fetch(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        source_url: str,
        dataset_name: str,
        total_bytes: int,
        chunk_size_bytes: int = 1048576,
        worker_concurrency: int = 8,
        expected_blake2b_256: str | None = None,
        expected_blake3: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        try:
            clean_url = validate_public_https_url(source_url)
        except SSRFBlockedError:
            self._db.circuit_breaker.record_failure(tenant)
            raise

        clean_name = _validate_non_empty_str(dataset_name, "dataset_name")
        clean_total_bytes = _validate_positive_int(total_bytes, "total_bytes")
        clean_chunk_size = _validate_positive_int(chunk_size_bytes, "chunk_size_bytes")
        clean_concurrency = _validate_worker_concurrency(worker_concurrency)
        if (expected_blake2b_256 is None) == (expected_blake3 is None):
            raise DomainValidationError(
                "Exactly one expected artifact digest is required."
            )
        if expected_blake3 is not None:
            clean_digest = "blake3:" + _validate_hex64(
                expected_blake3, "expected_blake3"
            )
        else:
            clean_digest = _validate_hex64(expected_blake2b_256, "expected_blake2b_256")
        algorithm, _ = _decode_expected_digest(clean_digest)

        request_payload = {
            "source_url": clean_url,
            "dataset_name": clean_name,
            "total_bytes": clean_total_bytes,
            "chunk_size_bytes": clean_chunk_size,
            "worker_concurrency": clean_concurrency,
            **_expected_fields(clean_digest),
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            cached = self._db.check_idempotency(
                tenant_id=tenant,
                scope=IDEMPOTENCY_SCOPE_CREATE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                connection=conn,
            )
            if cached is not None:
                return cached

            fetch_id = f"f02_{secrets.token_hex(12)}"
            now = utc_now_iso()
            status = "queued"
            version = 1
            bytes_verified = 0
            payload = {"hash_algorithm": algorithm, "resumable": True}
            audit_checksum = self._compute_audit_checksum(
                fetch_id=fetch_id,
                tenant_id=tenant,
                source_url=clean_url,
                dataset_name=clean_name,
                total_bytes=clean_total_bytes,
                chunk_size_bytes=clean_chunk_size,
                worker_concurrency=clean_concurrency,
                expected_blake2b_256=clean_digest,
                bytes_verified=bytes_verified,
                status=status,
                version=version,
            )

            conn.execute(
                """
                INSERT INTO supervideodownloader_core_f02_state_f02
                (id, tenant_id, idempotency_key, source_url, dataset_name, total_bytes,
                 chunk_size_bytes, worker_concurrency, expected_blake2b_256,
                 bytes_verified, status, payload_json, audit_checksum, version,
                 created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fetch_id,
                    tenant,
                    idempotency_key,
                    clean_url,
                    clean_name,
                    clean_total_bytes,
                    clean_chunk_size,
                    clean_concurrency,
                    clean_digest,
                    bytes_verified,
                    status,
                    canonical_json(payload),
                    audit_checksum,
                    version,
                    now,
                    now,
                ),
            )

            record = {
                "id": fetch_id,
                "tenant_id": tenant,
                "idempotency_key": idempotency_key,
                "source_url": clean_url,
                "dataset_name": clean_name,
                "total_bytes": clean_total_bytes,
                "chunk_size_bytes": clean_chunk_size,
                "worker_concurrency": clean_concurrency,
                **_expected_fields(clean_digest),
                "bytes_verified": bytes_verified,
                "status": status,
                "payload": payload,
                "audit_checksum": audit_checksum,
                "version": version,
                "created_at": now,
                "updated_at": now,
                "checkpoints": [],
            }

            self._db.save_idempotency(
                tenant_id=tenant,
                scope=IDEMPOTENCY_SCOPE_CREATE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                connection=conn,
                status_code=201,
                response_payload=record,
            )
            self._db.record_usage(
                tenant_id=tenant,
                actor_id=actor,
                feature_id=FEATURE_ID,
                resource_id=fetch_id,
                operation="create_fetch",
                connection=conn,
                units=1.0,
                unit_kind="ops",
                metadata={
                    "total_bytes": clean_total_bytes,
                    "worker_concurrency": clean_concurrency,
                },
            )
            self._db.emit_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=fetch_id,
                tenant_id=tenant,
                actor_id=actor,
                connection=conn,
                data={
                    "action": "create_fetch",
                    "fetch_id": fetch_id,
                    "dataset_name": clean_name,
                    "total_bytes": clean_total_bytes,
                    "worker_concurrency": clean_concurrency,
                    "status": status,
                    "version": version,
                },
            )
        self._db.circuit_breaker.record_success(tenant)
        return 201, record

    def list_fetches(
        self, *, tenant_id: str, limit: int | None = None
    ) -> list[dict[str, Any]]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        if limit is not None:
            _validate_positive_int(limit, "limit")
        with closing(self._db.connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ?
                """,
                (tenant, limit if limit is not None else -1),
            ).fetchall()

        self._db.circuit_breaker.record_success(tenant)
        return [self._row_to_fetch(row) for row in rows]

    def get_fetch_status(self, *, tenant_id: str, fetch_id: str) -> dict[str, Any]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)
        with closing(self._db.connect()) as conn:
            row = conn.execute(
                """
                SELECT id, dataset_name, total_bytes, bytes_verified, status, version
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Fetch not found for this tenant.")
        self._db.circuit_breaker.record_success(tenant)
        return dict(row)

    def get_fetch(self, *, tenant_id: str, fetch_id: str) -> dict[str, Any]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN")
            row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()

            if row is None:
                raise ResourceNotFoundError(
                    f"Fetch '{clean_id}' not found for tenant '{tenant}'."
                )

            checkpoints = self._fetch_checkpoints(tenant, clean_id, connection=conn)
        self._db.circuit_breaker.record_success(tenant)
        return self._row_to_fetch(row, checkpoints=checkpoints)

    def checkpoint_chunk(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        fetch_id: str,
        chunk_index: int,
        byte_offset: int,
        chunk_bytes: bytes,
        expected_chunk_blake2b: str | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        clean_index = _validate_non_negative_int(chunk_index, "chunk_index")
        clean_offset = _validate_non_negative_int(byte_offset, "byte_offset")
        if not isinstance(chunk_bytes, (bytes, bytearray)) or len(chunk_bytes) == 0:
            raise DomainValidationError("chunk_bytes must be non-empty bytes.")
        raw_bytes = bytes(chunk_bytes)

        actual_blake2b = blake2b_256_hex(raw_bytes)
        actual_sha256 = sha256_hex(raw_bytes)

        if expected_chunk_blake2b is not None:
            expected_clean = _validate_hex64(
                expected_chunk_blake2b, "expected_chunk_blake2b"
            )
            if not hmac.compare_digest(actual_blake2b, expected_clean):
                self._db.circuit_breaker.record_failure(tenant)
                raise DomainValidationError(
                    f"Chunk {clean_index} BLAKE2b-256 digest mismatch.",
                    code="CHUNK_CHECKSUM_MISMATCH",
                )

        if expected_version is not None:
            expected_version = _validate_positive_int(
                expected_version, "expected_version"
            )
        now = utc_now_iso()
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Fetch '{clean_id}' not found for tenant '{tenant}'."
                )

            if expected_version is not None and row["version"] != expected_version:
                raise OptimisticLockError(
                    "Fetch changed before checkpoint commit.",
                    current_version=row["version"],
                )
            total = row["total_bytes"]
            chunk_size = row["chunk_size_bytes"]
            required_offset = clean_index * chunk_size
            if (
                required_offset >= total
                or clean_offset != required_offset
                or len(raw_bytes) != min(chunk_size, total - required_offset)
            ):
                raise DomainValidationError(
                    "Checkpoint does not match its planned byte range.",
                    code="INVALID_CHUNK_RANGE",
                )

            existing_cp = conn.execute(
                """
                SELECT checkpoint_id, fetch_id, tenant_id, chunk_index, byte_offset,
                       byte_length, blake2b_256, sha256_hex, verified, updated_at
                FROM svd_b9_f02_chunk_checkpoints
                WHERE tenant_id = ? AND fetch_id = ? AND chunk_index = ?
                """,
                (tenant, clean_id, clean_index),
            ).fetchone()
            if existing_cp is not None:
                if (
                    existing_cp["byte_offset"] != clean_offset
                    or existing_cp["byte_length"] != len(raw_bytes)
                    or existing_cp["blake2b_256"] != actual_blake2b
                    or existing_cp["sha256_hex"] != actual_sha256
                    or not existing_cp["verified"]
                ):
                    raise DomainValidationError(
                        "A different checkpoint already exists for this chunk.",
                        code="CHECKPOINT_CONFLICT",
                    )
                result = self._row_to_fetch(
                    row,
                    checkpoints=self._fetch_checkpoints(
                        tenant, clean_id, connection=conn
                    ),
                )
                result["checkpoint"] = {
                    key: value
                    for key, value in self._row_to_checkpoint(existing_cp).items()
                    if key not in {"fetch_id", "tenant_id"}
                }
                return result

            if row["status"] not in {"queued", "streaming"}:
                raise DomainValidationError(
                    "Fetch does not currently accept new ranges.",
                    code="FETCH_NOT_WRITABLE",
                )

            checkpoint_id = f"cp_{secrets.token_hex(12)}"
            conn.execute(
                """
                INSERT INTO svd_b9_f02_chunk_checkpoints
                (checkpoint_id, fetch_id, tenant_id, chunk_index, byte_offset,
                 byte_length, blake2b_256, sha256_hex, verified, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    checkpoint_id,
                    clean_id,
                    tenant,
                    clean_index,
                    clean_offset,
                    len(raw_bytes),
                    actual_blake2b,
                    actual_sha256,
                    now,
                ),
            )

            sum_row = conn.execute(
                """
                SELECT COALESCE(SUM(byte_length), 0) AS verified_total
                FROM svd_b9_f02_chunk_checkpoints
                WHERE tenant_id = ? AND fetch_id = ? AND verified = 1
                  AND chunk_index >= 0 AND byte_offset >= 0 AND byte_offset < ?
                  AND byte_offset = chunk_index * ?
                  AND byte_length = MIN(?, ? - byte_offset)
                """,
                (tenant, clean_id, total, chunk_size, chunk_size, total),
            ).fetchone()
            bytes_verified = int(sum_row["verified_total"])
            new_status = "verifying" if bytes_verified == total else "streaming"
            new_version = row["version"] + 1
            new_checksum = self._compute_audit_checksum(
                fetch_id=clean_id,
                tenant_id=tenant,
                source_url=row["source_url"],
                dataset_name=row["dataset_name"],
                total_bytes=row["total_bytes"],
                chunk_size_bytes=row["chunk_size_bytes"],
                worker_concurrency=row["worker_concurrency"],
                expected_blake2b_256=row["expected_blake2b_256"],
                bytes_verified=bytes_verified,
                status=new_status,
                version=new_version,
            )

            conn.execute(
                """
                UPDATE supervideodownloader_core_f02_state_f02
                SET bytes_verified = ?, status = ?, audit_checksum = ?,
                    version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (
                    bytes_verified,
                    new_status,
                    new_checksum,
                    new_version,
                    now,
                    tenant,
                    clean_id,
                ),
            )

            updated_row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()

            checkpoints = self._fetch_checkpoints(tenant, clean_id, connection=conn)
            result = self._row_to_fetch(updated_row, checkpoints=checkpoints)
            result["checkpoint"] = {
                "checkpoint_id": checkpoint_id,
                "chunk_index": clean_index,
                "byte_offset": clean_offset,
                "byte_length": len(raw_bytes),
                "blake2b_256": actual_blake2b,
                "sha256_hex": actual_sha256,
                "verified": True,
                "updated_at": now,
            }

            self._db.record_usage(
                connection=conn,
                tenant_id=tenant,
                actor_id=actor,
                feature_id=FEATURE_ID,
                resource_id=clean_id,
                operation="checkpoint_chunk",
                units=float(len(raw_bytes)),
                unit_kind="bytes",
                metadata={"chunk_index": clean_index, "byte_offset": clean_offset},
            )
            self._db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=clean_id,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": "checkpoint_chunk",
                    "fetch_id": clean_id,
                    "checkpoint_id": checkpoint_id,
                    "chunk_index": clean_index,
                    "byte_offset": clean_offset,
                    "byte_length": len(raw_bytes),
                    "blake2b_256": actual_blake2b,
                    "bytes_verified": bytes_verified,
                    "status": new_status,
                    "version": new_version,
                },
            )
        self._db.circuit_breaker.record_success(tenant)
        return result

    def plan_resume(
        self,
        *,
        tenant_id: str,
        fetch_id: str,
        expected_version: int,
        artifact: BinaryIO,
    ) -> dict[str, Any]:
        """Check reusable ranges in an exclusively owned, seekable partial file."""
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        version = _validate_positive_int(expected_version, "expected_version")
        fetch = self.get_fetch(tenant_id=tenant, fetch_id=clean_id)
        if fetch["version"] != version:
            raise OptimisticLockError(
                "Fetch changed before resume planning.",
                current_version=fetch["version"],
            )
        if fetch["status"] in {"completed", "failed", "cancelled"}:
            raise DomainValidationError(
                "A terminal fetch cannot be resumed.", code="FETCH_NOT_RESUMABLE"
            )

        start = artifact.tell()
        chunk_size = fetch["chunk_size_bytes"]
        total = fetch["total_bytes"]
        reusable: list[int] = []
        reusable_bytes = 0
        try:
            for checkpoint in fetch["checkpoints"]:
                index = checkpoint["chunk_index"]
                offset = index * chunk_size
                length = min(chunk_size, total - offset)
                if (
                    checkpoint["verified"]
                    and 0 <= offset < total
                    and checkpoint["byte_offset"] == offset
                    and checkpoint["byte_length"] == length
                    and _matches_checkpoint(artifact, checkpoint)
                ):
                    reusable.append(index)
                    reusable_bytes += length
        finally:
            artifact.seek(start)

        self._assert_fetch_version(tenant, clean_id, version)
        return {
            "version": version,
            "reusable_chunk_indices": reusable,
            "reusable_bytes": reusable_bytes,
        }

    def _assert_fetch_version(self, tenant: str, clean_id: str, version: int) -> None:
        with closing(self._db.connect()) as conn:
            latest = conn.execute(
                "SELECT version FROM supervideodownloader_core_f02_state_f02 WHERE tenant_id = ? AND id = ?",
                (tenant, clean_id),
            ).fetchone()
        if latest is None:
            raise ResourceNotFoundError("Fetch not found for this tenant.")
        if latest["version"] != version:
            raise OptimisticLockError(
                "Fetch changed during local resume work.",
                current_version=latest["version"],
            )

    def _bind_https_etag(
        self, *, tenant: str, actor: str, fetch_id: str, version: int, etag: str
    ) -> int:
        """Persist a source-version binding before any bytes are requested."""
        etag_hash = sha256_hex(etag.encode("ascii"))
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM supervideodownloader_core_f02_state_f02 WHERE tenant_id = ? AND id = ?",
                (tenant, fetch_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError("Fetch not found for this tenant.")
            if row["version"] != version:
                raise OptimisticLockError(
                    "Fetch changed before HTTPS source binding.",
                    current_version=row["version"],
                )
            if row["status"] not in {"queued", "streaming", "verifying"}:
                raise DomainValidationError(
                    "Fetch is not writable.", code="FETCH_NOT_WRITABLE"
                )
            payload = json.loads(row["payload_json"])
            if "https_etag_sha256" in payload:
                if not hmac.compare_digest(payload["https_etag_sha256"], etag_hash):
                    raise DomainValidationError(
                        "Approved HTTPS source version changed.",
                        code="HTTPS_SOURCE_VERSION_CONFLICT",
                    )
                return version
            payload["https_etag_sha256"] = etag_hash
            version += 1
            checksum = self._compute_audit_checksum(
                fetch_id=fetch_id,
                tenant_id=tenant,
                source_url=row["source_url"],
                dataset_name=row["dataset_name"],
                total_bytes=row["total_bytes"],
                chunk_size_bytes=row["chunk_size_bytes"],
                worker_concurrency=row["worker_concurrency"],
                expected_blake2b_256=row["expected_blake2b_256"],
                bytes_verified=row["bytes_verified"],
                status=row["status"],
                version=version,
            )
            conn.execute(
                """
                UPDATE supervideodownloader_core_f02_state_f02
                SET payload_json = ?, audit_checksum = ?, version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (
                    canonical_json(payload),
                    checksum,
                    version,
                    utc_now_iso(),
                    tenant,
                    fetch_id,
                ),
            )
            self._db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=fetch_id,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": "https_source_bound",
                    "fetch_id": fetch_id,
                    "version": version,
                },
            )
            return version

    def run_https_resume(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        fetch_id: str,
        expected_version: int,
        artifact: BinaryIO,
        approved_url: str,
        etag: str,
        max_chunks: int = MAX_RANGES_PER_PASS,
    ) -> dict[str, Any]:
        """Run a pass against one explicitly operator-approved HTTPS source."""
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        version = _validate_positive_int(expected_version, "expected_version")
        if _validate_positive_int(max_chunks, "max_chunks") > MAX_RANGES_PER_PASS:
            raise DomainValidationError("Pass exceeds the local range count limit.")
        fetch = self.get_fetch(tenant_id=tenant, fetch_id=clean_id)
        if fetch["version"] != version:
            raise OptimisticLockError(
                "Fetch changed before HTTPS resume.", current_version=fetch["version"]
            )
        if fetch["source_url"] != approved_url:
            raise SSRFBlockedError("Fetch URL is not the approved source URL.")
        reader = ApprovedHttpsRangeReader(
            approved_url, total_bytes=fetch["total_bytes"], etag=etag
        )
        version = self._bind_https_etag(
            tenant=tenant, actor=actor, fetch_id=clean_id, version=version, etag=etag
        )
        return self.run_resume(
            tenant_id=tenant,
            actor_id=actor,
            fetch_id=clean_id,
            expected_version=version,
            artifact=artifact,
            read_range=reader,
            max_chunks=max_chunks,
        )

    def run_resume(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        fetch_id: str,
        expected_version: int,
        artifact: BinaryIO,
        read_range: Callable[[str, int, int], bytes],
        max_chunks: int = MAX_RANGES_PER_PASS,
    ) -> dict[str, Any]:
        """Run a bounded pass using a trusted, authorized range adapter.

        The caller exclusively owns a private, pre-opened partial file for
        this job and selects the permitted source adapter. This method does
        not open arbitrary paths, make network requests, or publish files.
        """
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        version = _validate_positive_int(expected_version, "expected_version")
        limit = _validate_positive_int(max_chunks, "max_chunks")
        if limit > MAX_RANGES_PER_PASS:
            raise DomainValidationError("Pass exceeds the local range count limit.")
        fetch = self.get_fetch(tenant_id=tenant, fetch_id=clean_id)
        if fetch["version"] != version:
            raise OptimisticLockError(
                "Fetch changed before resume.", current_version=fetch["version"]
            )
        if fetch["status"] not in {"queued", "streaming", "verifying"}:
            raise DomainValidationError(
                "Fetch is not writable; resume it explicitly first.",
                code="FETCH_NOT_WRITABLE",
            )
        chunk_size = fetch["chunk_size_bytes"]
        total = fetch["total_bytes"]
        if chunk_size > MAX_RANGE_BYTES:
            raise DomainValidationError("Chunk exceeds the local worker byte limit.")
        fd = artifact.fileno()
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not artifact.seekable()
            or not artifact.writable()
            or "a" in getattr(artifact, "mode", "")
            or metadata.st_size > total
            or metadata.st_nlink != 1
            or (
                os.name == "posix"
                and (metadata.st_uid != os.getuid() or metadata.st_mode & 0o077)
            )
        ):
            raise DomainValidationError(
                "Resume requires a private, regular, writable partial file."
            )

        plan = self.plan_resume(
            tenant_id=tenant,
            fetch_id=clean_id,
            expected_version=version,
            artifact=artifact,
        )
        reusable = set(plan["reusable_chunk_indices"])
        checkpoints = {cp["chunk_index"]: cp for cp in fetch["checkpoints"]}
        chunk_count = (total + chunk_size - 1) // chunk_size
        processed = 0
        for index in range(chunk_count):
            if index in reusable:
                continue
            if processed == limit:
                break
            offset = index * chunk_size
            length = min(chunk_size, total - offset)
            self._assert_fetch_version(tenant, clean_id, version)
            data = read_range(fetch["source_url"], offset, length)
            if not isinstance(data, bytes) or len(data) != length:
                raise DomainValidationError(
                    "Range adapter returned the wrong number of bytes.",
                    code="INVALID_CHUNK_RANGE",
                )
            recorded = checkpoints.get(index)
            if recorded is not None and (
                not recorded["verified"]
                or recorded["byte_offset"] != offset
                or recorded["byte_length"] != length
                or not hmac.compare_digest(
                    blake2b_256_hex(data), recorded["blake2b_256"]
                )
                or not hmac.compare_digest(sha256_hex(data), recorded["sha256_hex"])
            ):
                raise DomainValidationError(
                    "Replacement bytes conflict with the recorded checkpoint.",
                    code="CHECKPOINT_CONFLICT",
                )
            self._assert_fetch_version(tenant, clean_id, version)
            artifact.seek(offset)
            if artifact.write(data) != length:
                raise OSError("Incomplete write to the private partial file.")
            artifact.flush()
            os.fsync(fd)
            fetch = self.checkpoint_chunk(
                tenant_id=tenant,
                actor_id=actor,
                fetch_id=clean_id,
                chunk_index=index,
                byte_offset=offset,
                chunk_bytes=data,
                expected_version=version,
            )
            version = fetch["version"]
            processed += 1

        if len(reusable) + processed == chunk_count:
            artifact.flush()
            os.fsync(fd)
            artifact.seek(0)
            return self.verify_artifact(
                tenant_id=tenant,
                actor_id=actor,
                fetch_id=clean_id,
                expected_version=version,
                artifact=artifact,
            )
        return fetch

    def verify_artifact(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        fetch_id: str,
        expected_version: int,
        artifact: BinaryIO,
    ) -> dict[str, Any]:
        """Verify a caller-owned binary stream before recording completion."""
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        version = _validate_positive_int(expected_version, "expected_version")

        def read(conn):
            row = conn.execute(
                "SELECT * FROM supervideodownloader_core_f02_state_f02 WHERE tenant_id = ? AND id = ?",
                (tenant, clean_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError("Fetch not found for this tenant.")
            if row["version"] != version:
                raise OptimisticLockError(
                    "Fetch changed before artifact verification.",
                    current_version=row["version"],
                )
            if row["bytes_verified"] != row["total_bytes"] or row["status"] not in {
                "verifying",
                "completed",
            }:
                raise DomainValidationError(
                    "The full checkpoint range is not ready for verification.",
                    code="ARTIFACT_NOT_READY",
                )
            return row

        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)
        with closing(self._db.connect()) as conn:
            original = read(conn)

        algorithm, expected = _decode_expected_digest(original["expected_blake2b_256"])
        receipt_key = (
            "verified_artifact_blake3"
            if algorithm == "blake3"
            else "verified_artifact_blake2b_256"
        )
        remaining = original["total_bytes"]
        digest = blake3() if algorithm == "blake3" else hashlib.blake2b(digest_size=32)
        identity_digest = hashlib.sha256()
        while remaining:
            read_size = min(remaining, 1024**2)
            chunk = artifact.read(read_size)
            if not isinstance(chunk, bytes) or not 0 < len(chunk) <= read_size:
                raise DomainValidationError(
                    "Artifact length does not match the job.",
                    code="ARTIFACT_LENGTH_MISMATCH",
                )
            digest.update(chunk)
            identity_digest.update(chunk)
            remaining -= len(chunk)
        if artifact.read(1) != b"":
            raise DomainValidationError(
                "Artifact length does not match the job.",
                code="ARTIFACT_LENGTH_MISMATCH",
            )
        actual = digest.hexdigest()
        artifact_sha256 = identity_digest.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise DomainValidationError(
                "Artifact digest does not match the job.",
                code="ARTIFACT_DIGEST_MISMATCH",
            )

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = read(conn)
            payload = json.loads(row["payload_json"])
            if row["expected_blake2b_256"] != original["expected_blake2b_256"]:
                raise DomainValidationError(
                    "Artifact digest changed during verification."
                )
            if row["status"] == "completed" and payload.get(receipt_key) == actual:
                if payload.get("verified_artifact_sha256") == artifact_sha256:
                    return self._row_to_fetch(row)
                if "verified_artifact_sha256" in payload:
                    raise DomainValidationError(
                        "Artifact identity changed after verification."
                    )
            payload[receipt_key] = actual
            payload["verified_artifact_sha256"] = artifact_sha256
            next_version = version + 1
            checksum = self._compute_audit_checksum(
                fetch_id=clean_id,
                tenant_id=tenant,
                source_url=row["source_url"],
                dataset_name=row["dataset_name"],
                total_bytes=row["total_bytes"],
                chunk_size_bytes=row["chunk_size_bytes"],
                worker_concurrency=row["worker_concurrency"],
                expected_blake2b_256=row["expected_blake2b_256"],
                bytes_verified=row["bytes_verified"],
                status="completed",
                version=next_version,
            )
            conn.execute(
                """
                UPDATE supervideodownloader_core_f02_state_f02
                SET status = 'completed', payload_json = ?, audit_checksum = ?, version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    canonical_json(payload),
                    checksum,
                    next_version,
                    utc_now_iso(),
                    tenant,
                    clean_id,
                    version,
                ),
            )
            self._db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=clean_id,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": (
                        "artifact_identity_backfilled"
                        if row["status"] == "completed"
                        else "artifact_verified"
                    ),
                    "fetch_id": clean_id,
                    "version": next_version,
                    "artifact_sha256": artifact_sha256,
                    "artifact_size_bytes": row["total_bytes"],
                    "release_status": "held",
                },
            )
            return self._row_to_fetch(
                conn.execute(
                    "SELECT * FROM supervideodownloader_core_f02_state_f02 WHERE tenant_id = ? AND id = ?",
                    (tenant, clean_id),
                ).fetchone()
            )

    def verified_artifact_identity(
        self, *, tenant_id: str, fetch_id: str, expected_version: int
    ) -> dict[str, Any]:
        """Internal handoff for a private artifact; not permission to release."""
        job = self.get_fetch(tenant_id=tenant_id, fetch_id=fetch_id)
        if job["version"] != expected_version:
            raise OptimisticLockError(
                "Fetch version changed.", current_version=job["version"]
            )
        algorithm = "blake3" if "expected_blake3" in job else "blake2b_256"
        expected = job["expected_" + algorithm]
        payload = job["payload"]
        sha256 = payload.get("verified_artifact_sha256")
        if (
            job["status"] != "completed"
            or job["bytes_verified"] != job["total_bytes"]
            or payload.get("verified_artifact_" + algorithm) != expected
            or not isinstance(sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", sha256) is None
        ):
            raise DomainValidationError(
                "A current verified artifact identity is required.",
                code="ARTIFACT_NOT_READY",
            )
        return {
            "tenant_id": job["tenant_id"],
            "fetch_id": job["id"],
            "fetch_version": job["version"],
            "size_bytes": job["total_bytes"],
            "sha256": sha256,
            "release_status": "held",
        }

    def update_backpressure(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        fetch_id: str,
        expected_version: int,
        worker_concurrency: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        clean_expected_version = _validate_positive_int(
            expected_version, "expected_version"
        )
        if worker_concurrency is None and status is None:
            raise DomainValidationError(
                "At least one of worker_concurrency or status must be provided."
            )

        new_concurrency: int | None = None
        if worker_concurrency is not None:
            new_concurrency = _validate_worker_concurrency(worker_concurrency)

        new_status: str | None = None
        if status is not None:
            candidate = _validate_non_empty_str(status, "status").lower()
            if candidate == "completed":
                raise DomainValidationError(
                    "Completion requires full artifact verification."
                )
            if candidate not in ALLOWED_STATUSES:
                raise DomainValidationError(f"Unsupported fetch status '{candidate}'.")
            new_status = candidate

        now = utc_now_iso()
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Fetch '{clean_id}' not found for tenant '{tenant}'."
                )

            if row["version"] != clean_expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for fetch '{clean_id}': "
                    f"expected {clean_expected_version}, got {row['version']}.",
                    current_version=row["version"],
                )

            if row["status"] in {"completed", "cancelled"}:
                raise DomainValidationError(
                    "Terminal fetches cannot be reopened.", code="FETCH_NOT_WRITABLE"
                )

            final_concurrency = (
                new_concurrency
                if new_concurrency is not None
                else row["worker_concurrency"]
            )
            final_status = new_status if new_status is not None else row["status"]
            next_version = row["version"] + 1
            new_checksum = self._compute_audit_checksum(
                fetch_id=clean_id,
                tenant_id=tenant,
                source_url=row["source_url"],
                dataset_name=row["dataset_name"],
                total_bytes=row["total_bytes"],
                chunk_size_bytes=row["chunk_size_bytes"],
                worker_concurrency=final_concurrency,
                expected_blake2b_256=row["expected_blake2b_256"],
                bytes_verified=row["bytes_verified"],
                status=final_status,
                version=next_version,
            )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_core_f02_state_f02
                SET worker_concurrency = ?, status = ?, audit_checksum = ?,
                    version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    final_concurrency,
                    final_status,
                    new_checksum,
                    next_version,
                    now,
                    tenant,
                    clean_id,
                    clean_expected_version,
                ),
            )
            if cursor.rowcount != 1:
                current = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_core_f02_state_f02
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant, clean_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Concurrent update conflict for fetch '{clean_id}'.",
                    current_version=current["version"]
                    if current
                    else clean_expected_version,
                )

            updated_row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, source_url, dataset_name,
                       total_bytes, chunk_size_bytes, worker_concurrency,
                       expected_blake2b_256, bytes_verified, status, payload_json,
                       audit_checksum, version, created_at, updated_at
                FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            ).fetchone()

            checkpoints = self._fetch_checkpoints(tenant, clean_id, connection=conn)
            self._db.record_usage(
                connection=conn,
                tenant_id=tenant,
                actor_id=actor,
                feature_id=FEATURE_ID,
                resource_id=clean_id,
                operation="update_backpressure",
                units=1.0,
                unit_kind="ops",
                metadata={
                    "worker_concurrency": final_concurrency,
                    "status": final_status,
                },
            )
            self._db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=clean_id,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": "update_backpressure",
                    "fetch_id": clean_id,
                    "worker_concurrency": final_concurrency,
                    "status": final_status,
                    "version": next_version,
                },
            )
        self._db.circuit_breaker.record_success(tenant)
        return self._row_to_fetch(updated_row, checkpoints=checkpoints)

    def delete_fetch(
        self, *, tenant_id: str, actor_id: str, fetch_id: str
    ) -> dict[str, Any]:
        tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        actor = _validate_non_empty_str(actor_id, "actor_id")
        clean_id = _validate_non_empty_str(fetch_id, "fetch_id")
        self._db.rate_limiter.consume(tenant)
        self._db.circuit_breaker.check(tenant)

        with self._db.connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, clean_id),
            )
            if cursor.rowcount == 0:
                raise ResourceNotFoundError(
                    f"Fetch '{clean_id}' not found for tenant '{tenant}'."
                )

        self._db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=clean_id,
            operation="delete_fetch",
            units=1.0,
            unit_kind="ops",
        )
        self._db.emit_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=CLOUDEVENT_SOURCE,
            subject=clean_id,
            tenant_id=tenant,
            actor_id=actor,
            data={"action": "delete_fetch", "fetch_id": clean_id},
        )
        self._db.circuit_breaker.record_success(tenant)
        return {"deleted": True, "id": clean_id, "fetch_id": clean_id}
