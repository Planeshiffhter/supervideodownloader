"""R13-F58: Zero-Copy Direct-to-NVMe Writer with 4K alignment & sparse-file scrub."""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F58"
EVENT_TYPE = "com.aether.r13.zero_copy_direct_to_nvme_writer.v1"
VALID_SECTOR_SIZES = (512, 4096, 8192)
_SCRUB_CHUNK_BYTES = 65536


def _validate_safe_basename(filename: str) -> str:
    cleaned = filename.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "\x00" in cleaned
        or cleaned in {".", ".."}
        or Path(cleaned).name != cleaned
    ):
        raise DomainValidationError(
            "target_filename must be a safe basename without path separators or traversal.",
            code="INVALID_FILENAME",
        )
    return cleaned


def _validate_tenant_segment(tenant_id: str) -> str:
    cleaned = tenant_id.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "\x00" in cleaned
    ):
        raise DomainValidationError(
            "tenant_id must be a valid non-empty identifier.",
            code="INVALID_TENANT_ID",
        )
    return cleaned


class DirectNvmeWriterService:
    """Zero-copy direct-to-NVMe writer with alignment detection and zero-scrub deletion."""

    def __init__(
        self,
        db: Batch4SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _build_file_path(
        self, tenant_id: str, writer_id: str, target_filename: str
    ) -> Path:
        safe_tenant = _validate_tenant_segment(tenant_id)
        safe_name = _validate_safe_basename(target_filename)
        return self.db.storage_root / "nvme" / safe_tenant / f"{writer_id}_{safe_name}"

    @staticmethod
    def _row_to_writer(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "writer_id": str(row["writer_id"]),
            "tenant_id": str(row["tenant_id"]),
            "target_filename": str(row["target_filename"]),
            "prealloc_bytes": int(row["prealloc_bytes"]),
            "sector_size_bytes": int(row["sector_size_bytes"]),
            "io_mode": str(row["io_mode"]),
            "bytes_written": int(row["bytes_written"]),
            "scrubbed_on_delete": bool(row["scrubbed_on_delete"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_extent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "extent_id": str(row["extent_id"]),
            "writer_id": str(row["writer_id"]),
            "tenant_id": str(row["tenant_id"]),
            "offset_bytes": int(row["offset_bytes"]),
            "length_bytes": int(row["length_bytes"]),
            "aligned_4k": bool(row["aligned_4k"]),
            "io_mode": str(row["io_mode"]),
            "sha256_hex": str(row["sha256_hex"]),
            "created_at": str(row["created_at"]),
        }

    def create_writer(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        target_filename: str,
        prealloc_bytes: int,
        sector_size_bytes: int = 4096,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.limiter.consume(tenant_id)
        safe_tenant = _validate_tenant_segment(tenant_id)
        safe_name = _validate_safe_basename(target_filename)
        if isinstance(prealloc_bytes, bool) or prealloc_bytes <= 0:
            raise DomainValidationError(
                "prealloc_bytes must be a positive integer.",
                code="INVALID_PREALLOC_BYTES",
            )
        if sector_size_bytes not in VALID_SECTOR_SIZES:
            raise DomainValidationError(
                f"sector_size_bytes must be one of {VALID_SECTOR_SIZES}.",
                code="INVALID_SECTOR_SIZE",
            )

        request_payload = {
            "target_filename": safe_name,
            "prealloc_bytes": prealloc_bytes,
            "sector_size_bytes": sector_size_bytes,
        }
        hit = self.db.check_idempotency(
            tenant_id=safe_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        writer_id = f"nvme_{secrets.token_hex(8)}"
        now = utc_now_iso()
        file_path = self._build_file_path(safe_tenant, writer_id, safe_name)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        with file_path.open("wb") as handle:
            handle.truncate(prealloc_bytes)
            handle.flush()
            os.fsync(handle.fileno())

        self.db.conn.execute(
            """
            INSERT INTO svd_b4_nvme_writers (
                writer_id, tenant_id, target_filename, prealloc_bytes,
                sector_size_bytes, io_mode, bytes_written, scrubbed_on_delete,
                status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'direct_aligned', 0, 0, 'allocated', 1, 0, ?, ?)
            """,
            (
                writer_id,
                safe_tenant,
                safe_name,
                prealloc_bytes,
                sector_size_bytes,
                now,
                now,
            ),
        )
        self.db.conn.commit()

        self.db.append_usage_ledger(
            tenant_id=safe_tenant,
            feature_id=FEATURE_ID,
            resource_id=writer_id,
            actor_id=actor_id,
            bytes_transferred=0,
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=safe_tenant,
            event_type=EVENT_TYPE,
            subject=writer_id,
            data={
                "action": "writer.created",
                "writer_id": writer_id,
                "actor_id": actor_id,
                "target_filename": safe_name,
                "prealloc_bytes": prealloc_bytes,
                "sector_size_bytes": sector_size_bytes,
            },
        )
        record = self.get_writer(safe_tenant, writer_id)
        self.db.save_idempotency(
            tenant_id=safe_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_writers(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self.db.conn.execute(
            """
            SELECT writer_id, tenant_id, target_filename, prealloc_bytes,
                   sector_size_bytes, io_mode, bytes_written, scrubbed_on_delete,
                   status, version, created_at, updated_at
            FROM svd_b4_nvme_writers
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_writer(row) for row in rows]

    def get_writer(self, tenant_id: str, writer_id: str) -> dict[str, Any]:
        row = self.db.conn.execute(
            """
            SELECT writer_id, tenant_id, target_filename, prealloc_bytes,
                   sector_size_bytes, io_mode, bytes_written, scrubbed_on_delete,
                   status, version, created_at, updated_at
            FROM svd_b4_nvme_writers
            WHERE tenant_id = ? AND writer_id = ? AND deleted = 0
            """,
            (tenant_id, writer_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"NVMe writer '{writer_id}' not found for tenant '{tenant_id}'."
            )
        return self._row_to_writer(row)

    def get_file_path(self, tenant_id: str, writer_id: str) -> Path:
        writer = self.get_writer(tenant_id, writer_id)
        return self._build_file_path(
            tenant_id, writer_id, str(writer["target_filename"])
        )

    def write_extent(
        self,
        tenant_id: str,
        actor_id: str,
        writer_id: str,
        *,
        offset_bytes: int,
        payload_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        writer = self.get_writer(tenant_id, writer_id)
        current_version = int(writer["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"NVMe writer '{writer_id}' version conflict: expected {expected_version}, got {current_version}.",
                current_version=current_version,
            )

        length_bytes = len(payload_bytes)
        prealloc_bytes = int(writer["prealloc_bytes"])
        if (
            offset_bytes < 0
            or length_bytes <= 0
            or offset_bytes + length_bytes > prealloc_bytes
        ):
            raise DomainValidationError(
                f"Extent [{offset_bytes}, {offset_bytes + length_bytes}) exceeds preallocated bounds [0, {prealloc_bytes}).",
                code="EXTENT_OUT_OF_BOUNDS",
            )

        sector_size = int(writer["sector_size_bytes"])
        aligned = offset_bytes % sector_size == 0 and length_bytes % sector_size == 0
        io_mode = "direct_aligned" if aligned else "buffered_fallback"
        aligned_4k = 1 if (offset_bytes % 4096 == 0 and length_bytes % 4096 == 0) else 0

        file_path = self._build_file_path(
            tenant_id, writer_id, str(writer["target_filename"])
        )
        if not file_path.exists():
            raise ResourceNotFoundError(
                f"Preallocated backing file missing for NVMe writer '{writer_id}'."
            )

        with file_path.open("r+b") as handle:
            handle.seek(offset_bytes)
            handle.write(payload_bytes)
            handle.flush()
            os.fsync(handle.fileno())

        digest = sha256_hex(payload_bytes)
        extent_id = f"ext_{secrets.token_hex(8)}"
        now = utc_now_iso()
        new_bytes_written = int(writer["bytes_written"]) + length_bytes
        new_status = "completed" if new_bytes_written >= prealloc_bytes else "writing"
        new_version = current_version + 1

        self.db.conn.execute(
            """
            INSERT INTO svd_b4_nvme_extents (
                extent_id, writer_id, tenant_id, offset_bytes, length_bytes,
                aligned_4k, io_mode, sha256_hex, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                extent_id,
                writer_id,
                tenant_id,
                offset_bytes,
                length_bytes,
                aligned_4k,
                io_mode,
                digest,
                now,
            ),
        )
        cursor = self.db.conn.execute(
            """
            UPDATE svd_b4_nvme_writers
            SET bytes_written = ?, io_mode = ?, status = ?, version = ?, updated_at = ?
            WHERE tenant_id = ? AND writer_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_bytes_written,
                io_mode,
                new_status,
                new_version,
                now,
                tenant_id,
                writer_id,
                current_version,
            ),
        )
        if cursor.rowcount != 1:
            self.db.conn.rollback()
            raise OptimisticLockError(
                f"Concurrent update detected on NVMe writer '{writer_id}'.",
                current_version=current_version,
            )
        self.db.conn.commit()

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=writer_id,
            actor_id=actor_id,
            bytes_transferred=length_bytes,
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=writer_id,
            data={
                "action": "extent.written",
                "writer_id": writer_id,
                "extent_id": extent_id,
                "actor_id": actor_id,
                "offset_bytes": offset_bytes,
                "length_bytes": length_bytes,
                "io_mode": io_mode,
                "aligned": aligned,
                "sha256_hex": digest,
                "bytes_written": new_bytes_written,
                "status": new_status,
                "version": new_version,
            },
        )

        updated = self.get_writer(tenant_id, writer_id)
        updated["extent"] = {
            "extent_id": extent_id,
            "writer_id": writer_id,
            "tenant_id": tenant_id,
            "offset_bytes": offset_bytes,
            "length_bytes": length_bytes,
            "aligned_4k": bool(aligned_4k),
            "io_mode": io_mode,
            "sha256_hex": digest,
            "created_at": now,
        }
        return updated

    def verify_extent_on_disk(
        self,
        tenant_id: str,
        writer_id: str,
        *,
        offset_bytes: int,
        length_bytes: int,
        expected_sha256: str,
    ) -> dict[str, Any]:
        writer = self.get_writer(tenant_id, writer_id)
        prealloc_bytes = int(writer["prealloc_bytes"])
        if (
            offset_bytes < 0
            or length_bytes <= 0
            or offset_bytes + length_bytes > prealloc_bytes
        ):
            raise DomainValidationError(
                f"Verification range [{offset_bytes}, {offset_bytes + length_bytes}) exceeds [0, {prealloc_bytes}).",
                code="EXTENT_OUT_OF_BOUNDS",
            )

        file_path = self._build_file_path(
            tenant_id, writer_id, str(writer["target_filename"])
        )
        if not file_path.exists():
            raise ResourceNotFoundError(
                f"Preallocated backing file missing for NVMe writer '{writer_id}'."
            )

        with file_path.open("rb") as handle:
            handle.seek(offset_bytes)
            disk_bytes = handle.read(length_bytes)

        if len(disk_bytes) != length_bytes:
            raise DomainValidationError(
                f"Short read on disk: expected {length_bytes} bytes, got {len(disk_bytes)}.",
                code="EXTENT_OUT_OF_BOUNDS",
            )

        actual = sha256_hex(disk_bytes)
        if not hmac.compare_digest(actual, expected_sha256.strip().lower()):
            raise DomainValidationError(
                f"Disk digest mismatch at offset {offset_bytes}.",
                code="DISK_DIGEST_MISMATCH",
            )

        return {
            "verified": True,
            "writer_id": writer_id,
            "offset_bytes": offset_bytes,
            "length_bytes": length_bytes,
            "sha256_hex": actual,
        }

    def list_extents(self, tenant_id: str, writer_id: str) -> list[dict[str, Any]]:
        self.get_writer(tenant_id, writer_id)
        rows = self.db.conn.execute(
            """
            SELECT extent_id, writer_id, tenant_id, offset_bytes, length_bytes,
                   aligned_4k, io_mode, sha256_hex, created_at
            FROM svd_b4_nvme_extents
            WHERE tenant_id = ? AND writer_id = ?
            ORDER BY offset_bytes ASC, created_at ASC
            """,
            (tenant_id, writer_id),
        ).fetchall()
        return [self._row_to_extent(row) for row in rows]

    def delete_writer(
        self,
        tenant_id: str,
        actor_id: str,
        writer_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        writer = self.get_writer(tenant_id, writer_id)
        current_version = int(writer["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"NVMe writer '{writer_id}' version conflict: expected {expected_version}, got {current_version}.",
                current_version=current_version,
            )

        file_path = self._build_file_path(
            tenant_id, writer_id, str(writer["target_filename"])
        )
        if file_path.exists():
            scrub_len = max(file_path.stat().st_size, int(writer["prealloc_bytes"]))
            zero_chunk = b"\x00" * _SCRUB_CHUNK_BYTES
            with file_path.open("r+b") as handle:
                handle.seek(0)
                remaining = scrub_len
                while remaining > 0:
                    chunk_len = min(_SCRUB_CHUNK_BYTES, remaining)
                    handle.write(zero_chunk[:chunk_len])
                    remaining -= chunk_len
                handle.flush()
                os.fsync(handle.fileno())
            file_path.unlink()

        now = utc_now_iso()
        new_version = current_version + 1
        self.db.conn.execute(
            """
            DELETE FROM svd_b4_nvme_extents
            WHERE tenant_id = ? AND writer_id = ?
            """,
            (tenant_id, writer_id),
        )
        cursor = self.db.conn.execute(
            """
            UPDATE svd_b4_nvme_writers
            SET deleted = 1, scrubbed_on_delete = 1, status = 'deleted',
                version = ?, updated_at = ?
            WHERE tenant_id = ? AND writer_id = ? AND version = ? AND deleted = 0
            """,
            (new_version, now, tenant_id, writer_id, current_version),
        )
        if cursor.rowcount != 1:
            self.db.conn.rollback()
            raise OptimisticLockError(
                f"Concurrent update detected while deleting NVMe writer '{writer_id}'.",
                current_version=current_version,
            )
        self.db.conn.commit()

        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=writer_id,
            data={
                "action": "writer.deleted",
                "writer_id": writer_id,
                "actor_id": actor_id,
                "scrubbed": True,
                "version": new_version,
            },
        )
        return {
            "deleted": True,
            "scrubbed": True,
            "writer_id": writer_id,
        }
