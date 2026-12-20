"""R13-F71: Smart Archive Extraction & Indexing.

Provides streaming ZIP/TAR archive inspection & safe indexing with strict
Zip-Slip path traversal rejection, Zip-Bomb compression-ratio cap abort,
per-entry SHA-256 indexing, and R38 folder taxonomy classification.
"""

from __future__ import annotations

import io
import posixpath
import secrets
import tarfile
import zipfile
from typing import Any

from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    sha256_hex,
    utc_now_iso,
)

SUPPORTED_FORMATS = {"zip", "tar"}

_TAXONOMY_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    ((".safetensors", ".gguf", ".onnx", ".pt", ".bin"), "models"),
    ((".mp4", ".mov", ".mkv", ".webm", ".wav", ".flac", ".png", ".jpg"), "media"),
    ((".parquet", ".jsonl", ".csv", ".arrow", ".tsv"), "datasets"),
    ((".pdf", ".md", ".txt", ".docx"), "docs"),
    ((".py", ".rs", ".ts", ".js", ".go", ".sql", ".json", ".yaml"), "code"),
)


def classify_taxonomy_tag(member_path: str) -> str:
    """R38 deterministic folder/extension taxonomy tagger."""
    lower = member_path.lower()
    for exts, tag in _TAXONOMY_RULES:
        if lower.endswith(exts):
            return tag
    return "general"


def validate_safe_archive_member_path(member_path: str) -> str:
    """Reject Zip-Slip absolute paths, drive prefixes, null bytes, or '..' traversal."""
    if not member_path or "\x00" in member_path:
        raise DomainValidationError(
            "Archive member path is empty or contains null bytes.",
            code="ZIP_SLIP_BLOCKED",
        )
    normalized = member_path.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized.split("/")[0]:
        raise DomainValidationError(
            f"Blocked absolute archive path '{member_path}'.",
            code="ZIP_SLIP_BLOCKED",
        )
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        raise DomainValidationError(
            f"Blocked Zip-Slip path traversal '{member_path}'.",
            code="ZIP_SLIP_BLOCKED",
        )
    clean = posixpath.normpath(normalized)
    if clean.startswith(("..", "/")):
        raise DomainValidationError(
            f"Blocked normalized Zip-Slip path '{member_path}'.",
            code="ZIP_SLIP_BLOCKED",
        )
    return clean


class SmartArchiveService:
    """Live SQLite-backed Smart Archive Extraction & Indexing service (R13-F71)."""

    def __init__(self, db: Batch7SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "job_id": row["job_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "archive_format": row["archive_format"],
            "max_compression_ratio": float(row["max_compression_ratio"]),
            "max_uncompressed_bytes": int(row["max_uncompressed_bytes"]),
            "indexed_count": int(row["indexed_count"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        archive_format: str = "zip",
        max_compression_ratio: float = 50.0,
        max_uncompressed_bytes: int = 1_073_741_824,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise DomainValidationError("Archive job name must not be empty.")
        fmt = archive_format.strip().lower()
        if fmt not in SUPPORTED_FORMATS:
            raise DomainValidationError(
                f"Unsupported archive_format '{archive_format}'. Allowed: {sorted(SUPPORTED_FORMATS)}."
            )
        if max_compression_ratio < 1.0 or max_compression_ratio > 500.0:
            raise DomainValidationError(
                "max_compression_ratio must be between 1.0 and 500.0."
            )
        if max_uncompressed_bytes <= 0:
            raise DomainValidationError("max_uncompressed_bytes must be > 0.")

        req_payload = {
            "name": cleaned_name,
            "archive_format": fmt,
            "max_compression_ratio": max_compression_ratio,
            "max_uncompressed_bytes": max_uncompressed_bytes,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f71.create_job",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        job_id = f"arc_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_archive_jobs
                (job_id, tenant_id, owner_actor_id, name, archive_format,
                 max_compression_ratio, max_uncompressed_bytes, indexed_count,
                 status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'active', 1, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    fmt,
                    float(max_compression_ratio),
                    int(max_uncompressed_bytes),
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_archive_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()

        result = self._row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F71",
            resource_id=job_id,
            operation="create_job",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f71.archive_job.created",
            source="/supervideodownloader/r13-f71",
            subject=job_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"job_id": job_id, "archive_format": fmt},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f71.create_job",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_jobs(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_archive_jobs
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_job(self, *, tenant_id: str, job_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b7_archive_jobs
                WHERE tenant_id = ? AND job_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, job_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Archive job '{job_id}' not found.")
        return self._row_to_dict(row)

    def update_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        expected_version: int,
        name: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_job(tenant_id=tenant_id, job_id=job_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on archive job '{job_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Archive job name must not be empty.")
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")
        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b7_archive_jobs
                SET name = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND job_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (new_name, new_status, now, tenant_id, job_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on archive job '{job_id}'.",
                    current_version=current["version"],
                )
        return self.get_job(tenant_id=tenant_id, job_id=job_id)

    def delete_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_job(tenant_id=tenant_id, job_id=job_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting archive job '{job_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b7_archive_entries WHERE tenant_id = ? AND job_id = ?",
                (tenant_id, job_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b7_archive_jobs
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND job_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, job_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on archive job '{job_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f71.archive_job.deleted",
            source="/supervideodownloader/r13-f71",
            subject=job_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"job_id": job_id},
        )
        return {"deleted": True, "job_id": job_id}

    def extract_and_index(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        archive_bytes: bytes,
    ) -> dict[str, Any]:
        """Inspect and index ZIP/TAR archive with Zip-Slip and Zip-Bomb guards."""
        self._db.rate_limiter.consume(tenant_id)
        if not archive_bytes:
            raise DomainValidationError("archive_bytes must not be empty.")
        job = self.get_job(tenant_id=tenant_id, job_id=job_id)
        max_ratio = job["max_compression_ratio"]
        max_total = job["max_uncompressed_bytes"]

        parsed_entries: list[dict[str, Any]] = []
        total_uncompressed = 0

        if job["archive_format"] == "zip":
            try:
                zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
            except zipfile.BadZipFile as exc:
                raise DomainValidationError("Invalid ZIP archive payload.") from exc
            with zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    safe_path = validate_safe_archive_member_path(info.filename)
                    comp = max(1, info.compress_size)
                    ratio = info.file_size / comp
                    if ratio > max_ratio:
                        raise DomainValidationError(
                            f"Zip-Bomb detected on '{safe_path}': ratio {ratio:.1f}x exceeds cap {max_ratio}x.",
                            code="ZIP_BOMB_ABORTED",
                        )
                    total_uncompressed += info.file_size
                    if total_uncompressed > max_total:
                        raise DomainValidationError(
                            "Archive uncompressed total exceeds configured max_uncompressed_bytes.",
                            code="ZIP_BOMB_ABORTED",
                        )
                    data = zf.read(info)
                    parsed_entries.append(
                        {
                            "member_path": safe_path,
                            "compressed_bytes": info.compress_size,
                            "uncompressed_bytes": len(data),
                            "sha256_hex": sha256_hex(data),
                            "taxonomy_tag": classify_taxonomy_tag(safe_path),
                        }
                    )
        else:
            try:
                with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
                    members = tf.getmembers()
                    for member in members:
                        if member.isdir():
                            continue
                        if member.issym() or member.islnk():
                            raise DomainValidationError(
                                f"Blocked symlink/hardlink archive entry '{member.name}'.",
                                code="ZIP_SLIP_BLOCKED",
                            )
                        safe_path = validate_safe_archive_member_path(member.name)
                        total_uncompressed += member.size
                        if total_uncompressed > max_total:
                            raise DomainValidationError(
                                "Archive uncompressed total exceeds configured max_uncompressed_bytes.",
                                code="ZIP_BOMB_ABORTED",
                            )
                        extracted = tf.extractfile(member)
                        data = extracted.read() if extracted is not None else b""
                        parsed_entries.append(
                            {
                                "member_path": safe_path,
                                "compressed_bytes": len(data),
                                "uncompressed_bytes": len(data),
                                "sha256_hex": sha256_hex(data),
                                "taxonomy_tag": classify_taxonomy_tag(safe_path),
                            }
                        )
            except tarfile.TarError as exc:
                raise DomainValidationError("Invalid TAR archive payload.") from exc

        now = utc_now_iso()
        with self._db.connect() as conn:
            for item in parsed_entries:
                conn.execute(
                    """
                    INSERT INTO svd_b7_archive_entries
                    (entry_id, job_id, tenant_id, member_path, compressed_bytes,
                     uncompressed_bytes, sha256_hex, taxonomy_tag, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"ae_{secrets.token_hex(8)}",
                        job_id,
                        tenant_id,
                        item["member_path"],
                        item["compressed_bytes"],
                        item["uncompressed_bytes"],
                        item["sha256_hex"],
                        item["taxonomy_tag"],
                        now,
                    ),
                )
            conn.execute(
                """
                UPDATE svd_b7_archive_jobs
                SET indexed_count = indexed_count + ?, updated_at = ?
                WHERE tenant_id = ? AND job_id = ?
                """,
                (len(parsed_entries), now, tenant_id, job_id),
            )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F71",
            resource_id=job_id,
            operation="extract_and_index",
            units=float(total_uncompressed),
            unit_kind="bytes",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f71.archive.indexed",
            source="/supervideodownloader/r13-f71",
            subject=job_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "job_id": job_id,
                "entries_indexed": len(parsed_entries),
                "total_uncompressed_bytes": total_uncompressed,
            },
        )
        return {
            "job_id": job_id,
            "entries_indexed": len(parsed_entries),
            "total_uncompressed_bytes": total_uncompressed,
            "entries": parsed_entries,
            "indexed_at": now,
        }

    def list_entries(self, *, tenant_id: str, job_id: str) -> list[dict[str, Any]]:
        self.get_job(tenant_id=tenant_id, job_id=job_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_archive_entries
                WHERE tenant_id = ? AND job_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, job_id),
            ).fetchall()
        return [
            {
                "entry_id": r["entry_id"],
                "member_path": r["member_path"],
                "compressed_bytes": int(r["compressed_bytes"]),
                "uncompressed_bytes": int(r["uncompressed_bytes"]),
                "sha256_hex": r["sha256_hex"],
                "taxonomy_tag": r["taxonomy_tag"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
