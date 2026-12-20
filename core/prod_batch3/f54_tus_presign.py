"""R13-F54: Resumable TUS v2 & S3 Presign API service."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F54"
EVENT_TYPE = "com.aether.r13.resumable_tus_v2_s3_presign_api.v1"
TUS_RESUMABLE_VERSION = "1.0.0"

_ALLOWED_PRESIGN_METHODS = frozenset({"GET", "PUT", "PATCH"})
_MIN_PRESIGN_TTL_SECONDS = 30
_MAX_PRESIGN_TTL_SECONDS = 86400
_HASH_READ_BLOCK_SIZE = 65536


def _validate_non_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise DomainValidationError(f"{field_name} must be non-empty.")
    return cleaned


def _validate_tenant_id(tenant_id: str) -> str:
    cleaned = _validate_non_empty(tenant_id, "tenant_id")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise DomainValidationError(
            "Invalid tenant_id format.",
            code="INVALID_TENANT_ID",
        )
    return cleaned


def _validate_object_key(object_key: str) -> str:
    cleaned = object_key.strip()
    if (
        not cleaned
        or cleaned.startswith(("/", "\\"))
        or ".." in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
    ):
        raise DomainValidationError(
            "Invalid object_key: path traversal or leading slash is forbidden.",
            code="INVALID_OBJECT_KEY",
        )
    return cleaned


def _validate_presign_ttl(ttl_seconds: int) -> int:
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not (_MIN_PRESIGN_TTL_SECONDS <= ttl_seconds <= _MAX_PRESIGN_TTL_SECONDS)
    ):
        raise DomainValidationError(
            f"presign_ttl_seconds must be between {_MIN_PRESIGN_TTL_SECONDS} "
            f"and {_MAX_PRESIGN_TTL_SECONDS}.",
            code="INVALID_PRESIGN_TTL",
        )
    return ttl_seconds


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(_HASH_READ_BLOCK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


class TusPresignUploadService:
    """Resumable TUS v2 chunked upload & HMAC-signed S3 presign service."""

    def __init__(
        self,
        db: Batch3SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _staging_path(self, tenant_id: str, upload_id: str) -> Path:
        return self.db.storage_root / "tus" / tenant_id / f"{upload_id}.bin"

    @staticmethod
    def _row_to_upload(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "upload_id": str(row["upload_id"]),
            "tenant_id": str(row["tenant_id"]),
            "object_key": str(row["object_key"]),
            "upload_length": int(row["upload_length"]),
            "upload_offset": int(row["upload_offset"]),
            "tus_version": str(row["tus_version"]),
            "presign_ttl_seconds": int(row["presign_ttl_seconds"]),
            "final_sha256_hex": (
                str(row["final_sha256_hex"])
                if row["final_sha256_hex"] is not None
                else None
            ),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_chunk(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "chunk_id": str(row["chunk_id"]),
            "upload_id": str(row["upload_id"]),
            "tenant_id": str(row["tenant_id"]),
            "byte_offset": int(row["byte_offset"]),
            "byte_length": int(row["byte_length"]),
            "chunk_sha256_hex": str(row["chunk_sha256_hex"]),
            "created_at": str(row["created_at"]),
        }

    def create_upload(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        object_key: str,
        upload_length: int,
        presign_ttl_seconds: int = 900,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        self.limiter.consume(cleaned_tenant)

        cleaned_key = _validate_object_key(object_key)
        if (
            isinstance(upload_length, bool)
            or not isinstance(upload_length, int)
            or upload_length <= 0
        ):
            raise DomainValidationError(
                "upload_length must be a positive integer.",
                code="INVALID_UPLOAD_LENGTH",
            )
        valid_ttl = _validate_presign_ttl(presign_ttl_seconds)

        request_payload = {
            "action": "create_upload",
            "object_key": cleaned_key,
            "upload_length": upload_length,
            "presign_ttl_seconds": valid_ttl,
        }
        hit = self.db.check_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        upload_id = f"tus_{secrets.token_hex(8)}"
        staging_path = self._staging_path(cleaned_tenant, upload_id)
        staging_path.parent.mkdir(parents=True, exist_ok=True)
        staging_path.write_bytes(b"")

        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO svd_b3_tus_uploads (
                upload_id, tenant_id, object_key, upload_length, upload_offset,
                tus_version, presign_ttl_seconds, final_sha256_hex, status,
                version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 0, ?, ?, NULL, 'in_progress', 1, 0, ?, ?)
            """,
            (
                upload_id,
                cleaned_tenant,
                cleaned_key,
                upload_length,
                TUS_RESUMABLE_VERSION,
                valid_ttl,
                now,
                now,
            ),
        )
        self.db.conn.commit()

        self.db.append_usage_ledger(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            resource_id=upload_id,
            actor_id=cleaned_actor,
            bytes_transferred=0,
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=upload_id,
            data={
                "action": "upload_created",
                "upload_id": upload_id,
                "actor_id": cleaned_actor,
                "object_key": cleaned_key,
                "upload_length": upload_length,
                "tus_version": TUS_RESUMABLE_VERSION,
                "presign_ttl_seconds": valid_ttl,
            },
        )

        record = self.get_upload(cleaned_tenant, upload_id)
        self.db.save_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_uploads(self, tenant_id: str) -> list[dict[str, Any]]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        rows = self.db.conn.execute(
            """
            SELECT upload_id, tenant_id, object_key, upload_length, upload_offset,
                   tus_version, presign_ttl_seconds, final_sha256_hex, status,
                   version, created_at, updated_at
            FROM svd_b3_tus_uploads
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC, upload_id DESC
            """,
            (cleaned_tenant,),
        ).fetchall()
        return [self._row_to_upload(r) for r in rows]

    def get_upload(self, tenant_id: str, upload_id: str) -> dict[str, Any]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        cleaned_upload_id = _validate_non_empty(upload_id, "upload_id")
        row = self.db.conn.execute(
            """
            SELECT upload_id, tenant_id, object_key, upload_length, upload_offset,
                   tus_version, presign_ttl_seconds, final_sha256_hex, status,
                   version, created_at, updated_at
            FROM svd_b3_tus_uploads
            WHERE tenant_id = ? AND upload_id = ? AND deleted = 0
            """,
            (cleaned_tenant, cleaned_upload_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"TUS upload '{cleaned_upload_id}' not found for tenant '{cleaned_tenant}'."
            )
        return self._row_to_upload(row)

    def get_assembled_file_path(self, tenant_id: str, upload_id: str) -> Path:
        record = self.get_upload(tenant_id, upload_id)
        return self._staging_path(record["tenant_id"], record["upload_id"])

    def append_chunk(
        self,
        tenant_id: str,
        actor_id: str,
        upload_id: str,
        *,
        upload_offset: int,
        chunk_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        self.limiter.consume(cleaned_tenant)

        current = self.get_upload(cleaned_tenant, upload_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for upload '{current['upload_id']}'.",
                current_version=current["version"],
            )
        if current["status"] == "completed":
            raise DomainValidationError(
                f"Upload '{current['upload_id']}' is already completed.",
                code="TUS_UPLOAD_COMPLETED",
            )
        if not isinstance(chunk_bytes, (bytes, bytearray)) or len(chunk_bytes) == 0:
            raise DomainValidationError(
                "chunk_bytes must be non-empty bytes.",
                code="TUS_EMPTY_CHUNK",
            )
        if (
            isinstance(upload_offset, bool)
            or not isinstance(upload_offset, int)
            or upload_offset != current["upload_offset"]
        ):
            raise DomainValidationError(
                "Upload-Offset mismatch.",
                code="TUS_OFFSET_MISMATCH",
            )

        raw_chunk = bytes(chunk_bytes)
        new_offset = upload_offset + len(raw_chunk)
        if new_offset > current["upload_length"]:
            raise DomainValidationError(
                "Chunk exceeds declared upload_length.",
                code="TUS_LENGTH_EXCEEDED",
            )

        staging_path = self._staging_path(cleaned_tenant, current["upload_id"])
        staging_path.parent.mkdir(parents=True, exist_ok=True)
        mode = "r+b" if staging_path.exists() else "w+b"
        with staging_path.open(mode) as fh:
            fh.seek(upload_offset)
            fh.write(raw_chunk)
            fh.flush()
            os.fsync(fh.fileno())

        chunk_id = f"chk_{secrets.token_hex(8)}"
        chunk_digest = sha256_hex(raw_chunk)
        now = utc_now_iso()

        if new_offset == current["upload_length"]:
            final_sha256_hex: str | None = _sha256_file(staging_path)
            new_status = "completed"
        else:
            final_sha256_hex = current["final_sha256_hex"]
            new_status = "in_progress"

        self.db.conn.execute(
            """
            INSERT INTO svd_b3_tus_chunks (
                chunk_id, upload_id, tenant_id, byte_offset, byte_length,
                chunk_sha256_hex, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                chunk_id,
                current["upload_id"],
                cleaned_tenant,
                upload_offset,
                len(raw_chunk),
                chunk_digest,
                now,
            ),
        )
        cur = self.db.conn.execute(
            """
            UPDATE svd_b3_tus_uploads
            SET upload_offset = ?, final_sha256_hex = ?, status = ?,
                version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND upload_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_offset,
                final_sha256_hex,
                new_status,
                now,
                cleaned_tenant,
                current["upload_id"],
                expected_version,
            ),
        )
        if cur.rowcount != 1:
            self.db.conn.rollback()
            raise OptimisticLockError(
                f"Concurrent modification detected for upload '{current['upload_id']}'.",
                current_version=current["version"],
            )
        self.db.conn.commit()

        self.db.append_usage_ledger(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            resource_id=current["upload_id"],
            actor_id=cleaned_actor,
            bytes_transferred=len(raw_chunk),
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=current["upload_id"],
            data={
                "action": (
                    "upload_completed"
                    if new_status == "completed"
                    else "chunk_appended"
                ),
                "upload_id": current["upload_id"],
                "chunk_id": chunk_id,
                "actor_id": cleaned_actor,
                "byte_offset": upload_offset,
                "byte_length": len(raw_chunk),
                "upload_offset": new_offset,
                "status": new_status,
                "final_sha256_hex": final_sha256_hex,
            },
        )

        updated = self.get_upload(cleaned_tenant, current["upload_id"])
        updated["chunk"] = {
            "chunk_id": chunk_id,
            "upload_id": current["upload_id"],
            "tenant_id": cleaned_tenant,
            "byte_offset": upload_offset,
            "byte_length": len(raw_chunk),
            "chunk_sha256_hex": chunk_digest,
            "created_at": now,
        }
        return updated

    def list_chunks(self, tenant_id: str, upload_id: str) -> list[dict[str, Any]]:
        record = self.get_upload(tenant_id, upload_id)
        rows = self.db.conn.execute(
            """
            SELECT chunk_id, upload_id, tenant_id, byte_offset, byte_length,
                   chunk_sha256_hex, created_at
            FROM svd_b3_tus_chunks
            WHERE tenant_id = ? AND upload_id = ?
            ORDER BY byte_offset ASC, created_at ASC
            """,
            (record["tenant_id"], record["upload_id"]),
        ).fetchall()
        return [self._row_to_chunk(r) for r in rows]

    def generate_presigned_url(
        self,
        tenant_id: str,
        actor_id: str,
        upload_id: str,
        *,
        method: str = "PUT",
        ttl_seconds: int | None = None,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        _validate_non_empty(actor_id, "actor_id")
        self.limiter.consume(cleaned_tenant)

        upload = self.get_upload(cleaned_tenant, upload_id)
        norm_method = method.strip().upper()
        if norm_method not in _ALLOWED_PRESIGN_METHODS:
            raise DomainValidationError(
                f"Unsupported presign method '{method}'.",
                code="PRESIGN_INVALID_METHOD",
            )

        effective_ttl = _validate_presign_ttl(
            upload["presign_ttl_seconds"] if ttl_seconds is None else ttl_seconds
        )
        base_epoch = int(time.time()) if now_epoch is None else int(now_epoch)
        expires_epoch = base_epoch + effective_ttl

        scope = (
            f"{cleaned_tenant}|{upload['upload_id']}|{upload['object_key']}|"
            f"{norm_method}|{expires_epoch}"
        )
        signature_hmac = hmac_sha256_hex(self.db.signing_secret, scope)
        query = urlencode(
            {
                "X-SVD-Expires": str(expires_epoch),
                "X-SVD-Method": norm_method,
                "X-SVD-Signature": signature_hmac,
            }
        )
        encoded_tenant = quote(cleaned_tenant, safe="")
        encoded_key = quote(upload["object_key"], safe="/")
        presigned_url = (
            f"https://storage.aether.internal/tus/{encoded_tenant}/"
            f"{upload['upload_id']}/{encoded_key}?{query}"
        )
        return {
            "upload_id": upload["upload_id"],
            "method": norm_method,
            "expires_epoch": expires_epoch,
            "signature_hmac": signature_hmac,
            "scope": scope,
            "presigned_url": presigned_url,
        }

    def verify_presigned_url(
        self,
        tenant_id: str,
        upload_id: str,
        *,
        method: str,
        expires_epoch: int,
        signature_hmac: str,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        upload = self.get_upload(cleaned_tenant, upload_id)

        norm_method = method.strip().upper()
        if norm_method not in _ALLOWED_PRESIGN_METHODS:
            raise DomainValidationError(
                f"Unsupported presign method '{method}'.",
                code="PRESIGN_INVALID_METHOD",
            )

        current_epoch = int(time.time()) if now_epoch is None else int(now_epoch)
        if current_epoch > int(expires_epoch):
            raise DomainValidationError(
                "Presigned URL has expired.",
                code="PRESIGN_EXPIRED",
            )

        scope = (
            f"{cleaned_tenant}|{upload['upload_id']}|{upload['object_key']}|"
            f"{norm_method}|{int(expires_epoch)}"
        )
        expected_signature = hmac_sha256_hex(self.db.signing_secret, scope)
        if not hmac.compare_digest(expected_signature, signature_hmac):
            raise DomainValidationError(
                "Presigned URL signature mismatch.",
                code="PRESIGN_INVALID_SIGNATURE",
            )

        return {
            "verified": True,
            "upload_id": upload["upload_id"],
            "method": norm_method,
            "expires_epoch": int(expires_epoch),
        }

    def delete_upload(
        self,
        tenant_id: str,
        actor_id: str,
        upload_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        cleaned_tenant = _validate_tenant_id(tenant_id)
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        self.limiter.consume(cleaned_tenant)

        current = self.get_upload(cleaned_tenant, upload_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for upload '{current['upload_id']}'.",
                current_version=current["version"],
            )

        staging_path = self._staging_path(cleaned_tenant, current["upload_id"])
        if staging_path.exists():
            staging_path.unlink()

        now = utc_now_iso()
        self.db.conn.execute(
            "DELETE FROM svd_b3_tus_chunks WHERE tenant_id = ? AND upload_id = ?",
            (cleaned_tenant, current["upload_id"]),
        )
        cur = self.db.conn.execute(
            """
            UPDATE svd_b3_tus_uploads
            SET deleted = 1, status = 'deleted', version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND upload_id = ? AND version = ? AND deleted = 0
            """,
            (now, cleaned_tenant, current["upload_id"], expected_version),
        )
        if cur.rowcount != 1:
            self.db.conn.rollback()
            raise OptimisticLockError(
                f"Concurrent modification detected for upload '{current['upload_id']}'.",
                current_version=current["version"],
            )
        self.db.conn.commit()

        self.db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=current["upload_id"],
            data={
                "action": "upload_deleted",
                "upload_id": current["upload_id"],
                "actor_id": cleaned_actor,
                "object_key": current["object_key"],
            },
        )
        return {"deleted": True, "upload_id": current["upload_id"]}
