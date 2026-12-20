"""R13-F39: Standalone Desktop Application build registry service (Batch 16)."""

from __future__ import annotations

import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
    verify_hmac_sha256,
)

FEATURE_CODE = "R13-F39"
CLOUDEVENT_TYPE = "com.aether.r13.standalone_desktop_application.v1"

ALLOWED_TARGET_OS = frozenset({"linux", "macos", "windows"})
ALLOWED_ARCH = frozenset({"x64", "arm64"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _build_signing_message(
    *,
    tenant_id: str,
    target_os: str,
    arch: str,
    version_tag: str,
    binary_sha256: str,
    auto_update_url: str,
) -> str:
    return (
        f"{FEATURE_CODE}|{tenant_id}|{target_os}|{arch}|"
        f"{version_tag}|{binary_sha256}|{auto_update_url}"
    )


def _row_to_build(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "build_id": row["build_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "target_os": row["target_os"],
        "arch": row["arch"],
        "version_tag": row["version_tag"],
        "binary_sha256": row["binary_sha256"],
        "signature_hmac": row["signature_hmac"],
        "auto_update_url": row["auto_update_url"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


class StandaloneDesktopAppService:
    """Manage signed standalone desktop application builds (R13-F39)."""

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    def list_builds(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_desktop_builds_f39
                WHERE tenant_id = ?
                ORDER BY created_at DESC, build_id DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_build(row) for row in rows]

    def get_build(self, tenant_id: str, build_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_desktop_builds_f39
                WHERE tenant_id = ? AND build_id = ?
                """,
                (tenant_id, build_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Desktop build '{build_id}' not found for tenant '{tenant_id}'."
            )
        return _row_to_build(row)

    def register_build(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        target_os: str,
        arch: str,
        version_tag: str,
        binary_sha256: str,
        auto_update_url: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)

        norm_os = target_os.strip().lower()
        if norm_os not in ALLOWED_TARGET_OS:
            raise DomainValidationError(
                f"target_os must be one of {sorted(ALLOWED_TARGET_OS)}.",
                code="INVALID_TARGET_OS",
            )

        norm_arch = arch.strip().lower()
        if norm_arch not in ALLOWED_ARCH:
            raise DomainValidationError(
                f"arch must be one of {sorted(ALLOWED_ARCH)}.",
                code="INVALID_ARCH",
            )

        norm_version_tag = version_tag.strip()
        if not norm_version_tag:
            raise DomainValidationError(
                "version_tag must be a non-empty string.",
                code="INVALID_VERSION_TAG",
            )

        norm_sha256 = binary_sha256.strip().lower()
        if not _SHA256_HEX_RE.match(norm_sha256):
            raise DomainValidationError(
                "binary_sha256 must be a 64-character hexadecimal string.",
                code="INVALID_BINARY_SHA256",
            )

        clean_url = validate_public_https_url(
            auto_update_url, field_name="auto_update_url"
        )

        request_payload = {
            "actor_id": actor_id,
            "target_os": norm_os,
            "arch": norm_arch,
            "version_tag": norm_version_tag,
            "binary_sha256": norm_sha256,
            "auto_update_url": clean_url,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        build_id = f"bld_{secrets.token_hex(12)}"
        now = utc_now_iso()
        signing_message = _build_signing_message(
            tenant_id=tenant_id,
            target_os=norm_os,
            arch=norm_arch,
            version_tag=norm_version_tag,
            binary_sha256=norm_sha256,
            auto_update_url=clean_url,
        )
        signature_hmac = hmac_sha256_hex(self.db.signing_secret, signing_message)

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_desktop_builds_f39 (
                        build_id, tenant_id, actor_id, target_os, arch,
                        version_tag, binary_sha256, signature_hmac,
                        auto_update_url, status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'signed', 1, ?, ?)
                    """,
                    (
                        build_id,
                        tenant_id,
                        actor_id,
                        norm_os,
                        norm_arch,
                        norm_version_tag,
                        norm_sha256,
                        signature_hmac,
                        clean_url,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Desktop build already exists for "
                f"({norm_os}, {norm_arch}, {norm_version_tag}).",
                code="DUPLICATE_BUILD",
            ) from exc

        record = {
            "build_id": build_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "target_os": norm_os,
            "arch": norm_arch,
            "version_tag": norm_version_tag,
            "binary_sha256": norm_sha256,
            "signature_hmac": signature_hmac,
            "auto_update_url": clean_url,
            "status": "signed",
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="register_build",
            resource_id=build_id,
            metadata={
                "target_os": norm_os,
                "arch": norm_arch,
                "version_tag": norm_version_tag,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=build_id,
            data={
                "action": "register_build",
                "build_id": build_id,
                "target_os": norm_os,
                "arch": norm_arch,
                "version_tag": norm_version_tag,
                "binary_sha256": norm_sha256,
                "auto_update_url": clean_url,
                "status": "signed",
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=record,
        )
        return 201, record

    def verify_build(self, tenant_id: str, build_id: str) -> dict[str, Any]:
        build = self.get_build(tenant_id, build_id)
        signing_message = _build_signing_message(
            tenant_id=build["tenant_id"],
            target_os=build["target_os"],
            arch=build["arch"],
            version_tag=build["version_tag"],
            binary_sha256=build["binary_sha256"],
            auto_update_url=build["auto_update_url"],
        )
        valid = verify_hmac_sha256(
            self.db.signing_secret,
            signing_message,
            build["signature_hmac"],
        )
        return {
            "build_id": build["build_id"],
            "tenant_id": build["tenant_id"],
            "target_os": build["target_os"],
            "arch": build["arch"],
            "version_tag": build["version_tag"],
            "binary_sha256": build["binary_sha256"],
            "signature_hmac": build["signature_hmac"],
            "signature_valid": valid,
            "verified": valid,
            "verified_at": utc_now_iso(),
        }

    def delete_build(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        build_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version, target_os, arch, version_tag
                FROM supervideodownloader_desktop_builds_f39
                WHERE tenant_id = ? AND build_id = ?
                """,
                (tenant_id, build_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Desktop build '{build_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for desktop build '{build_id}': "
                    f"expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_desktop_builds_f39
                WHERE tenant_id = ? AND build_id = ? AND version = ?
                """,
                (tenant_id, build_id, expected_version),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_desktop_builds_f39
                    WHERE tenant_id = ? AND build_id = ?
                    """,
                    (tenant_id, build_id),
                ).fetchone()
                if refreshed is None:
                    raise ResourceNotFoundError(
                        f"Desktop build '{build_id}' not found for tenant '{tenant_id}'."
                    )
                raise OptimisticLockError(
                    f"Concurrent modification detected for desktop build '{build_id}'.",
                    current_version=int(refreshed["version"]),
                )

        deleted_at = utc_now_iso()
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_build",
            resource_id=build_id,
            metadata={
                "target_os": row["target_os"],
                "arch": row["arch"],
                "version_tag": row["version_tag"],
                "deleted_version": expected_version,
            },
        )
        return {
            "build_id": build_id,
            "tenant_id": tenant_id,
            "deleted": True,
            "deleted_version": expected_version,
            "deleted_at": deleted_at,
        }
