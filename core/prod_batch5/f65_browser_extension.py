"""R13-F65: Browser Extension (Chrome/Firefox/Edge) Native Messaging service."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import sqlite3
import struct
import time
from typing import Any
from urllib.parse import urlparse

from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

SUPPORTED_BROWSERS = {"chrome", "firefox", "edge"}

BLOCKED_DRM_PATTERNS = (
    "widevine",
    "fairplay",
    "playready",
    "drm",
    "eme",
    "clearkey",
    "license-server",
    "decrypt-key",
)

BLOCKED_UNSAFE_MIMES = {
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-sh",
    "text/javascript",
    "application/javascript",
    "application/x-executable",
}

DEFAULT_ALLOWED_MIMES = [
    "video/mp4",
    "video/webm",
    "application/octet-stream",
    "application/x-tar",
    "application/zip",
    "application/pdf",
]

ALLOWED_EXTENSION_ORIGINS = (
    "chrome-extension://",
    "moz-extension://",
    "extension://",
)

ALLOWED_PROFILE_STATUSES = {"active", "paused", "disabled"}

_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _normalize_domains(allowed_domains: list[str]) -> list[str]:
    if not isinstance(allowed_domains, list) or not allowed_domains:
        raise DomainValidationError(
            "allowed_domains must be a non-empty list of public domains."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in allowed_domains:
        if not isinstance(raw, str):
            raise DomainValidationError("Each domain must be a string.")
        domain = raw.strip().lower()
        if not domain:
            raise DomainValidationError("Domain entries must not be empty.")
        if "*" in domain:
            raise DomainValidationError(f"Wildcard domain '{raw}' is not permitted.")
        if "://" in domain or any(ch in domain for ch in "/\\?#: \t\r\n"):
            raise DomainValidationError(
                f"Domain '{raw}' must not include a scheme, path, port, or spaces."
            )
        if domain == "localhost" or domain.endswith(
            (".localhost", ".local", ".internal")
        ):
            raise DomainValidationError(
                f"Local or internal domain '{raw}' is not permitted."
            )
        try:
            ipaddress.ip_address(domain)
            raise DomainValidationError(
                f"IP address '{raw}' is not permitted in allowed_domains."
            )
        except ValueError:
            pass
        if not _DOMAIN_LABEL_RE.match(domain):
            raise DomainValidationError(f"Invalid public domain '{raw}'.")
        if domain not in seen:
            seen.add(domain)
            normalized.append(domain)
    return normalized


def _normalize_mimes(allowed_mimes: list[str] | None) -> list[str]:
    source = DEFAULT_ALLOWED_MIMES if allowed_mimes is None else allowed_mimes
    if not isinstance(source, list) or not source:
        raise DomainValidationError("allowed_mimes must be a non-empty list.")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in source:
        if not isinstance(raw, str):
            raise DomainValidationError("Each MIME type must be a string.")
        mime = raw.strip().lower().split(";", 1)[0].strip()
        if not mime or "/" not in mime:
            raise DomainValidationError(f"Invalid MIME type '{raw}'.")
        if mime in BLOCKED_UNSAFE_MIMES:
            raise DomainValidationError(
                f"Unsafe MIME type '{mime}' is blocked.",
                code="UNSAFE_MIME_BLOCKED",
            )
        if mime not in seen:
            seen.add(mime)
            normalized.append(mime)
    return normalized


def _validate_extension_origin(extension_origin: str) -> str:
    if not isinstance(extension_origin, str) or not extension_origin.strip():
        raise DomainValidationError(
            "extension_origin must be a non-empty string.",
            code="INVALID_EXTENSION_ORIGIN",
        )
    origin = extension_origin.strip()
    lower = origin.lower()
    matched_prefix = next(
        (prefix for prefix in ALLOWED_EXTENSION_ORIGINS if lower.startswith(prefix)),
        None,
    )
    if matched_prefix is None:
        raise DomainValidationError(
            "extension_origin must use chrome-extension://, "
            "moz-extension://, or extension://.",
            code="INVALID_EXTENSION_ORIGIN",
        )
    ext_id = origin[len(matched_prefix) :].strip("/")
    if not ext_id or any(ch in ext_id for ch in " \t\r\n?#\\"):
        raise DomainValidationError(
            "extension_origin must include a valid extension identifier.",
            code="INVALID_EXTENSION_ORIGIN",
        )
    return origin


def _check_drm_guard(*, source_url: str, filename: str, mime_type: str) -> None:
    haystacks = (source_url.lower(), filename.lower(), mime_type.lower())
    for pattern in BLOCKED_DRM_PATTERNS:
        if any(pattern in text for text in haystacks):
            raise DomainValidationError(
                "DRM/anti-circumvention hooks are strictly prohibited.",
                code="DRM_HOOK_BLOCKED",
            )


def _row_to_profile(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "profile_id": row["profile_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "browser_kind": row["browser_kind"],
        "manifest_version": int(row["manifest_version"]),
        "allowed_domains": json.loads(row["allowed_domains_json"]),
        "allowed_mimes": json.loads(row["allowed_mimes_json"]),
        "max_handoff_ms": int(row["max_handoff_ms"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_handoff(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "handoff_id": row["handoff_id"],
        "profile_id": row["profile_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "source_url": row["source_url"],
        "domain": row["domain"],
        "mime_type": row["mime_type"],
        "filename": row["filename"],
        "file_size_bytes": int(row["file_size_bytes"]),
        "safe_mime_verdict": row["safe_mime_verdict"],
        "native_frame_sha256": row["native_frame_sha256"],
        "handoff_ms": float(row["handoff_ms"]),
        "status": row["status"],
        "created_at": row["created_at"],
    }


class BrowserExtensionService:
    """Manage Manifest V3 browser extension profiles and native messaging handoffs."""

    def __init__(self, db: Batch5SqliteDatabase) -> None:
        self._db = db

    def _fetch_active_profile_row(
        self, *, tenant_id: str, profile_id: str
    ) -> sqlite3.Row:
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b5_extension_profiles
                WHERE profile_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (profile_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Extension profile '{profile_id}' was not found."
            )
        return row

    def create_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        browser_kind: str,
        allowed_domains: list[str],
        allowed_mimes: list[str] | None = None,
        max_handoff_ms: int = 50,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        if not isinstance(name, str) or not name.strip():
            raise DomainValidationError("Profile name must be a non-empty string.")
        clean_name = name.strip()
        clean_browser = browser_kind.strip().lower()
        if clean_browser not in SUPPORTED_BROWSERS:
            raise DomainValidationError(
                f"Unsupported browser_kind '{browser_kind}'. "
                f"Expected one of {sorted(SUPPORTED_BROWSERS)}."
            )
        domains = _normalize_domains(allowed_domains)
        mimes = _normalize_mimes(allowed_mimes)
        if not isinstance(max_handoff_ms, int) or max_handoff_ms <= 0:
            raise DomainValidationError("max_handoff_ms must be a positive integer.")

        request_payload = {
            "name": clean_name,
            "browser_kind": clean_browser,
            "allowed_domains": domains,
            "allowed_mimes": mimes,
            "max_handoff_ms": max_handoff_ms,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f65.create_profile",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        profile_id = f"extp_{secrets.token_hex(12)}"
        pairing_token = f"ext_{secrets.token_urlsafe(24)}"
        pairing_token_hash = sha256_hex(pairing_token.encode("utf-8"))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_extension_profiles
                (profile_id, tenant_id, owner_actor_id, name, browser_kind,
                 manifest_version, allowed_domains_json, allowed_mimes_json,
                 max_handoff_ms, pairing_token_hash, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, 3, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    profile_id,
                    tenant_id,
                    actor_id,
                    clean_name,
                    clean_browser,
                    canonical_json(domains),
                    canonical_json(mimes),
                    max_handoff_ms,
                    pairing_token_hash,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b5_extension_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()

        assert row is not None
        profile = _row_to_profile(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F65",
            resource_id=profile_id,
            operation="profile.create",
            units=1.0,
            unit_kind="ops",
            metadata={"browser_kind": clean_browser, "manifest_version": 3},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f65.profile.created",
            source="svd.r13_f65.browser_extension",
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "profile_id": profile_id,
                "name": clean_name,
                "browser_kind": clean_browser,
                "manifest_version": 3,
                "allowed_domains": domains,
                "max_handoff_ms": max_handoff_ms,
            },
        )
        response = {**profile, "pairing_token": pairing_token}
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f65.create_profile",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=response,
        )
        return 201, response

    def list_profiles(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_extension_profiles
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_profile(row) for row in rows]

    def get_profile(self, *, tenant_id: str, profile_id: str) -> dict[str, Any]:
        row = self._fetch_active_profile_row(tenant_id=tenant_id, profile_id=profile_id)
        return _row_to_profile(row)

    def update_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        expected_version: int,
        name: str | None = None,
        allowed_domains: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self._fetch_active_profile_row(
            tenant_id=tenant_id, profile_id=profile_id
        )
        current_version = int(current["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, found {current_version}.",
                current_version=current_version,
            )

        new_name = current["name"]
        if name is not None:
            if not isinstance(name, str) or not name.strip():
                raise DomainValidationError("Profile name must be a non-empty string.")
            new_name = name.strip()

        new_domains_json = current["allowed_domains_json"]
        if allowed_domains is not None:
            new_domains_json = canonical_json(_normalize_domains(allowed_domains))

        new_status = current["status"]
        if status is not None:
            clean_status = status.strip().lower()
            if clean_status not in ALLOWED_PROFILE_STATUSES:
                raise DomainValidationError(
                    f"Invalid status '{status}'. "
                    f"Expected one of {sorted(ALLOWED_PROFILE_STATUSES)}."
                )
            new_status = clean_status

        now = utc_now_iso()
        with self._db.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE svd_b5_extension_profiles
                SET name = ?, allowed_domains_json = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE profile_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_domains_json,
                    new_status,
                    now,
                    profile_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = self._fetch_active_profile_row(
                    tenant_id=tenant_id, profile_id=profile_id
                )
                raise OptimisticLockError(
                    f"Concurrent update detected for profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )
            updated_row = conn.execute(
                "SELECT * FROM svd_b5_extension_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()

        assert updated_row is not None
        updated = _row_to_profile(updated_row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F65",
            resource_id=profile_id,
            operation="profile.update",
            units=1.0,
            unit_kind="ops",
            metadata={"version": updated["version"], "status": updated["status"]},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f65.profile.updated",
            source="svd.r13_f65.browser_extension",
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "profile_id": profile_id,
                "name": updated["name"],
                "allowed_domains": updated["allowed_domains"],
                "status": updated["status"],
                "version": updated["version"],
            },
        )
        return updated

    def delete_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self._fetch_active_profile_row(
            tenant_id=tenant_id, profile_id=profile_id
        )
        current_version = int(current["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, found {current_version}.",
                current_version=current_version,
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            del_cursor = conn.execute(
                """
                DELETE FROM svd_b5_extension_handoffs
                WHERE profile_id = ? AND tenant_id = ?
                """,
                (profile_id, tenant_id),
            )
            upd_cursor = conn.execute(
                """
                UPDATE svd_b5_extension_profiles
                SET status = 'deleted', deleted_at = ?, updated_at = ?,
                    version = version + 1
                WHERE profile_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (now, now, profile_id, tenant_id, expected_version),
            )
            if upd_cursor.rowcount == 0:
                latest = self._fetch_active_profile_row(
                    tenant_id=tenant_id, profile_id=profile_id
                )
                raise OptimisticLockError(
                    f"Concurrent update detected for profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )

        deleted_handoffs = del_cursor.rowcount
        new_version = expected_version + 1
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F65",
            resource_id=profile_id,
            operation="profile.delete",
            units=1.0,
            unit_kind="ops",
            metadata={"deleted_handoffs": deleted_handoffs},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f65.profile.deleted",
            source="svd.r13_f65.browser_extension",
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "profile_id": profile_id,
                "deleted_handoffs": deleted_handoffs,
                "version": new_version,
                "deleted_at": now,
            },
        )
        return {
            "profile_id": profile_id,
            "deleted": True,
            "deleted_handoffs": deleted_handoffs,
            "version": new_version,
            "deleted_at": now,
        }

    def dispatch_handoff(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        source_url: str,
        mime_type: str,
        filename: str,
        file_size_bytes: int,
        extension_origin: str,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        self._db.rate_limiter.consume(tenant_id)
        profile = self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        if profile["status"] != "active":
            raise DomainValidationError(
                f"Extension profile '{profile_id}' is not active.",
                code="PROFILE_INACTIVE",
            )

        validated_url = validate_public_https_url(source_url)
        clean_origin = _validate_extension_origin(extension_origin)

        if not isinstance(filename, str) or not filename.strip():
            raise DomainValidationError("filename must be a non-empty string.")
        clean_filename = filename.strip()

        if not isinstance(file_size_bytes, int) or file_size_bytes < 0:
            raise DomainValidationError("file_size_bytes must be a non-negative int.")

        if not isinstance(mime_type, str) or not mime_type.strip():
            raise DomainValidationError("mime_type must be a non-empty string.")
        normalized_mime = mime_type.strip().lower().split(";", 1)[0].strip()

        # Strict DMCA §1201 / anti-DRM guard across URL, filename, and MIME.
        _check_drm_guard(
            source_url=validated_url,
            filename=clean_filename,
            mime_type=normalized_mime,
        )

        # Strict domain allowlist (exact match or subdomain).
        hostname = (urlparse(validated_url).hostname or "").lower()
        allowed_domains: list[str] = profile["allowed_domains"]
        if not any(
            hostname == allowed or hostname.endswith(f".{allowed}")
            for allowed in allowed_domains
        ):
            raise DomainValidationError(
                f"Domain '{hostname}' is not in profile allowed_domains.",
                code="DOMAIN_NOT_ALLOWED",
            )

        # R38 safe-MIME classifier.
        if normalized_mime in BLOCKED_UNSAFE_MIMES:
            raise DomainValidationError(
                f"MIME type '{normalized_mime}' is blocked as unsafe.",
                code="UNSAFE_MIME_BLOCKED",
            )
        if normalized_mime not in profile["allowed_mimes"]:
            raise DomainValidationError(
                f"MIME type '{normalized_mime}' is not allowed for this profile.",
                code="MIME_NOT_ALLOWED",
            )

        handoff_id = f"exth_{secrets.token_hex(12)}"
        frame_payload = {
            "handoff_id": handoff_id,
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "source_url": validated_url,
            "domain": hostname,
            "mime_type": normalized_mime,
            "filename": clean_filename,
            "file_size_bytes": file_size_bytes,
            "extension_origin": clean_origin,
            "manifest_version": profile["manifest_version"],
            "safe_mime_verdict": "allowed",
        }
        frame_json_bytes = canonical_json(frame_payload).encode("utf-8")
        frame_bytes = struct.pack("<I", len(frame_json_bytes)) + frame_json_bytes
        native_frame_sha256 = sha256_hex(frame_bytes)
        handoff_ms = round((time.perf_counter() - started) * 1000.0, 3)
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_extension_handoffs
                (handoff_id, profile_id, tenant_id, actor_id, source_url, domain,
                 mime_type, filename, file_size_bytes, safe_mime_verdict,
                 native_frame_sha256, handoff_ms, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'allowed', ?, ?, 'dispatched', ?)
                """,
                (
                    handoff_id,
                    profile_id,
                    tenant_id,
                    actor_id,
                    validated_url,
                    hostname,
                    normalized_mime,
                    clean_filename,
                    file_size_bytes,
                    native_frame_sha256,
                    handoff_ms,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b5_extension_handoffs WHERE handoff_id = ?",
                (handoff_id,),
            ).fetchone()

        assert row is not None
        handoff = _row_to_handoff(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F65",
            resource_id=handoff_id,
            operation="handoff.dispatch",
            units=float(file_size_bytes),
            unit_kind="bytes",
            metadata={
                "profile_id": profile_id,
                "domain": hostname,
                "mime_type": normalized_mime,
                "handoff_ms": handoff_ms,
            },
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f65.handoff.dispatched",
            source="svd.r13_f65.browser_extension",
            subject=handoff_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "handoff_id": handoff_id,
                "profile_id": profile_id,
                "domain": hostname,
                "mime_type": normalized_mime,
                "filename": clean_filename,
                "file_size_bytes": file_size_bytes,
                "native_frame_sha256": native_frame_sha256,
                "handoff_ms": handoff_ms,
            },
        )
        return handoff

    def list_handoffs(self, *, tenant_id: str, profile_id: str) -> list[dict[str, Any]]:
        self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_extension_handoffs
                WHERE profile_id = ? AND tenant_id = ?
                ORDER BY created_at DESC
                """,
                (profile_id, tenant_id),
            ).fetchall()
        return [_row_to_handoff(row) for row in rows]
