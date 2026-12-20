"""R13-F38: Standalone Web Application profile service backed by SQLite."""

from __future__ import annotations

import json
import secrets
import sqlite3
from typing import Any

from .repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_CODE = "R13-F38"
CLOUDEVENT_TYPE = "com.aether.r13.standalone_web_application.v1"
TABLE_NAME = "supervideodownloader_web_app_profiles_f38"

ALLOWED_THEME_MODES = frozenset({"dark", "light", "system"})
STRICT_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' https: data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "upgrade-insecure-requests"
)


def _row_to_profile(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "profile_id": row["profile_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "app_name": row["app_name"],
        "base_url": row["base_url"],
        "theme_mode": row["theme_mode"],
        "csp_policy_sha256": row["csp_policy_sha256"],
        "enabled_modules": json.loads(row["enabled_modules_json"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _validate_theme_mode(theme_mode: str) -> str:
    cleaned = theme_mode.strip().lower()
    if cleaned not in ALLOWED_THEME_MODES:
        allowed = ", ".join(sorted(ALLOWED_THEME_MODES))
        raise DomainValidationError(
            f"theme_mode must be one of: {allowed}.",
            code="INVALID_THEME_MODE",
        )
    return cleaned


def _normalize_modules(enabled_modules: list[str] | None) -> list[str]:
    if enabled_modules is None:
        return []
    return [module.strip() for module in enabled_modules if module.strip()]


class StandaloneWebAppService:
    """Tenant-scoped CRUD service for R13-F38 Standalone Web Application profiles."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    def list_profiles(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all web app profiles for a tenant."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, profile_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_profile(row) for row in rows]

    def get_profile(self, tenant_id: str, profile_id: str) -> dict[str, Any]:
        """Fetch a single tenant-scoped web app profile by ID."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND profile_id = ?
                """,
                (tenant_id, profile_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Web app profile '{profile_id}' not found for tenant '{tenant_id}'."
            )
        return _row_to_profile(row)

    def create_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        app_name: str,
        base_url: str,
        theme_mode: str = "dark",
        enabled_modules: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a standalone web app profile with SSRF guard, CSP hash, ledger, and CloudEvent."""
        self.db.enforce_guards(tenant_id)
        cleaned_app_name = app_name.strip()
        if not cleaned_app_name:
            raise DomainValidationError(
                "app_name must not be empty.",
                code="INVALID_APP_NAME",
            )
        validated_url = validate_public_https_url(base_url, field_name="base_url")
        validated_theme = _validate_theme_mode(theme_mode)
        modules = _normalize_modules(enabled_modules)

        request_payload = {
            "app_name": cleaned_app_name,
            "base_url": validated_url,
            "theme_mode": validated_theme,
            "enabled_modules": modules,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        profile_id = f"wap_{secrets.token_hex(12)}"
        now = utc_now_iso()
        csp_policy_sha256 = sha256_hex(STRICT_CSP_POLICY.encode("utf-8"))
        modules_json = canonical_json(modules)

        try:
            with self.db.connect() as conn:
                conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME} (
                        profile_id, tenant_id, actor_id, app_name, base_url,
                        theme_mode, csp_policy_sha256, enabled_modules_json,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        profile_id,
                        tenant_id,
                        actor_id,
                        cleaned_app_name,
                        validated_url,
                        validated_theme,
                        csp_policy_sha256,
                        modules_json,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Web app profile '{cleaned_app_name}' already exists for tenant '{tenant_id}'.",
                code="DUPLICATE_APP_NAME",
            ) from exc

        profile = {
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "app_name": cleaned_app_name,
            "base_url": validated_url,
            "theme_mode": validated_theme,
            "csp_policy_sha256": csp_policy_sha256,
            "enabled_modules": modules,
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_profile",
            resource_id=profile_id,
            units=1.0,
            unit_type="request",
            metadata={
                "app_name": cleaned_app_name,
                "theme_mode": validated_theme,
                "csp_policy_sha256": csp_policy_sha256,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=profile_id,
            data={"action": "created", "profile": profile},
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=profile,
        )
        return 201, profile

    def update_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        expected_version: int,
        theme_mode: str | None = None,
        enabled_modules: list[str] | None = None,
    ) -> dict[str, Any]:
        """Update theme_mode and/or enabled_modules with optimistic concurrency control."""
        self.db.enforce_guards(tenant_id)
        validated_theme = (
            _validate_theme_mode(theme_mode) if theme_mode is not None else None
        )
        modules = (
            _normalize_modules(enabled_modules) if enabled_modules is not None else None
        )

        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND profile_id = ?
                """,
                (tenant_id, profile_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Web app profile '{profile_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version for profile '{profile_id}': expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            next_theme = (
                validated_theme if validated_theme is not None else row["theme_mode"]
            )
            next_modules_json = (
                canonical_json(modules)
                if modules is not None
                else row["enabled_modules_json"]
            )
            now = utc_now_iso()
            cursor = conn.execute(
                f"""
                UPDATE {TABLE_NAME}
                SET theme_mode = ?,
                    enabled_modules_json = ?,
                    actor_id = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND profile_id = ? AND version = ?
                """,
                (
                    next_theme,
                    next_modules_json,
                    actor_id,
                    now,
                    tenant_id,
                    profile_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    f"""
                    SELECT version FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND profile_id = ?
                    """,
                    (tenant_id, profile_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"Web app profile '{profile_id}' not found for tenant '{tenant_id}'."
                    )
                raise OptimisticLockError(
                    f"Concurrent update conflict for profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )

            updated_row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND profile_id = ?
                """,
                (tenant_id, profile_id),
            ).fetchone()

        assert updated_row is not None
        updated = _row_to_profile(updated_row)

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="update_profile",
            resource_id=profile_id,
            units=1.0,
            unit_type="request",
            metadata={
                "theme_mode": updated["theme_mode"],
                "version": updated["version"],
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=profile_id,
            data={"action": "updated", "profile": updated},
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
        """Delete a web app profile with optimistic concurrency control and ledger logging."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT version, app_name FROM {TABLE_NAME}
                WHERE tenant_id = ? AND profile_id = ?
                """,
                (tenant_id, profile_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Web app profile '{profile_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version for profile '{profile_id}': expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                f"""
                DELETE FROM {TABLE_NAME}
                WHERE tenant_id = ? AND profile_id = ? AND version = ?
                """,
                (tenant_id, profile_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    f"""
                    SELECT version FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND profile_id = ?
                    """,
                    (tenant_id, profile_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"Web app profile '{profile_id}' not found for tenant '{tenant_id}'."
                    )
                raise OptimisticLockError(
                    f"Concurrent delete conflict for profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_profile",
            resource_id=profile_id,
            units=1.0,
            unit_type="request",
            metadata={"app_name": row["app_name"], "deleted_version": expected_version},
        )
        result = {
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "deleted": True,
            "version": expected_version,
        }
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=profile_id,
            data={"action": "deleted", "result": result},
        )
        return result
