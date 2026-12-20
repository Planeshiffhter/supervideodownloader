"""R13-F33: Full i18n, RTL & Regional Compliance Pack service."""

from __future__ import annotations

import gzip
import json
import secrets
import sqlite3
from typing import Any

from .repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F33"
CLOUDEVENT_TYPE = "com.aether.r13.full_i18n_rtl_regional_compliance_pack.v1"
RTL_PREFIXES = ("ar", "he", "fa", "ur")
MAX_GZIP_BYTES = 15360
VALID_COMPLIANCE_REGIONS = frozenset({"GLOBAL", "EU-GDPR", "US-CCPA", "IN-DPDP"})
TABLE_NAME = "supervideodownloader_i18n_override_bundles_f33"


def _row_to_bundle(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "bundle_id": row["bundle_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "locale": row["locale"],
        "is_rtl": bool(row["is_rtl"]),
        "messages": json.loads(row["messages_json"]),
        "gzip_bytes": int(row["gzip_bytes"]),
        "bundle_sha256": row["bundle_sha256"],
        "compliance_region": row["compliance_region"],
        "retention_days": int(row["retention_days"]),
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _validate_locale(locale: str) -> str:
    cleaned = locale.strip()
    if not cleaned:
        raise DomainValidationError(
            "locale must be a non-empty string.",
            code="INVALID_LOCALE",
        )
    return cleaned


def _detect_is_rtl(locale: str) -> bool:
    return locale.lower().split("-")[0] in RTL_PREFIXES


def _validate_compliance_region(compliance_region: str) -> str:
    if compliance_region not in VALID_COMPLIANCE_REGIONS:
        allowed = ", ".join(sorted(VALID_COMPLIANCE_REGIONS))
        raise DomainValidationError(
            f"compliance_region '{compliance_region}' is invalid; expected one of: {allowed}.",
            code="INVALID_COMPLIANCE_REGION",
        )
    return compliance_region


def _validate_retention_days(retention_days: int) -> int:
    if isinstance(retention_days, bool) or not (1 <= retention_days <= 3650):
        raise DomainValidationError(
            "retention_days must be an integer between 1 and 3650.",
            code="INVALID_RETENTION_DAYS",
        )
    return int(retention_days)


def _encode_messages(messages: dict[str, str]) -> tuple[str, int, str]:
    if not isinstance(messages, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in messages.items()
    ):
        raise DomainValidationError(
            "messages must be a mapping of string keys to string values.",
            code="INVALID_MESSAGES",
        )
    messages_json = canonical_json(messages)
    encoded = messages_json.encode("utf-8")
    gzip_bytes = len(gzip.compress(encoded))
    if gzip_bytes > MAX_GZIP_BYTES:
        raise DomainValidationError(
            f"Compressed i18n bundle size {gzip_bytes} bytes exceeds limit of {MAX_GZIP_BYTES} bytes.",
            code="BUNDLE_TOO_LARGE",
        )
    bundle_sha256 = sha256_hex(encoded)
    return messages_json, gzip_bytes, bundle_sha256


class I18nRtlComplianceService:
    """Manages tenant-scoped i18n override bundles with RTL detection and compliance metadata."""

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self.db = db

    def list_bundles(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_bundle(row) for row in rows]

    def get_bundle(self, tenant_id: str, bundle_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND bundle_id = ?
                """,
                (tenant_id, bundle_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"i18n bundle '{bundle_id}' not found for tenant '{tenant_id}'."
            )
        return _row_to_bundle(row)

    def create_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        locale: str,
        messages: dict[str, str],
        compliance_region: str = "GLOBAL",
        retention_days: int = 90,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)

        cleaned_locale = _validate_locale(locale)
        validated_region = _validate_compliance_region(compliance_region)
        validated_retention = _validate_retention_days(retention_days)
        messages_json, gzip_bytes, bundle_sha256 = _encode_messages(messages)
        is_rtl = _detect_is_rtl(cleaned_locale)

        request_payload = {
            "locale": cleaned_locale,
            "messages": messages,
            "compliance_region": validated_region,
            "retention_days": validated_retention,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        bundle_id = f"i18n_{secrets.token_hex(12)}"
        now = utc_now_iso()

        try:
            with self.db.connect() as conn:
                conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME} (
                        bundle_id, tenant_id, actor_id, locale, is_rtl,
                        messages_json, gzip_bytes, bundle_sha256,
                        compliance_region, retention_days, version,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        bundle_id,
                        tenant_id,
                        actor_id,
                        cleaned_locale,
                        int(is_rtl),
                        messages_json,
                        gzip_bytes,
                        bundle_sha256,
                        validated_region,
                        validated_retention,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"An i18n bundle for locale '{cleaned_locale}' already exists for tenant '{tenant_id}'.",
                code="DUPLICATE_LOCALE",
            ) from exc

        bundle = {
            "bundle_id": bundle_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "locale": cleaned_locale,
            "is_rtl": is_rtl,
            "messages": dict(messages),
            "gzip_bytes": gzip_bytes,
            "bundle_sha256": bundle_sha256,
            "compliance_region": validated_region,
            "retention_days": validated_retention,
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_bundle",
            resource_id=bundle_id,
            units=1.0,
            unit_type="bundle",
            metadata={
                "locale": cleaned_locale,
                "is_rtl": is_rtl,
                "gzip_bytes": gzip_bytes,
                "bundle_sha256": bundle_sha256,
                "compliance_region": validated_region,
                "retention_days": validated_retention,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"bundle/{bundle_id}",
            data={
                "action": "created",
                "bundle_id": bundle_id,
                "locale": cleaned_locale,
                "is_rtl": is_rtl,
                "gzip_bytes": gzip_bytes,
                "bundle_sha256": bundle_sha256,
                "compliance_region": validated_region,
                "retention_days": validated_retention,
                "version": 1,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=bundle,
        )
        return 201, bundle

    def update_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bundle_id: str,
        expected_version: int,
        messages: dict[str, str] | None = None,
        compliance_region: str | None = None,
        retention_days: int | None = None,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)

        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND bundle_id = ?
                """,
                (tenant_id, bundle_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"i18n bundle '{bundle_id}' not found for tenant '{tenant_id}'."
                )

            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on bundle '{bundle_id}': expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )

            if messages is not None:
                messages_json, gzip_bytes, bundle_sha256 = _encode_messages(messages)
            else:
                messages_json = row["messages_json"]
                gzip_bytes = int(row["gzip_bytes"])
                bundle_sha256 = row["bundle_sha256"]

            new_region = (
                _validate_compliance_region(compliance_region)
                if compliance_region is not None
                else row["compliance_region"]
            )
            new_retention = (
                _validate_retention_days(retention_days)
                if retention_days is not None
                else int(row["retention_days"])
            )
            new_version = current_version + 1
            now = utc_now_iso()

            cursor = conn.execute(
                f"""
                UPDATE {TABLE_NAME}
                SET messages_json = ?,
                    gzip_bytes = ?,
                    bundle_sha256 = ?,
                    compliance_region = ?,
                    retention_days = ?,
                    version = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND bundle_id = ? AND version = ?
                """,
                (
                    messages_json,
                    gzip_bytes,
                    bundle_sha256,
                    new_region,
                    new_retention,
                    new_version,
                    now,
                    tenant_id,
                    bundle_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    f"""
                    SELECT version FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND bundle_id = ?
                    """,
                    (tenant_id, bundle_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"i18n bundle '{bundle_id}' not found for tenant '{tenant_id}'."
                    )
                latest_version = int(latest["version"])
                raise OptimisticLockError(
                    f"Version conflict on bundle '{bundle_id}': expected {expected_version}, current {latest_version}.",
                    current_version=latest_version,
                )

            updated_row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND bundle_id = ?
                """,
                (tenant_id, bundle_id),
            ).fetchone()

        assert updated_row is not None
        bundle = _row_to_bundle(updated_row)

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="update_bundle",
            resource_id=bundle_id,
            units=1.0,
            unit_type="bundle",
            metadata={
                "locale": bundle["locale"],
                "gzip_bytes": gzip_bytes,
                "bundle_sha256": bundle_sha256,
                "compliance_region": new_region,
                "retention_days": new_retention,
                "version": new_version,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"bundle/{bundle_id}",
            data={
                "action": "updated",
                "bundle_id": bundle_id,
                "locale": bundle["locale"],
                "is_rtl": bundle["is_rtl"],
                "gzip_bytes": gzip_bytes,
                "bundle_sha256": bundle_sha256,
                "compliance_region": new_region,
                "retention_days": new_retention,
                "version": new_version,
            },
        )
        return bundle

    def delete_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bundle_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)

        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND bundle_id = ?
                """,
                (tenant_id, bundle_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"i18n bundle '{bundle_id}' not found for tenant '{tenant_id}'."
                )

            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on bundle '{bundle_id}': expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                f"""
                DELETE FROM {TABLE_NAME}
                WHERE tenant_id = ? AND bundle_id = ? AND version = ?
                """,
                (tenant_id, bundle_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    f"""
                    SELECT version FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND bundle_id = ?
                    """,
                    (tenant_id, bundle_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"i18n bundle '{bundle_id}' not found for tenant '{tenant_id}'."
                    )
                latest_version = int(latest["version"])
                raise OptimisticLockError(
                    f"Version conflict on bundle '{bundle_id}': expected {expected_version}, current {latest_version}.",
                    current_version=latest_version,
                )

        locale = row["locale"]
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_bundle",
            resource_id=bundle_id,
            units=1.0,
            unit_type="bundle",
            metadata={
                "locale": locale,
                "version": expected_version,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"bundle/{bundle_id}",
            data={
                "action": "deleted",
                "bundle_id": bundle_id,
                "locale": locale,
                "version": expected_version,
            },
        )
        return {
            "deleted": True,
            "bundle_id": bundle_id,
            "tenant_id": tenant_id,
            "locale": locale,
            "version": expected_version,
        }
