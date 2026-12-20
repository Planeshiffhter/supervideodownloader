"""R13-F70: Automated Checksum & Bit-Rot Guard service (Batch 6)."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    blake2b_256_hex,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F70"
EVENT_SOURCE = "/svd/batch6/r13-f70/bitrot-guard"
OBJECT_LOCK_MODES = {"COMPLIANCE", "GOVERNANCE"}
VALID_GUARD_STATUSES = {"active", "paused", "disabled"}
MIN_SCRUB_INTERVAL_HOURS = 1
MAX_SCRUB_INTERVAL_HOURS = 720


def _compute_audit_hmac(
    signing_secret: str,
    *,
    tenant_id: str,
    guard_id: str,
    object_key: str,
    size_bytes: int,
    sha256: str,
    blake2b: str,
) -> str:
    message = f"{tenant_id}|{guard_id}|{object_key}|{size_bytes}|{sha256}|{blake2b}"
    return hmac_sha256_hex(signing_secret, message)


def _row_to_guard(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "guard_id": row["guard_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "object_lock_mode": row["object_lock_mode"],
        "scrub_interval_hours": int(row["scrub_interval_hours"]),
        "total_scrubs": int(row["total_scrubs"]),
        "corruptions_detected": int(row["corruptions_detected"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_manifest(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "manifest_id": row["manifest_id"],
        "guard_id": row["guard_id"],
        "tenant_id": row["tenant_id"],
        "object_key": row["object_key"],
        "size_bytes": int(row["size_bytes"]),
        "sha256_hex": row["sha256_hex"],
        "blake2b_hex": row["blake2b_hex"],
        "retain_until": row["retain_until"],
        "last_scrub_status": row["last_scrub_status"],
        "last_scrub_at": row["last_scrub_at"],
        "audit_chain_hmac": row["audit_chain_hmac"],
        "created_at": row["created_at"],
    }


class BitRotGuardService:
    """Service managing WORM object-lock bit-rot guards and dual-hash manifests."""

    def __init__(self, db: Batch6SqliteDatabase) -> None:
        self.db = db

    def create_guard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        object_lock_mode: str = "COMPLIANCE",
        scrub_interval_hours: int = 24,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a new tenant-scoped bit-rot guard."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip() if isinstance(name, str) else ""
        if not cleaned_name:
            raise DomainValidationError("Guard name must be a non-empty string.")
        if object_lock_mode not in OBJECT_LOCK_MODES:
            allowed = ", ".join(sorted(OBJECT_LOCK_MODES))
            raise DomainValidationError(
                f"Invalid object_lock_mode '{object_lock_mode}'. Allowed: {allowed}."
            )
        if not (
            isinstance(scrub_interval_hours, int)
            and not isinstance(scrub_interval_hours, bool)
            and MIN_SCRUB_INTERVAL_HOURS
            <= scrub_interval_hours
            <= MAX_SCRUB_INTERVAL_HOURS
        ):
            raise DomainValidationError(
                "scrub_interval_hours must be an integer between "
                f"{MIN_SCRUB_INTERVAL_HOURS} and {MAX_SCRUB_INTERVAL_HOURS}."
            )

        scope = "f70.create_guard"
        request_payload = {
            "name": cleaned_name,
            "object_lock_mode": object_lock_mode,
            "scrub_interval_hours": scrub_interval_hours,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope=scope,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        guard_id = f"brg_{secrets.token_hex(12)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_bitrot_guards (
                    guard_id, tenant_id, owner_actor_id, name,
                    object_lock_mode, scrub_interval_hours, total_scrubs,
                    corruptions_detected, status, version, created_at,
                    updated_at, deleted_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'active', 1, ?, ?, NULL)
                """,
                (
                    guard_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    object_lock_mode,
                    scrub_interval_hours,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_bitrot_guards WHERE guard_id = ?",
                (guard_id,),
            ).fetchone()

        result = _row_to_guard(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=guard_id,
            operation="create_guard",
            units=1.0,
            unit_kind="ops",
            metadata={"object_lock_mode": object_lock_mode},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f70.guard.created",
            source=EVENT_SOURCE,
            subject=guard_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "guard_id": guard_id,
                "name": cleaned_name,
                "object_lock_mode": object_lock_mode,
                "scrub_interval_hours": scrub_interval_hours,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope=scope,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_guards(self, *, tenant_id: str) -> list[dict[str, Any]]:
        """List all non-deleted bit-rot guards for a tenant."""
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_guards
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at ASC, guard_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_guard(row) for row in rows]

    def get_guard(self, *, tenant_id: str, guard_id: str) -> dict[str, Any]:
        """Fetch a single non-deleted bit-rot guard scoped to tenant."""
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_guards
                WHERE tenant_id = ? AND guard_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, guard_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Bit-rot guard '{guard_id}' not found for tenant '{tenant_id}'."
            )
        return _row_to_guard(row)

    def update_guard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        guard_id: str,
        expected_version: int,
        name: str | None = None,
        scrub_interval_hours: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Update a bit-rot guard using optimistic locking."""
        self.db.rate_limiter.consume(tenant_id)
        if name is not None:
            cleaned_name = name.strip() if isinstance(name, str) else ""
            if not cleaned_name:
                raise DomainValidationError("Guard name must be a non-empty string.")
        else:
            cleaned_name = None

        if scrub_interval_hours is not None and not (
            isinstance(scrub_interval_hours, int)
            and not isinstance(scrub_interval_hours, bool)
            and MIN_SCRUB_INTERVAL_HOURS
            <= scrub_interval_hours
            <= MAX_SCRUB_INTERVAL_HOURS
        ):
            raise DomainValidationError(
                "scrub_interval_hours must be an integer between "
                f"{MIN_SCRUB_INTERVAL_HOURS} and {MAX_SCRUB_INTERVAL_HOURS}."
            )

        if status is not None and status not in VALID_GUARD_STATUSES:
            allowed = ", ".join(sorted(VALID_GUARD_STATUSES))
            raise DomainValidationError(
                f"Invalid status '{status}'. Allowed: {allowed}."
            )

        now = utc_now_iso()
        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_guards
                WHERE tenant_id = ? AND guard_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, guard_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Bit-rot guard '{guard_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for guard '{guard_id}': "
                    f"expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )
            new_name = cleaned_name if cleaned_name is not None else existing["name"]
            new_interval = (
                scrub_interval_hours
                if scrub_interval_hours is not None
                else int(existing["scrub_interval_hours"])
            )
            new_status = status if status is not None else existing["status"]
            new_version = current_version + 1
            cursor = conn.execute(
                """
                UPDATE svd_b6_bitrot_guards
                SET name = ?, scrub_interval_hours = ?, status = ?,
                    version = ?, updated_at = ?
                WHERE tenant_id = ? AND guard_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_interval,
                    new_status,
                    new_version,
                    now,
                    tenant_id,
                    guard_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM svd_b6_bitrot_guards
                    WHERE tenant_id = ? AND guard_id = ? AND deleted_at IS NULL
                    """,
                    (tenant_id, guard_id),
                ).fetchone()
                actual = int(refreshed["version"]) if refreshed else current_version
                raise OptimisticLockError(
                    f"Concurrent modification detected for guard '{guard_id}'.",
                    current_version=actual,
                )
            updated = conn.execute(
                "SELECT * FROM svd_b6_bitrot_guards WHERE guard_id = ?",
                (guard_id,),
            ).fetchone()

        result = _row_to_guard(updated)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=guard_id,
            operation="update_guard",
            units=1.0,
            unit_kind="ops",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f70.guard.updated",
            source=EVENT_SOURCE,
            subject=guard_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "guard_id": guard_id,
                "name": result["name"],
                "scrub_interval_hours": result["scrub_interval_hours"],
                "status": result["status"],
                "version": result["version"],
            },
        )
        return result

    def delete_guard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        guard_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Delete child manifests and soft-delete the parent guard."""
        self.db.rate_limiter.consume(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_guards
                WHERE tenant_id = ? AND guard_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, guard_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Bit-rot guard '{guard_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for guard '{guard_id}': "
                    f"expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )
            manifest_cursor = conn.execute(
                """
                DELETE FROM svd_b6_bitrot_manifests
                WHERE tenant_id = ? AND guard_id = ?
                """,
                (tenant_id, guard_id),
            )
            deleted_manifests = int(manifest_cursor.rowcount)
            new_version = current_version + 1
            conn.execute(
                """
                UPDATE svd_b6_bitrot_guards
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = ?
                WHERE tenant_id = ? AND guard_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (now, now, new_version, tenant_id, guard_id, expected_version),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=guard_id,
            operation="delete_guard",
            units=1.0,
            unit_kind="ops",
            metadata={"deleted_manifests": deleted_manifests},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f70.guard.deleted",
            source=EVENT_SOURCE,
            subject=guard_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "guard_id": guard_id,
                "deleted_manifests": deleted_manifests,
                "version": new_version,
                "deleted_at": now,
            },
        )
        return {
            "guard_id": guard_id,
            "deleted": True,
            "deleted_manifests": deleted_manifests,
            "version": new_version,
            "deleted_at": now,
        }

    def register_manifest(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        guard_id: str,
        object_key: str,
        payload: bytes,
        retention_days: int = 365,
    ) -> dict[str, Any]:
        """Compute dual digests and HMAC chain, then upsert object manifest."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_key = object_key.strip() if isinstance(object_key, str) else ""
        if not cleaned_key:
            raise DomainValidationError("object_key must be a non-empty string.")
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise DomainValidationError("payload must be non-empty bytes.")
        if not (
            isinstance(retention_days, int)
            and not isinstance(retention_days, bool)
            and retention_days >= 1
        ):
            raise DomainValidationError("retention_days must be an integer >= 1.")

        self.get_guard(tenant_id=tenant_id, guard_id=guard_id)
        raw = bytes(payload)
        size_bytes = len(raw)
        sha256 = sha256_hex(raw)
        blake2b = blake2b_256_hex(raw)
        audit_hmac = _compute_audit_hmac(
            self.db.signing_secret,
            tenant_id=tenant_id,
            guard_id=guard_id,
            object_key=cleaned_key,
            size_bytes=size_bytes,
            sha256=sha256,
            blake2b=blake2b,
        )
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat().replace("+00:00", "Z")
        retain_until = (
            (now_dt + timedelta(days=retention_days)).isoformat().replace("+00:00", "Z")
        )
        manifest_id = f"brm_{secrets.token_hex(12)}"

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_bitrot_manifests (
                    manifest_id, guard_id, tenant_id, object_key, size_bytes,
                    sha256_hex, blake2b_hex, retain_until, last_scrub_status,
                    last_scrub_at, audit_chain_hmac, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'healthy', ?, ?, ?)
                ON CONFLICT(guard_id, object_key) DO UPDATE SET
                    size_bytes = excluded.size_bytes,
                    sha256_hex = excluded.sha256_hex,
                    blake2b_hex = excluded.blake2b_hex,
                    retain_until = excluded.retain_until,
                    last_scrub_status = 'healthy',
                    last_scrub_at = excluded.last_scrub_at,
                    audit_chain_hmac = excluded.audit_chain_hmac
                """,
                (
                    manifest_id,
                    guard_id,
                    tenant_id,
                    cleaned_key,
                    size_bytes,
                    sha256,
                    blake2b,
                    retain_until,
                    now,
                    audit_hmac,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_manifests
                WHERE tenant_id = ? AND guard_id = ? AND object_key = ?
                """,
                (tenant_id, guard_id, cleaned_key),
            ).fetchone()

        result = _row_to_manifest(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=result["manifest_id"],
            operation="register_manifest",
            units=float(size_bytes),
            unit_kind="bytes",
            metadata={"guard_id": guard_id, "object_key": cleaned_key},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f70.manifest.registered",
            source=EVENT_SOURCE,
            subject=guard_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "manifest_id": result["manifest_id"],
                "guard_id": guard_id,
                "object_key": cleaned_key,
                "size_bytes": size_bytes,
                "sha256_hex": sha256,
                "blake2b_hex": blake2b,
                "retain_until": retain_until,
            },
        )
        return result

    def scrub_object(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        guard_id: str,
        object_key: str,
        observed_payload: bytes,
    ) -> dict[str, Any]:
        """Verify stored dual digests and HMAC chain against observed payload."""
        self.db.rate_limiter.consume(tenant_id)
        self.get_guard(tenant_id=tenant_id, guard_id=guard_id)
        cleaned_key = object_key.strip() if isinstance(object_key, str) else ""

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_bitrot_manifests
                WHERE tenant_id = ? AND guard_id = ? AND object_key = ?
                """,
                (tenant_id, guard_id, cleaned_key),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Manifest for object '{cleaned_key}' not found "
                    f"under guard '{guard_id}'."
                )

            raw = bytes(observed_payload)
            observed_sha256 = sha256_hex(raw)
            observed_blake2b = blake2b_256_hex(raw)
            expected_sha256 = str(row["sha256_hex"])
            expected_blake2b = str(row["blake2b_hex"])
            stored_hmac = str(row["audit_chain_hmac"])
            expected_hmac = _compute_audit_hmac(
                self.db.signing_secret,
                tenant_id=tenant_id,
                guard_id=guard_id,
                object_key=cleaned_key,
                size_bytes=int(row["size_bytes"]),
                sha256=expected_sha256,
                blake2b=expected_blake2b,
            )

            sha256_match = hmac.compare_digest(observed_sha256, expected_sha256)
            blake2b_match = hmac.compare_digest(observed_blake2b, expected_blake2b)
            audit_hmac_valid = hmac.compare_digest(stored_hmac, expected_hmac)
            healthy = sha256_match and blake2b_match and audit_hmac_valid
            bit_rot_detected = not healthy
            scrub_status = "healthy" if healthy else "bit_rot_detected"
            scrubbed_at = utc_now_iso()
            corruption_inc = 0 if healthy else 1

            conn.execute(
                """
                UPDATE svd_b6_bitrot_manifests
                SET last_scrub_status = ?, last_scrub_at = ?
                WHERE tenant_id = ? AND guard_id = ? AND object_key = ?
                """,
                (scrub_status, scrubbed_at, tenant_id, guard_id, cleaned_key),
            )
            conn.execute(
                """
                UPDATE svd_b6_bitrot_guards
                SET total_scrubs = total_scrubs + 1,
                    corruptions_detected = corruptions_detected + ?,
                    updated_at = ?
                WHERE tenant_id = ? AND guard_id = ? AND deleted_at IS NULL
                """,
                (corruption_inc, scrubbed_at, tenant_id, guard_id),
            )

        event_type = (
            "svd.r13_f70.scrub.healthy" if healthy else "svd.r13_f70.scrub.bitrot_alert"
        )
        self.db.emit_cloudevent(
            event_type=event_type,
            source=EVENT_SOURCE,
            subject=guard_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "guard_id": guard_id,
                "object_key": cleaned_key,
                "healthy": healthy,
                "bit_rot_detected": bit_rot_detected,
                "sha256_match": sha256_match,
                "blake2b_match": blake2b_match,
                "audit_hmac_valid": audit_hmac_valid,
                "expected_sha256": expected_sha256,
                "observed_sha256": observed_sha256,
                "scrubbed_at": scrubbed_at,
            },
        )
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=str(row["manifest_id"]),
            operation="scrub_object",
            units=float(len(raw)),
            unit_kind="bytes",
            metadata={
                "guard_id": guard_id,
                "object_key": cleaned_key,
                "status": scrub_status,
            },
        )
        return {
            "guard_id": guard_id,
            "object_key": cleaned_key,
            "healthy": healthy,
            "bit_rot_detected": bit_rot_detected,
            "sha256_match": sha256_match,
            "blake2b_match": blake2b_match,
            "audit_hmac_valid": audit_hmac_valid,
            "expected_sha256": expected_sha256,
            "observed_sha256": observed_sha256,
            "scrubbed_at": scrubbed_at,
        }
