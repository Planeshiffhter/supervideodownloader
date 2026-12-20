"""R13-F75: Scheduled Compliance Retention Purge service."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F75"
EVENT_SOURCE = "/svd/batch7/r13-f75"
SUPPORTED_REGULATIONS = {
    "GDPR_ART17",
    "CCPA_DELETE",
    "HIPAA_RETENTION",
    "SOC2_TTL",
}
ALLOWED_POLICY_STATUSES = {"active", "paused", "archived"}
_SHA256_LOWER_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ZEROED_KEY_SHA256 = "0" * 64


def _policy_row_to_dict(row: Any) -> dict[str, Any]:
    return {
        "policy_id": row["policy_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "regulation": row["regulation"],
        "default_ttl_hours": int(row["default_ttl_hours"]),
        "grace_period_hours": int(row["grace_period_hours"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deleted_at": row["deleted_at"],
    }


def _record_row_to_dict(row: Any) -> dict[str, Any]:
    return {
        "record_id": row["record_id"],
        "policy_id": row["policy_id"],
        "tenant_id": row["tenant_id"],
        "transfer_ref": row["transfer_ref"],
        "data_key_sha256": row["data_key_sha256"],
        "legal_hold": bool(row["legal_hold"]),
        "expires_at": row["expires_at"],
        "purge_status": row["purge_status"],
        "erasure_cert_hmac": row["erasure_cert_hmac"],
        "purged_at": row["purged_at"],
        "created_at": row["created_at"],
    }


def _validate_ttl_hours(ttl_hours: int) -> int:
    if (
        isinstance(ttl_hours, bool)
        or not isinstance(ttl_hours, int)
        or not (1 <= ttl_hours <= 87600)
    ):
        raise DomainValidationError(
            "default_ttl_hours must be an integer between 1 and 87600."
        )
    return ttl_hours


def _validate_grace_period_hours(grace_period_hours: int) -> int:
    if (
        isinstance(grace_period_hours, bool)
        or not isinstance(grace_period_hours, int)
        or not (1 <= grace_period_hours <= 720)
    ):
        raise DomainValidationError(
            "grace_period_hours must be an integer between 1 and 720."
        )
    return grace_period_hours


class ComplianceRetentionPurgeService:
    """Manages retention policies, tracked records, and GDPR Art. 17 purges."""

    def __init__(self, db: Batch7SqliteDatabase) -> None:
        self.db = db

    def create_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        regulation: str = "GDPR_ART17",
        default_ttl_hours: int = 168,
        grace_period_hours: int = 24,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        if not isinstance(name, str) or not name.strip():
            raise DomainValidationError("Policy name must be a non-empty string.")
        if regulation not in SUPPORTED_REGULATIONS:
            raise DomainValidationError(
                f"Unsupported regulation '{regulation}'. "
                f"Must be one of {sorted(SUPPORTED_REGULATIONS)}."
            )
        _validate_ttl_hours(default_ttl_hours)
        _validate_grace_period_hours(grace_period_hours)

        cleaned_name = name.strip()
        request_payload = {
            "name": cleaned_name,
            "regulation": regulation,
            "default_ttl_hours": default_ttl_hours,
            "grace_period_hours": grace_period_hours,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f75.create_policy",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        now = utc_now_iso()
        policy_id = f"rpol_{secrets.token_hex(12)}"
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_retention_policies
                (policy_id, tenant_id, owner_actor_id, name, regulation,
                 default_ttl_hours, grace_period_hours, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    policy_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    regulation,
                    default_ttl_hours,
                    grace_period_hours,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_retention_policies WHERE policy_id = ?",
                (policy_id,),
            ).fetchone()

        policy = _policy_row_to_dict(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="create_policy",
            units=1.0,
            metadata={"regulation": regulation},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f75.policy.created",
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "policy_id": policy_id,
                "name": cleaned_name,
                "regulation": regulation,
                "default_ttl_hours": default_ttl_hours,
                "grace_period_hours": grace_period_hours,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f75.create_policy",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=policy,
        )
        return 201, policy

    def list_policies(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_retention_policies
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at ASC, policy_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_policy_row_to_dict(r) for r in rows]

    def get_policy(self, *, tenant_id: str, policy_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b7_retention_policies
                WHERE policy_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (policy_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Retention policy '{policy_id}' not found for tenant '{tenant_id}'."
            )
        return _policy_row_to_dict(row)

    def update_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
        name: str | None = None,
        default_ttl_hours: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise DomainValidationError("Policy name must be a non-empty string.")
        if default_ttl_hours is not None:
            _validate_ttl_hours(default_ttl_hours)
        if status is not None and status not in ALLOWED_POLICY_STATUSES:
            raise DomainValidationError(
                f"Invalid status '{status}'. "
                f"Must be one of {sorted(ALLOWED_POLICY_STATUSES)}."
            )

        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM svd_b7_retention_policies
                WHERE policy_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (policy_id, tenant_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Retention policy '{policy_id}' not found for tenant "
                    f"'{tenant_id}'."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on policy '{policy_id}': "
                    f"expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            new_name = name.strip() if name is not None else existing["name"]
            new_ttl = (
                default_ttl_hours
                if default_ttl_hours is not None
                else int(existing["default_ttl_hours"])
            )
            new_status = status if status is not None else existing["status"]
            now = utc_now_iso()

            cur = conn.execute(
                """
                UPDATE svd_b7_retention_policies
                SET name = ?, default_ttl_hours = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE policy_id = ? AND tenant_id = ?
                  AND deleted_at IS NULL AND version = ?
                """,
                (
                    new_name,
                    new_ttl,
                    new_status,
                    now,
                    policy_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b7_retention_policies
                    WHERE policy_id = ? AND tenant_id = ?
                    """,
                    (policy_id, tenant_id),
                ).fetchone()
                latest_ver = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent update conflict on policy '{policy_id}'.",
                    current_version=latest_ver,
                )

            updated = conn.execute(
                "SELECT * FROM svd_b7_retention_policies WHERE policy_id = ?",
                (policy_id,),
            ).fetchone()

        result = _policy_row_to_dict(updated)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="update_policy",
            units=1.0,
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f75.policy.updated",
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "policy_id": policy_id,
                "name": result["name"],
                "default_ttl_hours": result["default_ttl_hours"],
                "status": result["status"],
                "version": result["version"],
            },
        )
        return result

    def delete_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM svd_b7_retention_policies
                WHERE policy_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (policy_id, tenant_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Retention policy '{policy_id}' not found for tenant "
                    f"'{tenant_id}'."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on policy '{policy_id}': "
                    f"expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            cur = conn.execute(
                """
                UPDATE svd_b7_retention_policies
                SET status = 'deleted', deleted_at = ?,
                    version = version + 1, updated_at = ?
                WHERE policy_id = ? AND tenant_id = ?
                  AND deleted_at IS NULL AND version = ?
                """,
                (now, now, policy_id, tenant_id, expected_version),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b7_retention_policies
                    WHERE policy_id = ? AND tenant_id = ?
                    """,
                    (policy_id, tenant_id),
                ).fetchone()
                latest_ver = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent delete conflict on policy '{policy_id}'.",
                    current_version=latest_ver,
                )

            child_cur = conn.execute(
                """
                DELETE FROM svd_b7_retention_records
                WHERE policy_id = ? AND tenant_id = ?
                """,
                (policy_id, tenant_id),
            )
            deleted_records = child_cur.rowcount

        payload = {
            "policy_id": policy_id,
            "status": "deleted",
            "version": expected_version + 1,
            "deleted_at": now,
            "deleted_records": deleted_records,
        }
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="delete_policy",
            units=1.0,
            metadata={"deleted_records": deleted_records},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f75.policy.deleted",
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=payload,
        )
        return payload

    def register_record(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        transfer_ref: str,
        data_key_sha256: str,
        ttl_hours: int | None = None,
        legal_hold: bool = False,
        expired_offset_hours: int = 0,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        policy = self.get_policy(tenant_id=tenant_id, policy_id=policy_id)

        if not isinstance(transfer_ref, str) or not transfer_ref.strip():
            raise DomainValidationError("transfer_ref must be a non-empty string.")
        if not isinstance(data_key_sha256, str) or not _SHA256_LOWER_HEX_RE.fullmatch(
            data_key_sha256
        ):
            raise DomainValidationError(
                "data_key_sha256 must be a 64-character lowercase hex string."
            )

        effective_ttl = (
            ttl_hours if ttl_hours is not None else policy["default_ttl_hours"]
        )
        _validate_ttl_hours(effective_ttl)

        now_dt = datetime.now(UTC)
        created_at = now_dt.isoformat().replace("+00:00", "Z")
        expires_dt = (
            now_dt
            + timedelta(hours=effective_ttl)
            - timedelta(hours=expired_offset_hours)
        )
        expires_at = expires_dt.isoformat().replace("+00:00", "Z")

        record_id = f"rrec_{secrets.token_hex(12)}"
        cleaned_ref = transfer_ref.strip()
        hold_int = 1 if legal_hold else 0

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_retention_records
                (record_id, policy_id, tenant_id, transfer_ref, data_key_sha256,
                 legal_hold, expires_at, purge_status, erasure_cert_hmac,
                 purged_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?)
                """,
                (
                    record_id,
                    policy_id,
                    tenant_id,
                    cleaned_ref,
                    data_key_sha256,
                    hold_int,
                    expires_at,
                    created_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_retention_records WHERE record_id = ?",
                (record_id,),
            ).fetchone()

        record = _record_row_to_dict(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=record_id,
            operation="register_record",
            units=1.0,
            metadata={"policy_id": policy_id, "legal_hold": bool(legal_hold)},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f75.record.registered",
            source=EVENT_SOURCE,
            subject=record_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "record_id": record_id,
                "policy_id": policy_id,
                "transfer_ref": cleaned_ref,
                "legal_hold": bool(legal_hold),
                "expires_at": expires_at,
            },
        )
        return record

    def execute_purge(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.get_policy(tenant_id=tenant_id, policy_id=policy_id)

        now_iso = utc_now_iso()
        purged_events: list[dict[str, Any]] = []
        certificates: list[dict[str, Any]] = []
        grace_queued_count = 0

        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_retention_records
                WHERE policy_id = ? AND tenant_id = ?
                  AND purge_status IN ('active', 'grace_queue')
                  AND expires_at <= ?
                ORDER BY created_at ASC, record_id ASC
                """,
                (policy_id, tenant_id, now_iso),
            ).fetchall()

            for row in rows:
                record_id = row["record_id"]
                transfer_ref = row["transfer_ref"]
                if int(row["legal_hold"]) == 1:
                    conn.execute(
                        """
                        UPDATE svd_b7_retention_records
                        SET purge_status = 'grace_queue'
                        WHERE record_id = ? AND tenant_id = ?
                        """,
                        (record_id, tenant_id),
                    )
                    grace_queued_count += 1
                    continue

                cert_payload = (
                    f"{tenant_id}|{policy_id}|{record_id}|{transfer_ref}|{now_iso}"
                )
                cert_hmac = "gdpr17v1:" + hmac_sha256_hex(
                    self.db.signing_secret, cert_payload
                )
                conn.execute(
                    """
                    UPDATE svd_b7_retention_records
                    SET data_key_sha256 = ?,
                        purge_status = 'purged',
                        erasure_cert_hmac = ?,
                        purged_at = ?
                    WHERE record_id = ? AND tenant_id = ?
                    """,
                    (_ZEROED_KEY_SHA256, cert_hmac, now_iso, record_id, tenant_id),
                )
                cert_entry = {
                    "record_id": record_id,
                    "policy_id": policy_id,
                    "transfer_ref": transfer_ref,
                    "erasure_cert_hmac": cert_hmac,
                    "purged_at": now_iso,
                }
                certificates.append(cert_entry)
                purged_events.append(cert_entry)

        for event_data in purged_events:
            self.db.emit_cloudevent(
                event_type="svd.r13_f75.record.purged",
                source=EVENT_SOURCE,
                subject=event_data["record_id"],
                tenant_id=tenant_id,
                actor_id=actor_id,
                data=event_data,
            )

        purged_count = len(certificates)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="execute_purge",
            units=float(purged_count + grace_queued_count),
            metadata={
                "purged_count": purged_count,
                "grace_queued_count": grace_queued_count,
            },
        )
        return {
            "policy_id": policy_id,
            "purged_count": purged_count,
            "grace_queued_count": grace_queued_count,
            "certificates": certificates,
            "executed_at": now_iso,
        }
