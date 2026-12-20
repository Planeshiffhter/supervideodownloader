"""R13-F34: Offline-First Responsive PWA & Push Alerts service."""

from __future__ import annotations

import json
import secrets
import sqlite3
from typing import Any

from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_CODE = "R13-F34"
CLOUDEVENT_TYPE = "com.aether.r13.offline_first_responsive_pwa_push_alerts.v1"

_CURSORS_TABLE = "supervideodownloader_mobile_sync_cursors_f34"
_ALERTS_TABLE = "supervideodownloader_pwa_push_alerts_f34"


def _row_to_cursor(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "cursor_id": row["cursor_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "device_id": row["device_id"],
        "push_endpoint_url": row["push_endpoint_url"],
        "last_seq": int(row["last_seq"]),
        "pending_ops": json.loads(row["pending_ops_json"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "alert_id": row["alert_id"],
        "cursor_id": row["cursor_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "title": row["title"],
        "body": row["body"],
        "signature_hmac": row["signature_hmac"],
        "status": row["status"],
        "created_at": row["created_at"],
    }


class OfflinePwaPushService:
    """Tenant-scoped offline sync cursor and signed PWA push alert service."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self.db = db

    def list_cursors(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {_CURSORS_TABLE}
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, cursor_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_cursor(r) for r in rows]

    def get_cursor(self, tenant_id: str, cursor_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {_CURSORS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                """,
                (tenant_id, cursor_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Sync cursor '{cursor_id}' not found for tenant '{tenant_id}'."
                )
            alert_rows = conn.execute(
                f"""
                SELECT * FROM {_ALERTS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                ORDER BY created_at DESC, alert_id ASC
                """,
                (tenant_id, cursor_id),
            ).fetchall()
        cursor = _row_to_cursor(row)
        cursor["alerts"] = [_row_to_alert(a) for a in alert_rows]
        return cursor

    def register_device(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        device_id: str,
        push_endpoint_url: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        clean_device_id = device_id.strip()
        if not clean_device_id:
            raise DomainValidationError(
                "device_id must not be empty.",
                code="INVALID_DEVICE_ID",
            )
        clean_url = validate_public_https_url(
            push_endpoint_url, field_name="push_endpoint_url"
        )
        request_payload = {
            "device_id": clean_device_id,
            "push_endpoint_url": clean_url,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        cursor_id = f"cur_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    f"""
                    INSERT INTO {_CURSORS_TABLE} (
                        cursor_id, tenant_id, actor_id, device_id,
                        push_endpoint_url, last_seq, pending_ops_json,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 0, '[]', 'synced', 1, ?, ?)
                    """,
                    (
                        cursor_id,
                        tenant_id,
                        actor_id,
                        clean_device_id,
                        clean_url,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Device '{clean_device_id}' is already registered for tenant '{tenant_id}'.",
                code="DUPLICATE_DEVICE",
            ) from exc

        result = {
            "cursor_id": cursor_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "device_id": clean_device_id,
            "push_endpoint_url": clean_url,
            "last_seq": 0,
            "pending_ops": [],
            "status": "synced",
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "alerts": [],
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="register_device",
            resource_id=cursor_id,
            units=1.0,
            metadata={"device_id": clean_device_id},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"cursor/{cursor_id}",
            data={
                "action": "device_registered",
                "cursor_id": cursor_id,
                "device_id": clean_device_id,
                "push_endpoint_url": clean_url,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def sync_mutations(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cursor_id: str,
        client_seq: int,
        operations: list[dict[str, Any]],
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        if client_seq < 0:
            raise DomainValidationError(
                "client_seq must be non-negative.",
                code="STALE_SYNC_SEQUENCE",
            )

        now = utc_now_iso()
        pending_ops_json = canonical_json(operations)

        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT last_seq, version FROM {_CURSORS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                """,
                (tenant_id, cursor_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Sync cursor '{cursor_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for cursor '{cursor_id}': expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )
            current_last_seq = int(row["last_seq"])
            if client_seq < current_last_seq:
                raise DomainValidationError(
                    f"Stale sync sequence for cursor '{cursor_id}': client_seq {client_seq} < last_seq {current_last_seq}.",
                    code="STALE_SYNC_SEQUENCE",
                )

            new_seq = client_seq + len(operations)
            new_version = expected_version + 1
            cur = conn.execute(
                f"""
                UPDATE {_CURSORS_TABLE}
                SET last_seq = ?,
                    pending_ops_json = ?,
                    status = 'synced',
                    version = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND cursor_id = ? AND version = ?
                """,
                (
                    new_seq,
                    pending_ops_json,
                    new_version,
                    now,
                    tenant_id,
                    cursor_id,
                    expected_version,
                ),
            )
            if cur.rowcount != 1:
                raise OptimisticLockError(
                    f"Version conflict while syncing cursor '{cursor_id}'.",
                    current_version=current_version,
                )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="sync_mutations",
            resource_id=cursor_id,
            units=float(max(1, len(operations))),
            metadata={
                "client_seq": client_seq,
                "last_seq": new_seq,
                "operation_count": len(operations),
                "version": new_version,
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"cursor/{cursor_id}",
            data={
                "action": "mutations_synced",
                "cursor_id": cursor_id,
                "client_seq": client_seq,
                "last_seq": new_seq,
                "operation_count": len(operations),
                "version": new_version,
            },
        )
        return self.get_cursor(tenant_id, cursor_id)

    def dispatch_push_alert(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cursor_id: str,
        title: str,
        body: str,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        clean_title = title.strip()
        clean_body = body.strip()
        if not clean_title or not clean_body:
            raise DomainValidationError(
                "Push alert title and body must not be empty.",
                code="INVALID_PUSH_ALERT",
            )

        alert_id = f"alt_{secrets.token_hex(10)}"
        now = utc_now_iso()
        signature_hmac = hmac_sha256_hex(
            self.db.signing_secret,
            f"{tenant_id}|{cursor_id}|{alert_id}|{clean_title}|{clean_body}|{now}",
        )

        with self.db.connect() as conn:
            cursor_row = conn.execute(
                f"""
                SELECT cursor_id FROM {_CURSORS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                """,
                (tenant_id, cursor_id),
            ).fetchone()
            if cursor_row is None:
                raise ResourceNotFoundError(
                    f"Sync cursor '{cursor_id}' not found for tenant '{tenant_id}'."
                )
            conn.execute(
                f"""
                INSERT INTO {_ALERTS_TABLE} (
                    alert_id, cursor_id, tenant_id, actor_id,
                    title, body, signature_hmac, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'dispatched', ?)
                """,
                (
                    alert_id,
                    cursor_id,
                    tenant_id,
                    actor_id,
                    clean_title,
                    clean_body,
                    signature_hmac,
                    now,
                ),
            )

        alert = {
            "alert_id": alert_id,
            "cursor_id": cursor_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "title": clean_title,
            "body": clean_body,
            "signature_hmac": signature_hmac,
            "status": "dispatched",
            "created_at": now,
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="dispatch_push_alert",
            resource_id=alert_id,
            units=1.0,
            metadata={"cursor_id": cursor_id, "title": clean_title},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"cursor/{cursor_id}/alert/{alert_id}",
            data={
                "action": "push_alert_dispatched",
                "alert_id": alert_id,
                "cursor_id": cursor_id,
                "title": clean_title,
                "signature_hmac": signature_hmac,
            },
        )
        return alert

    def delete_cursor(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cursor_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT version FROM {_CURSORS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                """,
                (tenant_id, cursor_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Sync cursor '{cursor_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for cursor '{cursor_id}': expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )
            alert_cur = conn.execute(
                f"""
                DELETE FROM {_ALERTS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ?
                """,
                (tenant_id, cursor_id),
            )
            deleted_alerts = alert_cur.rowcount
            cur = conn.execute(
                f"""
                DELETE FROM {_CURSORS_TABLE}
                WHERE tenant_id = ? AND cursor_id = ? AND version = ?
                """,
                (tenant_id, cursor_id, expected_version),
            )
            if cur.rowcount != 1:
                raise OptimisticLockError(
                    f"Version conflict while deleting cursor '{cursor_id}'.",
                    current_version=current_version,
                )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_cursor",
            resource_id=cursor_id,
            units=1.0,
            metadata={"deleted_alerts": deleted_alerts},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"cursor/{cursor_id}",
            data={
                "action": "cursor_deleted",
                "cursor_id": cursor_id,
                "deleted_alerts": deleted_alerts,
            },
        )
        return {
            "deleted": True,
            "cursor_id": cursor_id,
            "deleted_alerts": deleted_alerts,
        }
