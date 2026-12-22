"""Feature R13-F07: Automated Post-Download Media Hooks (Batch 10, Tracker #1 4-layer prod upgrade)."""

from __future__ import annotations

import json
import secrets
import sqlite3
from contextlib import closing
from typing import Any

from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F07"
EVENT_TYPE = "com.aether.r13.automated_post_download_media_hooks.v1"
EVENT_SOURCE = "urn:aether:supervideodownloader:r13-f07:post-download-hooks"
ALLOWED_STATUSES = frozenset({"active", "paused", "disabled"})
BASE_BACKOFF_MS = 250
MIN_RETRIES = 0
MAX_RETRIES = 10


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_trigger_events(trigger_events: list[str]) -> list[str]:
    if not isinstance(trigger_events, list) or not trigger_events:
        raise DomainValidationError(
            "trigger_events must be a non-empty list of event names."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for item in trigger_events:
        if not isinstance(item, str) or not item.strip():
            raise DomainValidationError(
                "Each trigger event must be a non-empty string."
            )
        cleaned = item.strip()
        if cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)
    return normalized


def _validate_max_retries(max_retries: int) -> int:
    if isinstance(max_retries, bool) or not isinstance(max_retries, int):
        raise DomainValidationError("max_retries must be an integer between 0 and 10.")
    if not (MIN_RETRIES <= max_retries <= MAX_RETRIES):
        raise DomainValidationError("max_retries must be between 0 and 10 inclusive.")
    return max_retries


def _validate_status(status: str) -> str:
    cleaned = _validate_non_empty(status, "status").lower()
    if cleaned not in ALLOWED_STATUSES:
        allowed = ", ".join(sorted(ALLOWED_STATUSES))
        raise DomainValidationError(
            f"Invalid status '{status}'. Allowed values: {allowed}."
        )
    return cleaned


def _compute_backoff_ms(transient_failures: int) -> int:
    if transient_failures <= 0:
        return 0
    return BASE_BACKOFF_MS * (2 ** (transient_failures - 1))


def _serialize_hook(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "idempotency_key": row["idempotency_key"],
        "hook_name": row["hook_name"],
        "webhook_url": row["webhook_url"],
        "trigger_events": json.loads(row["trigger_events_json"]),
        "max_retries": row["max_retries"],
        "status": row["status"],
        "payload": json.loads(row["payload_json"]),
        "audit_checksum": row["audit_checksum"],
        "version": row["version"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_delivery(
    row: sqlite3.Row, *, deduplicated: bool = False
) -> dict[str, Any]:
    return {
        "delivery_id": row["delivery_id"],
        "hook_id": row["hook_id"],
        "tenant_id": row["tenant_id"],
        "delivery_key": row["delivery_key"],
        "event_name": row["event_name"],
        "attempt_count": row["attempt_count"],
        "backoff_ms": row["backoff_ms"],
        "signature_hmac": row["signature_hmac"],
        "status": row["status"],
        "created_at": row["created_at"],
        "deduplicated": deduplicated,
    }


class PostDownloadHooksService:
    """Tenant-isolated service for automated post-download media hooks and deliveries."""

    def __init__(self, db: Batch10SqliteDatabase) -> None:
        self.db = db

    def create_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_name: str,
        webhook_url: str,
        trigger_events: list[str],
        max_retries: int = 3,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        self.db.rate_limiter.consume(clean_tenant)
        self.db.circuit_breaker.check(clean_tenant)

        clean_name = _validate_non_empty(hook_name, "hook_name")
        clean_url = validate_public_https_url(webhook_url)
        clean_events = _validate_trigger_events(trigger_events)
        clean_retries = _validate_max_retries(max_retries)

        req_payload = {
            "hook_name": clean_name,
            "webhook_url": clean_url,
            "trigger_events": clean_events,
            "max_retries": clean_retries,
        }
        cached = self.db.check_idempotency(
            tenant_id=clean_tenant,
            scope=f"{FEATURE_ID}:create_hook",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        hook_id = f"hook_{secrets.token_hex(12)}"
        now = utc_now_iso()
        events_json = canonical_json(clean_events)
        payload_json = canonical_json(req_payload)
        checksum = sha256_hex(
            canonical_json(
                {
                    "id": hook_id,
                    "tenant_id": clean_tenant,
                    "hook_name": clean_name,
                    "webhook_url": clean_url,
                    "trigger_events": clean_events,
                    "max_retries": clean_retries,
                    "status": "active",
                    "version": 1,
                }
            ).encode()
        )

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_core_f07_state_f07
                (id, tenant_id, idempotency_key, hook_name, webhook_url, trigger_events_json,
                 max_retries, status, payload_json, audit_checksum, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    hook_id,
                    clean_tenant,
                    idempotency_key,
                    clean_name,
                    clean_url,
                    events_json,
                    clean_retries,
                    payload_json,
                    checksum,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM supervideodownloader_core_f07_state_f07 WHERE id = ? AND tenant_id = ?",
                (hook_id, clean_tenant),
            ).fetchone()

        assert row is not None
        response = _serialize_hook(row)
        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=hook_id,
            operation="create_hook",
            units=1.0,
            unit_kind="ops",
            metadata={
                "trigger_event_count": len(clean_events),
                "max_retries": clean_retries,
            },
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=hook_id,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={"action": "created", "hook_id": hook_id, "hook_name": clean_name},
        )
        self.db.save_idempotency(
            tenant_id=clean_tenant,
            scope=f"{FEATURE_ID}:create_hook",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=response,
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return 201, response

    def list_hooks(self, *, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        self.db.rate_limiter.consume(clean_tenant)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f07_state_f07
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (clean_tenant,),
            ).fetchall()
        return [_serialize_hook(row) for row in rows]

    def get_hook(self, *, tenant_id: str, hook_id: str) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_hook_id = _validate_non_empty(hook_id, "hook_id")
        self.db.rate_limiter.consume(clean_tenant)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f07_state_f07
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Hook '{clean_hook_id}' not found for tenant '{clean_tenant}'."
                )
            delivery_rows = conn.execute(
                """
                SELECT * FROM svd_b10_f07_hook_deliveries
                WHERE hook_id = ? AND tenant_id = ?
                ORDER BY created_at DESC, delivery_id DESC
                """,
                (clean_hook_id, clean_tenant),
            ).fetchall()
        result = _serialize_hook(row)
        result["deliveries"] = [_serialize_delivery(d) for d in delivery_rows]
        return result

    def update_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        expected_version: int,
        max_retries: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_hook_id = _validate_non_empty(hook_id, "hook_id")
        self.db.rate_limiter.consume(clean_tenant)
        self.db.circuit_breaker.check(clean_tenant)

        if max_retries is None and status is None:
            raise DomainValidationError(
                "At least one of max_retries or status must be provided."
            )
        new_retries = (
            _validate_max_retries(max_retries) if max_retries is not None else None
        )
        new_status = _validate_status(status) if status is not None else None

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f07_state_f07
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Hook '{clean_hook_id}' not found for tenant '{clean_tenant}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Hook '{clean_hook_id}' version conflict: expected {expected_version}, "
                    f"found {current_version}.",
                    current_version=current_version,
                )

            resolved_retries = (
                new_retries if new_retries is not None else row["max_retries"]
            )
            resolved_status = new_status if new_status is not None else row["status"]
            next_version = current_version + 1
            now = utc_now_iso()
            trigger_events = json.loads(row["trigger_events_json"])
            updated_payload = {
                "hook_name": row["hook_name"],
                "webhook_url": row["webhook_url"],
                "trigger_events": trigger_events,
                "max_retries": resolved_retries,
                "status": resolved_status,
            }
            checksum = sha256_hex(
                canonical_json(
                    {
                        "id": clean_hook_id,
                        "tenant_id": clean_tenant,
                        "hook_name": row["hook_name"],
                        "webhook_url": row["webhook_url"],
                        "trigger_events": trigger_events,
                        "max_retries": resolved_retries,
                        "status": resolved_status,
                        "version": next_version,
                    }
                ).encode()
            )
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_core_f07_state_f07
                SET max_retries = ?, status = ?, payload_json = ?, audit_checksum = ?,
                    version = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    resolved_retries,
                    resolved_status,
                    canonical_json(updated_payload),
                    checksum,
                    next_version,
                    now,
                    clean_hook_id,
                    clean_tenant,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM supervideodownloader_core_f07_state_f07 "
                    "WHERE id = ? AND tenant_id = ?",
                    (clean_hook_id, clean_tenant),
                ).fetchone()
                actual_version = (
                    int(latest["version"]) if latest is not None else current_version
                )
                raise OptimisticLockError(
                    f"Hook '{clean_hook_id}' version conflict during update.",
                    current_version=actual_version,
                )
            updated_row = conn.execute(
                "SELECT * FROM supervideodownloader_core_f07_state_f07 "
                "WHERE id = ? AND tenant_id = ?",
                (clean_hook_id, clean_tenant),
            ).fetchone()

        assert updated_row is not None
        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_hook_id,
            operation="update_hook",
            units=1.0,
            unit_kind="ops",
            metadata={"max_retries": resolved_retries, "status": resolved_status},
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=clean_hook_id,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "action": "updated",
                "hook_id": clean_hook_id,
                "version": next_version,
                "max_retries": resolved_retries,
                "status": resolved_status,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return _serialize_hook(updated_row)

    def dispatch_delivery(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        delivery_key: str,
        event_name: str,
        payload: dict[str, Any],
        simulate_transient_failures: int = 0,
    ) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_hook_id = _validate_non_empty(hook_id, "hook_id")
        clean_delivery_key = _validate_non_empty(delivery_key, "delivery_key")
        clean_event_name = _validate_non_empty(event_name, "event_name")
        if (
            isinstance(simulate_transient_failures, bool)
            or not isinstance(simulate_transient_failures, int)
            or simulate_transient_failures < 0
        ):
            raise DomainValidationError(
                "simulate_transient_failures must be a non-negative integer."
            )

        self.db.rate_limiter.consume(clean_tenant)
        self.db.circuit_breaker.check(clean_tenant)

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hook_row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f07_state_f07
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            ).fetchone()
            if hook_row is None:
                raise ResourceNotFoundError(
                    f"Hook '{clean_hook_id}' not found for tenant '{clean_tenant}'."
                )

            existing = conn.execute(
                """
                SELECT * FROM svd_b10_f07_hook_deliveries
                WHERE tenant_id = ? AND hook_id = ? AND delivery_key = ?
                """,
                (clean_tenant, clean_hook_id, clean_delivery_key),
            ).fetchone()
            if existing is not None:
                if existing["event_name"] != clean_event_name:
                    raise DomainValidationError(
                        "Delivery key was already used for a different event.",
                        code="DELIVERY_KEY_EVENT_CONFLICT",
                    )
                return _serialize_delivery(existing, deduplicated=True)

            if hook_row["status"] != "active":
                raise DomainValidationError(
                    "New deliveries require an active hook.", code="HOOK_NOT_ACTIVE"
                )
            if clean_event_name not in json.loads(hook_row["trigger_events_json"]):
                raise DomainValidationError(
                    "Event is not configured for this hook.",
                    code="HOOK_EVENT_NOT_CONFIGURED",
                )

            max_retries = int(hook_row["max_retries"])
            failed = simulate_transient_failures > max_retries
            effective_failures = min(simulate_transient_failures, max_retries + 1)
            attempt_count = (
                max_retries + 1 if failed else simulate_transient_failures + 1
            )
            backoff_ms = _compute_backoff_ms(effective_failures)
            delivery_status = "failed" if failed else "delivered"

            delivery_id = f"dlv_{secrets.token_hex(12)}"
            now = utc_now_iso()
            envelope_data = {
                "hook_id": clean_hook_id,
                "delivery_id": delivery_id,
                "delivery_key": clean_delivery_key,
                "event_name": clean_event_name,
                "payload": payload,
            }
            sig_input = (
                f"1.0|{EVENT_TYPE}|{EVENT_SOURCE}|{clean_hook_id}|"
                f"{clean_tenant}|{clean_delivery_key}|{canonical_json(envelope_data)}"
            )
            signature_hmac = hmac_sha256_hex(self.db.signing_secret, sig_input)

            conn.execute(
                """
                INSERT INTO svd_b10_f07_hook_deliveries
                (delivery_id, hook_id, tenant_id, delivery_key, event_name,
                 attempt_count, backoff_ms, signature_hmac, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_id,
                    clean_hook_id,
                    clean_tenant,
                    clean_delivery_key,
                    clean_event_name,
                    attempt_count,
                    backoff_ms,
                    signature_hmac,
                    delivery_status,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b10_f07_hook_deliveries WHERE delivery_id = ?",
                (delivery_id,),
            ).fetchone()

            assert row is not None
            self.db.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_id=FEATURE_ID,
                resource_id=delivery_id,
                operation="dispatch_delivery",
                units=float(attempt_count),
                unit_kind="delivery_attempts",
                metadata={
                    "hook_id": clean_hook_id,
                    "event_name": clean_event_name,
                    "status": delivery_status,
                    "backoff_ms": backoff_ms,
                },
            )
            self.db.emit_cloudevent(
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=delivery_id,
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                data={
                    "action": "delivery_dispatched",
                    "hook_id": clean_hook_id,
                    "delivery_id": delivery_id,
                    "delivery_key": clean_delivery_key,
                    "event_name": clean_event_name,
                    "status": delivery_status,
                    "attempt_count": attempt_count,
                    "backoff_ms": backoff_ms,
                    "signature_hmac": signature_hmac,
                },
            )

        if failed:
            self.db.circuit_breaker.record_failure(clean_tenant)
        else:
            self.db.circuit_breaker.record_success(clean_tenant)
        return _serialize_delivery(row, deduplicated=False)

    def delete_hook(
        self, *, tenant_id: str, actor_id: str, hook_id: str
    ) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_hook_id = _validate_non_empty(hook_id, "hook_id")
        self.db.rate_limiter.consume(clean_tenant)

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT id FROM supervideodownloader_core_f07_state_f07
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Hook '{clean_hook_id}' not found for tenant '{clean_tenant}'."
                )
            delivery_count = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM svd_b10_f07_hook_deliveries
                WHERE hook_id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            ).fetchone()["cnt"]
            conn.execute(
                """
                DELETE FROM supervideodownloader_core_f07_state_f07
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_hook_id, clean_tenant),
            )

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_hook_id,
            operation="delete_hook",
            units=1.0,
            unit_kind="ops",
            metadata={"cascaded_deliveries": delivery_count},
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=clean_hook_id,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "action": "deleted",
                "hook_id": clean_hook_id,
                "cascaded_deliveries": delivery_count,
            },
        )
        return {
            "id": clean_hook_id,
            "tenant_id": clean_tenant,
            "deleted": True,
            "cascaded_deliveries": delivery_count,
        }
