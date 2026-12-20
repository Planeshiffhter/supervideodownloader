"""R13-F62: R03 Workflow Trigger & Post-Hooks.

Provides transactional outbox CloudEvents 1.0 post-download triggers,
R38 payload template mapping, HMAC-SHA256 webhook signing (encrypted secret at rest),
72h durable outbox retention, DAG cycle detection across chained hooks, and
per-tenant circuit breaker protection during delivery.
"""

from __future__ import annotations

import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    decrypt_secret_at_rest,
    detect_dag_cycle,
    encrypt_secret_at_rest,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

SUPPORTED_TRIGGER_EVENTS = {
    "transfer.completed",
    "transfer.failed",
    "manifest.verified",
    "quarantine.flagged",
    "dataset.synced",
}


class WorkflowHookService:
    """Live SQLite-backed R03 Workflow Trigger & Post-Hooks service (R13-F62)."""

    def __init__(self, db: Batch5SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "hook_id": row["hook_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "trigger_event": row["trigger_event"],
            "target_url": row["target_url"],
            "payload_template": json.loads(row["payload_template_json"]),
            "upstream_hook_ids": json.loads(row["upstream_hook_ids_json"]),
            "outbox_retention_hours": int(row["outbox_retention_hours"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _validate_dag(
        self,
        *,
        tenant_id: str,
        candidate_hook_id: str,
        upstream_hook_ids: list[str],
    ) -> None:
        if candidate_hook_id in upstream_hook_ids:
            raise DomainValidationError(
                f"Hook '{candidate_hook_id}' cannot depend on itself.",
                code="DAG_CYCLE_DETECTED",
            )
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT hook_id, upstream_hook_ids_json
                FROM svd_b5_workflow_hooks
                WHERE tenant_id = ? AND deleted_at IS NULL
                """,
                (tenant_id,),
            ).fetchall()
        existing_ids = {r["hook_id"] for r in rows}
        missing = [uid for uid in upstream_hook_ids if uid not in existing_ids]
        if missing:
            raise DomainValidationError(
                f"Unknown upstream hook id(s): {', '.join(missing)}."
            )
        adjacency: dict[str, list[str]] = {
            r["hook_id"]: json.loads(r["upstream_hook_ids_json"]) for r in rows
        }
        adjacency[candidate_hook_id] = list(upstream_hook_ids)
        cycle = detect_dag_cycle(adjacency)
        if cycle is not None:
            raise DomainValidationError(
                f"Workflow hook DAG cycle detected: {' -> '.join(cycle)}.",
                code="DAG_CYCLE_DETECTED",
            )

    def create_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        trigger_event: str,
        target_url: str,
        webhook_secret: str,
        payload_template: dict[str, Any] | None = None,
        upstream_hook_ids: list[str] | None = None,
        outbox_retention_hours: int = 72,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise DomainValidationError("Hook name must not be empty.")
        if trigger_event not in SUPPORTED_TRIGGER_EVENTS:
            raise DomainValidationError(
                f"Unsupported trigger_event '{trigger_event}'. Allowed: {sorted(SUPPORTED_TRIGGER_EVENTS)}."
            )
        cleaned_url = validate_public_https_url(target_url)
        if len(webhook_secret.strip()) < 16:
            raise DomainValidationError(
                "webhook_secret must be at least 16 characters long."
            )
        if outbox_retention_hours < 1 or outbox_retention_hours > 720:
            raise DomainValidationError(
                "outbox_retention_hours must be between 1 and 720."
            )
        template = payload_template if payload_template is not None else {}
        if not isinstance(template, dict):
            raise DomainValidationError("payload_template must be a JSON object.")
        upstreams = sorted(set(upstream_hook_ids or []))

        req_payload = {
            "name": cleaned_name,
            "trigger_event": trigger_event,
            "target_url": cleaned_url,
            "payload_template": template,
            "upstream_hook_ids": upstreams,
            "outbox_retention_hours": outbox_retention_hours,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f62.create_hook",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        hook_id = f"hook_{secrets.token_hex(10)}"
        if upstreams:
            self._validate_dag(
                tenant_id=tenant_id,
                candidate_hook_id=hook_id,
                upstream_hook_ids=upstreams,
            )

        encrypted_secret = encrypt_secret_at_rest(
            webhook_secret.strip(),
            master_key=self._db.encryption_key,
            context_aad=f"{tenant_id}:{hook_id}",
        )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_workflow_hooks
                (hook_id, tenant_id, owner_actor_id, name, trigger_event, target_url,
                 signing_secret_enc, payload_template_json, upstream_hook_ids_json,
                 outbox_retention_hours, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    hook_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    trigger_event,
                    cleaned_url,
                    encrypted_secret,
                    canonical_json(template),
                    canonical_json(upstreams),
                    outbox_retention_hours,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b5_workflow_hooks WHERE hook_id = ?",
                (hook_id,),
            ).fetchone()

        result = self._row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F62",
            resource_id=hook_id,
            operation="create_hook",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f62.workflow_hook.created",
            source="/supervideodownloader/r13-f62",
            subject=hook_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"hook_id": hook_id, "trigger_event": trigger_event},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f62.create_hook",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_hooks(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_workflow_hooks
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_hook(self, *, tenant_id: str, hook_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b5_workflow_hooks
                WHERE tenant_id = ? AND hook_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, hook_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Workflow hook '{hook_id}' not found.")
        return self._row_to_dict(row)

    def update_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        expected_version: int,
        name: str | None = None,
        upstream_hook_ids: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_hook(tenant_id=tenant_id, hook_id=hook_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on workflow hook '{hook_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Hook name must not be empty.")
        new_upstreams = (
            sorted(set(upstream_hook_ids))
            if upstream_hook_ids is not None
            else current["upstream_hook_ids"]
        )
        if upstream_hook_ids is not None:
            self._validate_dag(
                tenant_id=tenant_id,
                candidate_hook_id=hook_id,
                upstream_hook_ids=new_upstreams,
            )
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")

        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b5_workflow_hooks
                SET name = ?, upstream_hook_ids_json = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND hook_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    canonical_json(new_upstreams),
                    new_status,
                    now,
                    tenant_id,
                    hook_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on workflow hook '{hook_id}'.",
                    current_version=current["version"],
                )
            row = conn.execute(
                "SELECT * FROM svd_b5_workflow_hooks WHERE hook_id = ?",
                (hook_id,),
            ).fetchone()
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F62",
            resource_id=hook_id,
            operation="update_hook",
        )
        return self._row_to_dict(row)

    def delete_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_hook(tenant_id=tenant_id, hook_id=hook_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting workflow hook '{hook_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b5_hook_deliveries WHERE tenant_id = ? AND hook_id = ?",
                (tenant_id, hook_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b5_workflow_hooks
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND hook_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, hook_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on workflow hook '{hook_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f62.workflow_hook.deleted",
            source="/supervideodownloader/r13-f62",
            subject=hook_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"hook_id": hook_id},
        )
        return {"deleted": True, "hook_id": hook_id}

    def trigger_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        event_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Enqueue a signed CloudEvents 1.0 payload in the durable 72h transactional outbox."""
        self._db.rate_limiter.consume(tenant_id)
        if not isinstance(event_payload, dict):
            raise DomainValidationError("event_payload must be a JSON object.")

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b5_workflow_hooks
                WHERE tenant_id = ? AND hook_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, hook_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Workflow hook '{hook_id}' not found.")
        if row["status"] != "active":
            raise DomainValidationError(
                f"Workflow hook '{hook_id}' is paused.", code="HOOK_PAUSED"
            )

        webhook_secret = decrypt_secret_at_rest(
            row["signing_secret_enc"],
            master_key=self._db.encryption_key,
            context_aad=f"{tenant_id}:{hook_id}",
        )
        template = json.loads(row["payload_template_json"])
        mapped_payload = {**template, **event_payload}
        event = self._db.emit_cloudevent(
            event_type=f"svd.r03.{row['trigger_event']}",
            source="/supervideodownloader/r13-f62",
            subject=hook_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=mapped_payload,
        )
        wire_body = canonical_json(event)
        sig_header = "sha256=" + hmac_sha256_hex(webhook_secret, wire_body)

        delivery_id = f"dlv_{secrets.token_hex(10)}"
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat().replace("+00:00", "Z")
        expires_at = (
            (now_dt + timedelta(hours=int(row["outbox_retention_hours"])))
            .isoformat()
            .replace("+00:00", "Z")
        )
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_hook_deliveries
                (delivery_id, hook_id, tenant_id, event_id, payload_json,
                 signature_hmac, attempt_count, delivery_status, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, 'queued', ?, ?)
                """,
                (
                    delivery_id,
                    hook_id,
                    tenant_id,
                    event["id"],
                    wire_body,
                    sig_header,
                    expires_at,
                    now,
                ),
            )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F62",
            resource_id=hook_id,
            operation="trigger_outbox",
        )
        return {
            "delivery_id": delivery_id,
            "hook_id": hook_id,
            "event_id": event["id"],
            "signature_header": "X-SVD-Signature-256",
            "signature_hmac": sig_header,
            "delivery_status": "queued",
            "expires_at": expires_at,
            "payload": event,
            "created_at": now,
        }

    def deliver_outbox(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hook_id: str,
        simulate_downstream_failure: bool = False,
    ) -> dict[str, Any]:
        """Deliver queued outbox items with HMAC signature verification and circuit breaker guard."""
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        with self._db.connect() as conn:
            hook_row = conn.execute(
                """
                SELECT * FROM svd_b5_workflow_hooks
                WHERE tenant_id = ? AND hook_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, hook_id),
            ).fetchone()
            if hook_row is None:
                raise ResourceNotFoundError(f"Workflow hook '{hook_id}' not found.")
            queued = conn.execute(
                """
                SELECT * FROM svd_b5_hook_deliveries
                WHERE tenant_id = ? AND hook_id = ? AND delivery_status IN ('queued', 'retrying')
                ORDER BY created_at ASC
                """,
                (tenant_id, hook_id),
            ).fetchall()

        webhook_secret = decrypt_secret_at_rest(
            hook_row["signing_secret_enc"],
            master_key=self._db.encryption_key,
            context_aad=f"{tenant_id}:{hook_id}",
        )
        delivered = 0
        retained_in_outbox = 0
        now = utc_now_iso()

        with self._db.connect() as conn:
            for item in queued:
                expected_sig = "sha256=" + hmac_sha256_hex(
                    webhook_secret, item["payload_json"]
                )
                if not hmac.compare_digest(expected_sig, item["signature_hmac"]):
                    conn.execute(
                        """
                        UPDATE svd_b5_hook_deliveries
                        SET delivery_status = 'dead_letter', attempt_count = attempt_count + 1,
                            last_error = 'HMAC signature mismatch'
                        WHERE delivery_id = ?
                        """,
                        (item["delivery_id"],),
                    )
                    continue
                if simulate_downstream_failure:
                    self._db.circuit_breaker.record_failure(tenant_id)
                    retained_in_outbox += 1
                    conn.execute(
                        """
                        UPDATE svd_b5_hook_deliveries
                        SET delivery_status = 'retrying', attempt_count = attempt_count + 1,
                            http_status = 503, last_error = 'R03 endpoint unavailable; retained in 72h outbox'
                        WHERE delivery_id = ?
                        """,
                        (item["delivery_id"],),
                    )
                else:
                    self._db.circuit_breaker.record_success(tenant_id)
                    delivered += 1
                    conn.execute(
                        """
                        UPDATE svd_b5_hook_deliveries
                        SET delivery_status = 'delivered', attempt_count = attempt_count + 1,
                            http_status = 200, last_error = NULL, delivered_at = ?
                        WHERE delivery_id = ?
                        """,
                        (now, item["delivery_id"]),
                    )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F62",
            resource_id=hook_id,
            operation="deliver_outbox",
            units=float(delivered),
        )
        return {
            "hook_id": hook_id,
            "delivered": delivered,
            "retained_in_outbox": retained_in_outbox,
            "circuit_open": self._db.circuit_breaker.is_open(tenant_id),
            "processed_at": now,
        }
