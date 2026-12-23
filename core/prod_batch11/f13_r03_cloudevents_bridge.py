"""R13-F13: R03 CloudEvents & Durable Workflow Bridge service (Batch 11)."""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from contextlib import closing
from typing import Any

from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_dag_acyclic,
    validate_public_https_url,
    verify_hmac_sha256,
)

F13_EVENT_TYPE = "com.aether.r13.r03_cloudevents_durable_workflow_bridge.v1"
F13_FEATURE_CODE = "R13-F13"
F13_SOURCE = "urn:aether:svd:b11:r13-f13"
_ALLOWED_STATUSES = frozenset({"active", "paused", "disabled"})
F01_TYPE = "com.aether.r13.multi_stream_http_3_quic_accelerator.v1"
_LIFECYCLE_SOURCES = {
    F01_TYPE: (
        "svd_b9_cloudevents_outbox",
        "/supervideodownloader/r13-f01/multi-stream-http-3-quic-accelerator",
        frozenset({"artifact_verified_held"}),
    ),
    "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1": (
        "svd_b9_cloudevents_outbox",
        "/aether/batch9/r13-f02/resumable-blake3-fetcher",
        frozenset({"artifact_verified", "artifact_identity_backfilled"}),
    ),
    "com.aether.r13.malware_hash_quarantine_scanner.v1": (
        "svd_b10_cloudevents_outbox",
        "/aether/r13/f08/malware-quarantine-scanner",
        frozenset({"artifact.quarantined", "artifact.scanned_clean"}),
    ),
}


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _validate_retry_limit(retry_limit: int) -> int:
    if isinstance(retry_limit, bool) or not isinstance(retry_limit, int):
        raise DomainValidationError("retry_limit must be an integer between 0 and 10")
    if retry_limit < 0 or retry_limit > 10:
        raise DomainValidationError("retry_limit must be between 0 and 10 inclusive")
    return retry_limit


def _validate_status(status: str) -> str:
    cleaned = _validate_non_empty(status, "status").lower()
    if cleaned not in _ALLOWED_STATUSES:
        allowed = ", ".join(sorted(_ALLOWED_STATUSES))
        raise DomainValidationError(f"status must be one of: {allowed}")
    return cleaned


def _validate_steps_dag(
    steps_dag: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    if not isinstance(steps_dag, list) or not steps_dag:
        raise DomainValidationError("steps_dag must be a non-empty list of step dicts")

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    edges: dict[str, list[str]] = {}

    for idx, step in enumerate(steps_dag):
        if not isinstance(step, dict):
            raise DomainValidationError(f"steps_dag[{idx}] must be a dict")
        step_id = _validate_non_empty(step.get("id", ""), f"steps_dag[{idx}].id")
        if step_id in seen_ids:
            raise DomainValidationError(
                f"Duplicate step id '{step_id}' in steps_dag",
                code="DUPLICATE_DAG_NODE",
            )
        deps_raw = step.get("depends_on", [])
        if not isinstance(deps_raw, list) or any(
            not isinstance(dep, str) or not dep.strip() for dep in deps_raw
        ):
            raise DomainValidationError(
                f"steps_dag[{idx}].depends_on must be a list of non-empty strings"
            )
        deps = [dep.strip() for dep in deps_raw]
        seen_ids.add(step_id)
        edges[step_id] = deps
        entry = {k: v for k, v in step.items() if k not in {"id", "depends_on"}}
        entry["id"] = step_id
        entry["depends_on"] = deps
        normalized.append(entry)

    for step_id, deps in edges.items():
        unknown = [dep for dep in deps if dep not in seen_ids]
        if unknown:
            raise DomainValidationError(
                f"Step '{step_id}' references unknown dependencies: {unknown}",
                code="UNKNOWN_DAG_DEPENDENCY",
            )

    topo_order = validate_dag_acyclic(edges, context="workflow_bridge")
    return normalized, topo_order


class CloudEventsWorkflowBridgeService:
    """Tenant-isolated CloudEvents 1.0 & Durable Workflow Bridge service."""

    def __init__(
        self,
        db: Batch11SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = _validate_non_empty(signing_secret, "signing_secret")
        self._shared = Batch11SharedRepository(db, signing_secret=self._signing_secret)
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> str:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        self._circuit_breaker.assert_closed(clean_tenant)
        self._rate_limiter.consume(clean_tenant)
        return clean_tenant

    @staticmethod
    def _compute_audit_checksum(
        *,
        bridge_id: str,
        tenant_id: str,
        actor_id: str,
        workflow_name: str,
        trigger_event_type: str,
        target_endpoint: str,
        steps_dag: list[dict[str, Any]],
        retry_limit: int,
        status: str,
        version: int,
    ) -> str:
        material = canonical_json(
            {
                "id": bridge_id,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "workflow_name": workflow_name,
                "trigger_event_type": trigger_event_type,
                "target_endpoint": target_endpoint,
                "steps_dag": steps_dag,
                "retry_limit": retry_limit,
                "status": status,
                "version": version,
            }
        )
        return sha256_hex(material.encode("utf-8"))

    @staticmethod
    def _row_to_bridge(row: sqlite3.Row) -> dict[str, Any]:
        steps_dag = json.loads(row["steps_dag_json"])
        payload_data = json.loads(row["payload_json"])
        topo_order = payload_data.get("topo_order")
        if not isinstance(topo_order, list):
            edges = {step["id"]: step.get("depends_on", []) for step in steps_dag}
            topo_order = validate_dag_acyclic(edges, context="workflow_bridge")
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "workflow_name": row["workflow_name"],
            "trigger_event_type": row["trigger_event_type"],
            "target_endpoint": row["target_endpoint"],
            "steps_dag": steps_dag,
            "topo_order": topo_order,
            "retry_limit": int(row["retry_limit"]),
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> dict[str, Any]:
        output_data = json.loads(row["output_json"])
        return {
            "id": row["id"],
            "bridge_id": row["bridge_id"],
            "tenant_id": row["tenant_id"],
            "event_id": row["event_id"],
            "event_type": row["event_type"],
            "run_status": row["run_status"],
            "envelope_hmac": row["envelope_hmac"],
            "execution_order": output_data.get("execution_order", []),
            "created_at": row["created_at"],
        }

    def _fetch_bridge_row(
        self, conn: sqlite3.Connection, tenant_id: str, bridge_id: str
    ) -> sqlite3.Row:
        row = conn.execute(
            """
            SELECT * FROM supervideodownloader_cloudevents_outbox_f13
            WHERE tenant_id = ? AND id = ?
            """,
            (tenant_id, bridge_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Bridge '{bridge_id}' not found for tenant '{tenant_id}'"
            )
        return row

    def create_bridge(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        workflow_name: str,
        trigger_event_type: str,
        target_endpoint: str,
        steps_dag: list[dict[str, Any]],
        retry_limit: int = 3,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_name = _validate_non_empty(workflow_name, "workflow_name")
        clean_trigger = _validate_non_empty(trigger_event_type, "trigger_event_type")
        clean_endpoint = validate_public_https_url(
            target_endpoint, field_name="target_endpoint"
        )
        normalized_dag, topo_order = _validate_steps_dag(steps_dag)
        clean_retry = _validate_retry_limit(retry_limit)

        req_payload = {
            "actor_id": clean_actor,
            "workflow_name": clean_name,
            "trigger_event_type": clean_trigger,
            "target_endpoint": clean_endpoint,
            "steps_dag": normalized_dag,
            "retry_limit": clean_retry,
        }
        hit = self._shared.check_idempotency(
            tenant_id=clean_tenant,
            scope="f13.create_bridge",
            idempotency_key=idempotency_key,
            payload=req_payload,
        )
        if hit is not None:
            return hit.response

        bridge_id = f"brg_{secrets.token_hex(12)}"
        now = utc_now_iso()
        version = 1
        status = "active"
        audit_checksum = self._compute_audit_checksum(
            bridge_id=bridge_id,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            workflow_name=clean_name,
            trigger_event_type=clean_trigger,
            target_endpoint=clean_endpoint,
            steps_dag=normalized_dag,
            retry_limit=clean_retry,
            status=status,
            version=version,
        )
        payload_json = canonical_json({"topo_order": topo_order})

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_cloudevents_outbox_f13 (
                    id, tenant_id, actor_id, workflow_name, trigger_event_type,
                    target_endpoint, steps_dag_json, retry_limit, status,
                    version, audit_checksum, payload_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bridge_id,
                    clean_tenant,
                    clean_actor,
                    clean_name,
                    clean_trigger,
                    clean_endpoint,
                    canonical_json(normalized_dag),
                    clean_retry,
                    status,
                    version,
                    audit_checksum,
                    payload_json,
                    now,
                    now,
                ),
            )
            conn.commit()
            row = self._fetch_bridge_row(conn, clean_tenant, bridge_id)

        result = self._row_to_bridge(row)
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F13_EVENT_TYPE,
            source=F13_SOURCE,
            subject=f"bridge/{bridge_id}",
            data={
                "action": "bridge.created",
                "bridge_id": bridge_id,
                "workflow_name": clean_name,
                "trigger_event_type": clean_trigger,
                "topo_order": topo_order,
                "version": version,
            },
        )
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F13_FEATURE_CODE,
            operation="create_bridge",
            units=1.0,
            cost_micro_usd=500,
            metadata={"bridge_id": bridge_id, "step_count": len(normalized_dag)},
        )
        self._shared.save_idempotency(
            tenant_id=clean_tenant,
            scope="f13.create_bridge",
            idempotency_key=idempotency_key,
            payload=req_payload,
            response=result,
            status_code=201,
        )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def list_bridges(self, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_cloudevents_outbox_f13
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (clean_tenant,),
            ).fetchall()
        return [self._row_to_bridge(r) for r in rows]

    def get_bridge(self, tenant_id: str, bridge_id: str) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_bridge = _validate_non_empty(bridge_id, "bridge_id")
        with self._db.connect() as conn:
            row = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
        return self._row_to_bridge(row)

    def update_bridge(
        self,
        tenant_id: str,
        actor_id: str,
        bridge_id: str,
        *,
        expected_version: int,
        target_endpoint: str | None = None,
        steps_dag: list[dict[str, Any]] | None = None,
        retry_limit: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_bridge = _validate_non_empty(bridge_id, "bridge_id")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int):
            raise DomainValidationError("expected_version must be an integer")

        with self._db.connect() as conn:
            existing = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on bridge '{clean_bridge}': "
                    f"expected {expected_version}, found {current_version}",
                    current_version=current_version,
                )

            new_endpoint = (
                validate_public_https_url(target_endpoint, field_name="target_endpoint")
                if target_endpoint is not None
                else existing["target_endpoint"]
            )
            if steps_dag is not None:
                new_dag, new_topo = _validate_steps_dag(steps_dag)
            else:
                new_dag = json.loads(existing["steps_dag_json"])
                new_topo = json.loads(existing["payload_json"]).get("topo_order") or []
            new_retry = (
                _validate_retry_limit(retry_limit)
                if retry_limit is not None
                else int(existing["retry_limit"])
            )
            new_status = (
                _validate_status(status) if status is not None else existing["status"]
            )
            new_version = current_version + 1
            now = utc_now_iso()
            audit_checksum = self._compute_audit_checksum(
                bridge_id=clean_bridge,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                workflow_name=existing["workflow_name"],
                trigger_event_type=existing["trigger_event_type"],
                target_endpoint=new_endpoint,
                steps_dag=new_dag,
                retry_limit=new_retry,
                status=new_status,
                version=new_version,
            )
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_cloudevents_outbox_f13
                SET actor_id = ?,
                    target_endpoint = ?,
                    steps_dag_json = ?,
                    retry_limit = ?,
                    status = ?,
                    version = ?,
                    audit_checksum = ?,
                    payload_json = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    clean_actor,
                    new_endpoint,
                    canonical_json(new_dag),
                    new_retry,
                    new_status,
                    new_version,
                    audit_checksum,
                    canonical_json({"topo_order": new_topo}),
                    now,
                    clean_bridge,
                    clean_tenant,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
                raise OptimisticLockError(
                    f"Version conflict on bridge '{clean_bridge}': "
                    f"expected {expected_version}, found {int(latest['version'])}",
                    current_version=int(latest["version"]),
                )
            conn.commit()
            updated = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)

        result = self._row_to_bridge(updated)
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F13_EVENT_TYPE,
            source=F13_SOURCE,
            subject=f"bridge/{clean_bridge}",
            data={
                "action": "bridge.updated",
                "bridge_id": clean_bridge,
                "status": new_status,
                "topo_order": new_topo,
                "version": new_version,
            },
        )
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F13_FEATURE_CODE,
            operation="update_bridge",
            units=1.0,
            cost_micro_usd=200,
            metadata={"bridge_id": clean_bridge, "version": new_version},
        )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def delete_bridge(
        self,
        tenant_id: str,
        actor_id: str,
        bridge_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_bridge = _validate_non_empty(bridge_id, "bridge_id")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int):
            raise DomainValidationError("expected_version must be an integer")

        with self._db.connect() as conn:
            existing = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on bridge '{clean_bridge}': "
                    f"expected {expected_version}, found {current_version}",
                    current_version=current_version,
                )
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_cloudevents_outbox_f13
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (clean_bridge, clean_tenant, expected_version),
            )
            if cursor.rowcount == 0:
                latest = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
                raise OptimisticLockError(
                    f"Version conflict on bridge '{clean_bridge}': "
                    f"expected {expected_version}, found {int(latest['version'])}",
                    current_version=int(latest["version"]),
                )
            conn.commit()

        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F13_EVENT_TYPE,
            source=F13_SOURCE,
            subject=f"bridge/{clean_bridge}",
            data={
                "action": "bridge.deleted",
                "bridge_id": clean_bridge,
                "deleted_version": expected_version,
            },
        )
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F13_FEATURE_CODE,
            operation="delete_bridge",
            units=1.0,
            cost_micro_usd=100,
            metadata={"bridge_id": clean_bridge},
        )
        self._circuit_breaker.record_success(clean_tenant)
        return {
            "deleted": True,
            "id": clean_bridge,
            "tenant_id": clean_tenant,
            "version": expected_version,
        }

    def dispatch_event(
        self,
        tenant_id: str,
        actor_id: str,
        bridge_id: str,
        *,
        event_type: str,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_bridge = _validate_non_empty(bridge_id, "bridge_id")
        clean_event_type = _validate_non_empty(event_type, "event_type")
        if not isinstance(payload, dict):
            raise DomainValidationError("payload must be a dict")

        req_payload = {
            "actor_id": clean_actor,
            "bridge_id": clean_bridge,
            "event_type": clean_event_type,
            "payload": payload,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope=f"f13.dispatch_event:{clean_bridge}",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response

            bridge_row = self._fetch_bridge_row(conn, clean_tenant, clean_bridge)
            bridge = self._row_to_bridge(bridge_row)

            if bridge["status"] != "active":
                raise DomainValidationError(
                    f"Bridge '{clean_bridge}' is '{bridge['status']}' and cannot dispatch",
                    code="BRIDGE_NOT_ACTIVE",
                )
            if not hmac.compare_digest(clean_event_type, bridge["trigger_event_type"]):
                raise DomainValidationError(
                    f"event_type '{clean_event_type}' does not match bridge "
                    f"trigger_event_type '{bridge['trigger_event_type']}'",
                    code="TRIGGER_EVENT_MISMATCH",
                )

            execution_order = list(bridge["topo_order"])
            event_data = {
                "action": "workflow.dispatched",
                "bridge_id": clean_bridge,
                "workflow_name": bridge["workflow_name"],
                "trigger_event_type": clean_event_type,
                "execution_order": execution_order,
                "payload": payload,
            }
            cloudevent = self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=clean_tenant,
                event_type=F13_EVENT_TYPE,
                source=F13_SOURCE,
                subject=f"bridge/{clean_bridge}",
                data=event_data,
            )
            event_id = cloudevent["id"]
            sig_input = (
                f"1.0|{event_id}|{clean_tenant}|{F13_EVENT_TYPE}|{F13_SOURCE}|"
                f"bridge/{clean_bridge}|{cloudevent['time']}|{canonical_json(event_data)}"
            )
            envelope_hmac = cloudevent["signature_hmac"]
            if not verify_hmac_sha256(self._signing_secret, sig_input, envelope_hmac):
                envelope_hmac = hmac_sha256_hex(self._signing_secret, sig_input)

            run_id = f"run_{secrets.token_hex(12)}"
            created_at = utc_now_iso()
            run_status = "completed"
            output_json = canonical_json(
                {
                    "execution_order": execution_order,
                    "dispatched_event_type": clean_event_type,
                }
            )

            conn.execute(
                """
                INSERT INTO svd_b11_f13_workflow_runs (
                    id, bridge_id, tenant_id, event_id, event_type,
                    attempt_count, run_status, envelope_hmac, output_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    clean_bridge,
                    clean_tenant,
                    event_id,
                    clean_event_type,
                    1,
                    run_status,
                    envelope_hmac,
                    output_json,
                    created_at,
                ),
            )
            run_row = conn.execute(
                "SELECT * FROM svd_b11_f13_workflow_runs WHERE id = ? AND tenant_id = ?",
                (run_id, clean_tenant),
            ).fetchone()
            result = self._row_to_run(run_row)
            self._shared.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F13_FEATURE_CODE,
                operation="dispatch_event",
                units=float(len(execution_order)),
                cost_micro_usd=250 * len(execution_order),
                metadata={
                    "bridge_id": clean_bridge,
                    "run_id": run_id,
                    "event_id": event_id,
                },
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope=f"f13.dispatch_event:{clean_bridge}",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def poll_lifecycle(
        self, tenant_id: str, bridge_id: str, *, expected_version: int, limit: int = 20
    ) -> dict[str, int]:
        """Consume local transfer/scan outboxes into durable *queued* workflow runs.

        No external requests, execution, metering, artifact release or private
        payload forwarding occurs. The source rows remain immutable.
        """
        tenant = self._guard(tenant_id)
        bridge_id = _validate_non_empty(bridge_id, "bridge_id")
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Positive bridge version required.")
        if type(limit) is not int or not 1 <= limit <= 25:
            raise DomainValidationError("Poll limit must be between 1 and 25.")
        scope = f"f13.lifecycle_poll:{bridge_id}"
        queued = ignored = 0
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            bridge = self._row_to_bridge(
                self._fetch_bridge_row(conn, tenant, bridge_id)
            )
            if bridge["version"] != expected_version:
                raise OptimisticLockError(
                    "Bridge version changed.", current_version=bridge["version"]
                )
            if bridge["status"] != "active":
                raise DomainValidationError(
                    "Bridge is not active.", code="BRIDGE_NOT_ACTIVE"
                )
            event_type = bridge["trigger_event_type"]
            if event_type not in _LIFECYCLE_SOURCES:
                raise DomainValidationError("Unsupported lifecycle source.")
            table, source, actions = _LIFECYCLE_SOURCES[event_type]
            # Table is selected solely from the static allowlist. Per-source insertion
            # order and consumption receipts survive process restarts.
            rows = conn.execute(
                f"""SELECT e.* FROM {table} e WHERE e.tenant_id=? AND e.event_type=?
                   AND NOT EXISTS (SELECT 1 FROM svd_b11_idempotency_keys k
                       WHERE k.tenant_id=e.tenant_id AND k.scope=? AND k.idempotency_key=e.event_id)
                   ORDER BY e.rowid LIMIT ?""",
                (tenant, event_type, scope, limit),
            ).fetchall()
            for row in rows:
                if (
                    row["specversion"] != "1.0"
                    or row["source"] != source
                    or row["datacontenttype"] != "application/json"
                    or not verify_hmac_sha256(
                        self._signing_secret,
                        "|".join(
                            str(row[k])
                            for k in (
                                "specversion",
                                "event_id",
                                "event_type",
                                "source",
                                "subject",
                                "tenant_id",
                                "created_at",
                                "data_json",
                            )
                        ),
                        row["signature_hmac"],
                    )
                ):
                    raise DomainValidationError(
                        "Invalid lifecycle event.", code="INVALID_SOURCE_EVENT"
                    )
                try:
                    data = json.loads(row["data_json"])
                except (ValueError, TypeError) as error:
                    raise DomainValidationError("Invalid lifecycle event.") from error
                if not isinstance(data, dict):
                    raise DomainValidationError("Invalid lifecycle payload.")
                action = data.get("action")
                # Historical F01 rows predate action tags. Their state alone is
                # not a verified held artifact receipt, so consume as ignored.
                if event_type == F01_TYPE and "action" not in data:
                    action = "legacy_state_only"
                if not isinstance(action, str):
                    raise DomainValidationError("Invalid lifecycle action.")
                # Only the allowlisted action and source event ID cross the bridge.
                # Even a clean scan is held; no URL, name, hash or receipt is exported.
                payload = {
                    "source_event_id": row["event_id"],
                    "source_type": event_type,
                }
                if action in actions:
                    if event_type == F01_TYPE and (
                        data.get("status") != "completed"
                        or data.get("release_status") != "held"
                    ):
                        raise DomainValidationError(
                            "Invalid held F01 lifecycle receipt."
                        )
                    run_id = f"run_{secrets.token_hex(12)}"
                    event = self._shared.emit_cloudevent(
                        connection=conn,
                        tenant_id=tenant,
                        event_type=F13_EVENT_TYPE,
                        source=F13_SOURCE,
                        subject=f"bridge/{bridge_id}",
                        data={
                            "action": "workflow.queued",
                            "bridge_id": bridge_id,
                            "bridge_version": expected_version,
                            **payload,
                            "lifecycle_action": action,
                            "release_status": "held",
                        },
                    )
                    conn.execute(
                        """INSERT INTO svd_b11_f13_workflow_runs
                           (id, bridge_id, tenant_id, event_id, event_type, attempt_count,
                            run_status, envelope_hmac, output_json, created_at)
                           VALUES (?, ?, ?, ?, ?, 0, 'queued', ?, ?, ?)""",
                        (
                            run_id,
                            bridge_id,
                            tenant,
                            event["id"],
                            event_type,
                            event["signature_hmac"],
                            canonical_json(
                                {
                                    "source_event_id": row["event_id"],
                                    "execution_order": bridge["topo_order"],
                                    "bridge_version": expected_version,
                                    "release_status": "held",
                                }
                            ),
                            utc_now_iso(),
                        ),
                    )
                    result = {"run_id": run_id, "status": "queued"}
                    queued += 1
                else:
                    result = {"status": "ignored"}
                    ignored += 1
                self._shared.save_idempotency(
                    connection=conn,
                    tenant_id=tenant,
                    scope=scope,
                    idempotency_key=row["event_id"],
                    payload=payload,
                    response=result,
                    status_code=200,
                )
        return {"queued": queued, "ignored": ignored}

    def list_runs(
        self, tenant_id: str, bridge_id: str | None = None
    ) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self._db.connect() as conn:
            if bridge_id is not None:
                clean_bridge = _validate_non_empty(bridge_id, "bridge_id")
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f13_workflow_runs
                    WHERE tenant_id = ? AND bridge_id = ?
                    ORDER BY created_at DESC
                    """,
                    (clean_tenant, clean_bridge),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f13_workflow_runs
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (clean_tenant,),
                ).fetchall()
        return [self._row_to_run(r) for r in rows]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        return self._circuit_breaker.record_failure(clean_tenant)
