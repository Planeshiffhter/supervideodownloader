"""R13-F11: R07 Telemetry, Error & Usage Metering Hook (Batch 11, Tracker #1).

Implements head + tail-based adaptive sampling preserving 100% of error spans,
latency-budget breaches, and cost anomalies, backed by live SQLite WAL persistence,
HMAC-SHA256 span attestation, optimistic locking, per-tenant circuit breakers,
token-bucket rate limiting, immutable usage ledgers, and CloudEvents 1.0 outbox.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import sqlite3
from contextlib import closing
from decimal import Decimal
from datetime import date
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
    utc_now_iso,
)

F11_EVENT_TYPE = "com.aether.r13.r07_telemetry_error_usage_metering_hook.v1"
F11_SOURCE = "/supervideodownloader/r13-f11/telemetry-metering"


def _finite_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DomainValidationError(f"{name} must be a finite number.")
    try:
        number = float(value)
    except OverflowError as error:
        raise DomainValidationError(f"{name} must be a finite number.") from error
    if not math.isfinite(number):
        raise DomainValidationError(f"{name} must be a finite number.")
    return number


class TelemetryMeteringService:
    """Live SQLite-backed R07 telemetry SLO window and adaptive sampling service."""

    def __init__(
        self,
        db: Batch11SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = signing_secret
        self._shared = Batch11SharedRepository(db, signing_secret=signing_secret)
        self._limiter = rate_limiter or TenantTokenBucketLimiter()
        self._breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> None:
        self._breaker.assert_closed(tenant_id)
        self._limiter.consume(tenant_id)

    def _row_to_window(self, row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "service_name": row["service_name"],
            "slo_target_pct": float(row["slo_target_pct"]),
            "latency_budget_ms": int(row["latency_budget_ms"]),
            "head_sample_rate": float(row["head_sample_rate"]),
            "cost_anomaly_threshold_usd": float(row["cost_anomaly_threshold_usd"]),
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _compute_checksum(self, fields: dict[str, Any]) -> str:
        return hmac_sha256_hex(self._signing_secret, canonical_json(fields))

    def _deterministic_head_sample(self, trace_id: str, rate: float) -> bool:
        if rate <= 0.0:
            return False
        if rate >= 1.0:
            return True
        digest = hashlib.sha256(trace_id.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") / 0xFFFFFFFF
        return bucket < rate

    def create_slo_window(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        service_name: str,
        slo_target_pct: float = 99.9,
        latency_budget_ms: int = 250,
        head_sample_rate: float = 0.1,
        cost_anomaly_threshold_usd: float = 5.0,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        if not isinstance(service_name, str) or not service_name.strip():
            raise DomainValidationError("service_name must be a non-empty string")
        if not (0.0 < _finite_number(slo_target_pct, "slo_target_pct") <= 100.0):
            raise DomainValidationError("slo_target_pct must be in (0, 100]")
        if not isinstance(latency_budget_ms, int) or latency_budget_ms <= 0:
            raise DomainValidationError("latency_budget_ms must be a positive integer")
        if not (0.0 <= _finite_number(head_sample_rate, "head_sample_rate") <= 1.0):
            raise DomainValidationError("head_sample_rate must be in [0.0, 1.0]")
        if (
            _finite_number(cost_anomaly_threshold_usd, "cost_anomaly_threshold_usd")
            < 0.0
        ):
            raise DomainValidationError("cost_anomaly_threshold_usd must be >= 0")

        req_payload = {
            "service_name": service_name.strip(),
            "slo_target_pct": float(slo_target_pct),
            "latency_budget_ms": int(latency_budget_ms),
            "head_sample_rate": float(head_sample_rate),
            "cost_anomaly_threshold_usd": float(cost_anomaly_threshold_usd),
        }
        hit = self._shared.check_idempotency(
            tenant_id=tenant_id,
            scope="f11:create_slo_window",
            idempotency_key=idempotency_key,
            payload=req_payload,
        )
        if hit is not None:
            return hit.response

        window_id = f"slo_{secrets.token_hex(12)}"
        now = utc_now_iso()
        checksum = self._compute_checksum(
            {"id": window_id, "tenant_id": tenant_id, "version": 1, **req_payload}
        )
        with closing(self._db.connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_telemetry_slo_windows_f11
                    (id, tenant_id, actor_id, service_name, slo_target_pct, latency_budget_ms,
                     head_sample_rate, cost_anomaly_threshold_usd, status, version,
                     audit_checksum, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?, ?)
                """,
                (
                    window_id,
                    tenant_id,
                    actor_id,
                    req_payload["service_name"],
                    req_payload["slo_target_pct"],
                    req_payload["latency_budget_ms"],
                    req_payload["head_sample_rate"],
                    req_payload["cost_anomaly_threshold_usd"],
                    checksum,
                    canonical_json(req_payload),
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ?",
                (window_id, tenant_id),
            ).fetchone()

        result = self._row_to_window(row)
        self._shared.save_idempotency(
            tenant_id=tenant_id,
            scope="f11:create_slo_window",
            idempotency_key=idempotency_key,
            payload=req_payload,
            response=result,
            status_code=201,
        )
        self._shared.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code="R13-F11",
            operation="create_slo_window",
            units=1.0,
            cost_micro_usd=50,
            metadata={"window_id": window_id},
        )
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F11_EVENT_TYPE,
            source=F11_SOURCE,
            subject=window_id,
            data={
                "action": "slo_window_created",
                "window_id": window_id,
                "service_name": req_payload["service_name"],
            },
        )
        self._breaker.record_success(tenant_id)
        return result

    def list_slo_windows(self, tenant_id: str) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_telemetry_slo_windows_f11
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_window(r) for r in rows]

    def get_slo_window(self, tenant_id: str, window_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn:
            return self._load_slo_window(conn, tenant_id, window_id)

    def _load_slo_window(
        self, conn: sqlite3.Connection, tenant_id: str, window_id: str
    ) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ?",
            (window_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"SLO window '{window_id}' not found")
        return self._row_to_window(row)

    def update_slo_window(
        self,
        tenant_id: str,
        actor_id: str,
        window_id: str,
        *,
        expected_version: int,
        slo_target_pct: float | None = None,
        latency_budget_ms: int | None = None,
        head_sample_rate: float | None = None,
        cost_anomaly_threshold_usd: float | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ?",
                (window_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"SLO window '{window_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on SLO window '{window_id}': expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )

            new_slo = (
                float(row["slo_target_pct"])
                if slo_target_pct is None
                else _finite_number(slo_target_pct, "slo_target_pct")
            )
            new_lat = (
                int(row["latency_budget_ms"])
                if latency_budget_ms is None
                else int(latency_budget_ms)
            )
            new_rate = (
                float(row["head_sample_rate"])
                if head_sample_rate is None
                else _finite_number(head_sample_rate, "head_sample_rate")
            )
            new_cost = (
                float(row["cost_anomaly_threshold_usd"])
                if cost_anomaly_threshold_usd is None
                else _finite_number(
                    cost_anomaly_threshold_usd, "cost_anomaly_threshold_usd"
                )
            )
            new_status = row["status"] if status is None else status
            if not (0.0 < new_slo <= 100.0):
                raise DomainValidationError("slo_target_pct must be in (0, 100]")
            if new_lat <= 0:
                raise DomainValidationError("latency_budget_ms must be positive")
            if not (0.0 <= new_rate <= 1.0):
                raise DomainValidationError("head_sample_rate must be in [0.0, 1.0]")
            if new_cost < 0.0:
                raise DomainValidationError("cost_anomaly_threshold_usd must be >= 0")
            if new_status not in {"active", "paused"}:
                raise DomainValidationError("status must be 'active' or 'paused'")

            next_version = current_version + 1
            now = utc_now_iso()
            checksum = self._compute_checksum(
                {
                    "id": window_id,
                    "tenant_id": tenant_id,
                    "version": next_version,
                    "slo_target_pct": new_slo,
                    "latency_budget_ms": new_lat,
                    "head_sample_rate": new_rate,
                    "cost_anomaly_threshold_usd": new_cost,
                    "status": new_status,
                }
            )
            cur = conn.execute(
                """
                UPDATE supervideodownloader_telemetry_slo_windows_f11
                SET slo_target_pct = ?, latency_budget_ms = ?, head_sample_rate = ?,
                    cost_anomaly_threshold_usd = ?, status = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_slo,
                    new_lat,
                    new_rate,
                    new_cost,
                    new_status,
                    next_version,
                    checksum,
                    now,
                    window_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update detected on SLO window '{window_id}'",
                    current_version=current_version,
                )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ?",
                (window_id, tenant_id),
            ).fetchone()

        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F11_EVENT_TYPE,
            source=F11_SOURCE,
            subject=window_id,
            data={
                "action": "slo_window_updated",
                "window_id": window_id,
                "version": next_version,
            },
        )
        return self._row_to_window(updated)

    def delete_slo_window(
        self, tenant_id: str, actor_id: str, window_id: str, *, expected_version: int
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT version FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ?",
                (window_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"SLO window '{window_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict deleting SLO window '{window_id}'",
                    current_version=current_version,
                )
            conn.execute(
                "DELETE FROM supervideodownloader_telemetry_slo_windows_f11 WHERE id = ? AND tenant_id = ? AND version = ?",
                (window_id, tenant_id, expected_version),
            )
            conn.commit()
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F11_EVENT_TYPE,
            source=F11_SOURCE,
            subject=window_id,
            data={
                "action": "slo_window_deleted",
                "window_id": window_id,
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "id": window_id}

    def ingest_span(
        self,
        tenant_id: str,
        actor_id: str,
        window_id: str,
        *,
        trace_id: str,
        span_name: str,
        duration_ms: float,
        is_error: bool = False,
        cost_usd: float = 0.0,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Adaptive head + tail sampling: always retains errors, latency breaches, and cost anomalies."""
        self._guard(tenant_id)
        if not isinstance(trace_id, str) or not trace_id.strip():
            raise DomainValidationError("trace_id must be a non-empty string")
        if not isinstance(span_name, str) or not span_name.strip():
            raise DomainValidationError("span_name must be a non-empty string")
        if _finite_number(duration_ms, "duration_ms") < 0.0:
            raise DomainValidationError("duration_ms must be >= 0")
        if _finite_number(cost_usd, "cost_usd") < 0.0:
            raise DomainValidationError("cost_usd must be >= 0")
        if not isinstance(is_error, bool):
            raise DomainValidationError("is_error must be a boolean")
        # Convert before persisting the span or its idempotency record.
        cost_micro_usd = int(Decimal(str(cost_usd)) * 1_000_000)
        if cost_micro_usd > 2**63 - 1:
            raise DomainValidationError("cost_usd exceeds the metering range")

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            req_payload = {
                "window_id": window_id,
                "trace_id": trace_id.strip(),
                "span_name": span_name.strip(),
                "duration_ms": float(duration_ms),
                "is_error": bool(is_error),
                "cost_usd": float(cost_usd),
            }
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f11:ingest_span",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response

            window = self._load_slo_window(conn, tenant_id, window_id)
            reasons: list[str] = []
            if is_error:
                reasons.append("tail_error_preserve")
            if float(duration_ms) > float(window["latency_budget_ms"]):
                reasons.append("tail_latency_breach")
            if (
                float(cost_usd) >= float(window["cost_anomaly_threshold_usd"])
                and float(cost_usd) > 0.0
            ):
                reasons.append("tail_cost_anomaly")
            if not reasons and self._deterministic_head_sample(
                trace_id.strip(), float(window["head_sample_rate"])
            ):
                reasons.append("head_sampled")

            sampled = bool(reasons)
            sample_reason = ",".join(reasons) if reasons else "dropped_by_head_rate"
            span_id = f"spn_{secrets.token_hex(12)}"
            now = utc_now_iso()
            span_hmac = hmac_sha256_hex(
                self._signing_secret,
                f"{span_id}|{tenant_id}|{window_id}|{trace_id.strip()}|{duration_ms}|{int(is_error)}|{cost_usd}|{int(sampled)}",
            )
            conn.execute(
                """
                INSERT INTO svd_b11_f11_span_samples
                    (id, slo_window_id, tenant_id, trace_id, span_name, duration_ms,
                     is_error, cost_usd, sampled, sample_reason, span_hmac, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    span_id,
                    window_id,
                    tenant_id,
                    trace_id.strip(),
                    span_name.strip(),
                    float(duration_ms),
                    1 if is_error else 0,
                    float(cost_usd),
                    1 if sampled else 0,
                    sample_reason,
                    span_hmac,
                    now,
                ),
            )

            result = {
                "id": span_id,
                "slo_window_id": window_id,
                "tenant_id": tenant_id,
                "trace_id": trace_id.strip(),
                "span_name": span_name.strip(),
                "duration_ms": float(duration_ms),
                "is_error": bool(is_error),
                "cost_usd": float(cost_usd),
                "sampled": sampled,
                "sample_reason": sample_reason,
                "span_hmac": span_hmac,
                "created_at": now,
            }
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f11:ingest_span",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F11",
                operation="ingest_span",
                units=1.0,
                cost_micro_usd=cost_micro_usd,
                metadata={
                    "span_id": span_id,
                    "sampled": sampled,
                    "sample_reason": sample_reason,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F11_EVENT_TYPE,
                source=F11_SOURCE,
                subject=span_id,
                data={
                    "action": "span_ingested",
                    "window_id": window_id,
                    "sampled": sampled,
                    "sample_reason": sample_reason,
                },
            )
        return result

    def transfer_usage_snapshot(
        self, tenant_id: str, *, start_date: str, end_date: str
    ) -> dict[str, Any]:
        """Read source usage evidence, not a new billable charge or a fake span.

        Date bounds are UTC days, start inclusive/end exclusive. Aggregate
        operations and unit kinds independently from one consistent snapshot.
        F01 verified held bytes measure artifact size, not network or billable bytes.
        No cross-feature sum: a later scan can count the same content again.
        Workflow counts require the durable poll receipt and matching held
        envelope, not arbitrary source IDs in caller-reported run output.
        """
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise DomainValidationError("Tenant required.")
        self._guard(tenant_id)
        try:
            start, end = date.fromisoformat(start_date), date.fromisoformat(end_date)
        except (TypeError, ValueError) as error:
            raise DomainValidationError("Use UTC dates YYYY-MM-DD.") from error
        if (
            start.isoformat() != start_date
            or end.isoformat() != end_date
            or not 1 <= (end - start).days <= 31
        ):
            raise DomainValidationError("Choose a UTC range of 1 to 31 days.")
        usage = []
        with closing(self._db.connect()) as conn:
            conn.execute("BEGIN")
            for table, feature in (
                ("svd_b9_usage_ledger", "R13-F01"),
                ("svd_b9_usage_ledger", "R13-F02"),
                ("svd_b10_usage_ledger", "R13-F08"),
            ):
                # Names come only from a constant list; no caller-provided SQL.
                rows = conn.execute(
                    f"""SELECT operation, unit_kind, count(*) AS entries, sum(units) AS units
                        FROM {table} WHERE tenant_id=? AND feature_id=?
                        AND created_at>=? AND created_at<?
                        GROUP BY operation, unit_kind ORDER BY operation, unit_kind""",
                    (tenant_id, feature, start_date, end_date),
                ).fetchall()
                usage.extend({"feature_id": feature, **dict(row)} for row in rows)
            workflow = conn.execute(
                """SELECT r.event_type, r.run_status, count(*) AS runs
                   FROM svd_b11_f13_workflow_runs r
                   JOIN svd_b11_idempotency_keys k
                     ON k.tenant_id=r.tenant_id
                    AND k.scope='f13.lifecycle_poll:' || r.bridge_id
                    AND k.idempotency_key=CASE WHEN json_valid(r.output_json)
                        THEN json_extract(r.output_json, '$.source_event_id') END
                   JOIN svd_b11_cloudevents_outbox e
                     ON e.id=r.event_id AND e.tenant_id=r.tenant_id
                    AND e.signature_hmac=r.envelope_hmac
                   WHERE r.tenant_id=?
                     AND r.event_type IN (?, ?, ?)
                     AND r.created_at>=? AND r.created_at<?
                     AND k.status_code=200
                     AND CASE WHEN json_valid(k.response_json)
                         THEN json_extract(k.response_json, '$.run_id')=r.id
                          AND json_extract(k.response_json, '$.status')='queued' END
                     AND e.event_type='com.aether.r13.r03_cloudevents_durable_workflow_bridge.v1'
                     AND CASE WHEN json_valid(e.data_json)
                         THEN json_extract(e.data_json, '$.action')='workflow.queued'
                          AND json_extract(e.data_json, '$.source_event_id')=k.idempotency_key
                          AND json_extract(e.data_json, '$.source_type')=r.event_type
                          AND json_extract(e.data_json, '$.bridge_id')=r.bridge_id
                          AND json_extract(e.data_json, '$.release_status')='held' END
                   GROUP BY r.event_type, r.run_status ORDER BY r.event_type, r.run_status""",
                (
                    tenant_id,
                    "com.aether.r13.multi_stream_http_3_quic_accelerator.v1",
                    "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1",
                    "com.aether.r13.malware_hash_quarantine_scanner.v1",
                    start_date,
                    end_date,
                ),
            ).fetchall()
        return {
            "start_date": start_date,
            "end_date": end_date,
            "usage": usage,
            "workflow_runs": [dict(row) for row in workflow],
            "billing_authoritative": False,
        }

    def list_spans(
        self, tenant_id: str, window_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            if window_id:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f11_span_samples
                    WHERE tenant_id = ? AND slo_window_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, window_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f11_span_samples
                    WHERE tenant_id = ? ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "id": r["id"],
                "slo_window_id": r["slo_window_id"],
                "tenant_id": r["tenant_id"],
                "trace_id": r["trace_id"],
                "span_name": r["span_name"],
                "duration_ms": float(r["duration_ms"]),
                "is_error": bool(r["is_error"]),
                "cost_usd": float(r["cost_usd"]),
                "sampled": bool(r["sampled"]),
                "sample_reason": r["sample_reason"],
                "span_hmac": r["span_hmac"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._breaker.record_failure(tenant_id)
