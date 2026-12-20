"""R13-F60: R07 Transfer Telemetry & Cost BI service."""

from __future__ import annotations

import json
import math
import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    canonical_json,
    utc_now_iso,
)

FEATURE_ID = "R13-F60"
EVENT_TYPE = "com.aether.r13.r07_transfer_telemetry_cost_bi.v1"

REDACTED_PII_SENTINEL = "[REDACTED_PII]"
OTHER_REGION_ROLLUP = "other_rollup"

_FORBIDDEN_PII_KEYS: frozenset[str] = frozenset(
    {
        "email",
        "ip",
        "user_email",
        "phone",
        "ssn",
        "authorization",
        "ip_address",
        "client_ip",
        "user_ip",
        "phone_number",
    }
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+")

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    _EMAIL_RE,
    _IPV4_RE,
    _SSN_RE,
    _BEARER_RE,
)


def _contains_pii_pattern(text: str) -> bool:
    return any(pattern.search(text) is not None for pattern in _PII_PATTERNS)


def detect_and_scrub_pii(
    attributes: dict[str, str],
) -> tuple[dict[str, str], list[str]]:
    """Scan span attribute keys and values for PII and scrub matched values."""
    sanitized: dict[str, str] = {}
    redacted_keys: list[str] = []
    for raw_key, raw_value in attributes.items():
        key = str(raw_key)
        value = str(raw_value)
        normalized_key = key.strip().lower()
        is_pii = (
            normalized_key in _FORBIDDEN_PII_KEYS
            or _contains_pii_pattern(key)
            or _contains_pii_pattern(value)
        )
        if is_pii:
            sanitized[key] = REDACTED_PII_SENTINEL
            redacted_keys.append(key)
        else:
            sanitized[key] = value
    return sanitized, redacted_keys


def sanitize_region_rollup(
    region_rollup: str,
    *,
    existing_regions: set[str],
    max_cardinality: int,
) -> str:
    """Normalize a region label and cap distinct cardinality via 'other_rollup'."""
    if max_cardinality < 1:
        raise DomainValidationError("max_cardinality must be >= 1.")
    cleaned = region_rollup.strip().lower()
    if not cleaned:
        raise DomainValidationError("region_rollup must be a non-empty string.")
    if cleaned not in existing_regions and len(existing_regions) >= max_cardinality:
        return OTHER_REGION_ROLLUP
    return cleaned


class TransferTelemetryBiService:
    """Production service for R13-F60 Transfer Telemetry & Cost BI."""

    def __init__(
        self,
        db: Batch4SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    @staticmethod
    def _row_to_stream(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "stream_bi_id": str(row["stream_bi_id"]),
            "tenant_id": str(row["tenant_id"]),
            "project_key": str(row["project_key"]),
            "rate_per_gb_usd": float(row["rate_per_gb_usd"]),
            "max_label_cardinality": int(row["max_label_cardinality"]),
            "anomaly_threshold_gb": float(row["anomaly_threshold_gb"]),
            "total_spans": int(row["total_spans"]),
            "total_egress_bytes": int(row["total_egress_bytes"]),
            "total_cost_usd": float(row["total_cost_usd"]),
            "anomalies_detected": int(row["anomalies_detected"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_span(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "span_id": str(row["span_id"]),
            "stream_bi_id": str(row["stream_bi_id"]),
            "tenant_id": str(row["tenant_id"]),
            "region_rollup": str(row["region_rollup"]),
            "bytes_egress": int(row["bytes_egress"]),
            "cost_usd": float(row["cost_usd"]),
            "latency_ms": float(row["latency_ms"]),
            "anomaly_flagged": bool(row["anomaly_flagged"]),
            "attributes": json.loads(str(row["attributes_json"])),
            "created_at": str(row["created_at"]),
        }

    def create_stream(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        project_key: str,
        rate_per_gb_usd: float = 0.04,
        max_label_cardinality: int = 50,
        anomaly_threshold_gb: float = 100.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a tenant-scoped telemetry & cost BI stream."""
        self.limiter.consume(tenant_id)

        cleaned_project = project_key.strip()
        if not cleaned_project:
            raise DomainValidationError("project_key must be non-empty.")
        if not math.isfinite(rate_per_gb_usd) or rate_per_gb_usd < 0.0:
            raise DomainValidationError("rate_per_gb_usd must be >= 0.")
        if not (1 <= max_label_cardinality <= 500):
            raise DomainValidationError(
                "max_label_cardinality must be between 1 and 500."
            )
        if not math.isfinite(anomaly_threshold_gb) or anomaly_threshold_gb <= 0.0:
            raise DomainValidationError("anomaly_threshold_gb must be > 0.")

        request_payload = {
            "op": "create_stream",
            "project_key": cleaned_project,
            "rate_per_gb_usd": float(rate_per_gb_usd),
            "max_label_cardinality": int(max_label_cardinality),
            "anomaly_threshold_gb": float(anomaly_threshold_gb),
        }
        hit = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        stream_bi_id = f"sbi_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO svd_b4_telemetry_streams (
                stream_bi_id, tenant_id, project_key, rate_per_gb_usd,
                max_label_cardinality, anomaly_threshold_gb, total_spans,
                total_egress_bytes, total_cost_usd, anomalies_detected,
                status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0.0, 0, 'active', 1, 0, ?, ?)
            """,
            (
                stream_bi_id,
                tenant_id,
                cleaned_project,
                float(rate_per_gb_usd),
                int(max_label_cardinality),
                float(anomaly_threshold_gb),
                now,
                now,
            ),
        )
        self.db.conn.commit()

        record = self.get_stream(tenant_id, stream_bi_id)
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=stream_bi_id,
            actor_id=actor_id,
            bytes_transferred=0,
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=stream_bi_id,
            data={
                "action": "stream_created",
                "stream_bi_id": stream_bi_id,
                "project_key": cleaned_project,
                "rate_per_gb_usd": float(rate_per_gb_usd),
                "max_label_cardinality": int(max_label_cardinality),
                "anomaly_threshold_gb": float(anomaly_threshold_gb),
                "actor_id": actor_id,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_streams(self, tenant_id: str) -> list[dict[str, Any]]:
        """List active (non-deleted) telemetry streams for a tenant."""
        rows = self.db.conn.execute(
            """
            SELECT *
            FROM svd_b4_telemetry_streams
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC, rowid DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_stream(row) for row in rows]

    def get_stream(self, tenant_id: str, stream_bi_id: str) -> dict[str, Any]:
        """Fetch a single active telemetry stream scoped to tenant_id."""
        row = self.db.conn.execute(
            """
            SELECT *
            FROM svd_b4_telemetry_streams
            WHERE tenant_id = ? AND stream_bi_id = ? AND deleted = 0
            """,
            (tenant_id, stream_bi_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Telemetry stream '{stream_bi_id}' not found for tenant '{tenant_id}'."
            )
        return self._row_to_stream(row)

    def ingest_span(
        self,
        tenant_id: str,
        actor_id: str,
        stream_bi_id: str,
        *,
        region_rollup: str,
        bytes_egress: int,
        latency_ms: float,
        expected_version: int,
        attributes: dict[str, str] | None = None,
        reject_on_pii: bool = False,
    ) -> dict[str, Any]:
        """Ingest an OTel transfer span with PII scrubbing, cardinality cap, and R38 anomaly detection."""
        self.limiter.consume(tenant_id)
        stream = self.get_stream(tenant_id, stream_bi_id)

        if stream["version"] != expected_version:
            raise OptimisticLockError(
                f"Stale version {expected_version}; current version is {stream['version']}.",
                current_version=int(stream["version"]),
            )
        if bytes_egress < 0:
            raise DomainValidationError("bytes_egress must be >= 0.")
        if not math.isfinite(latency_ms) or latency_ms < 0.0:
            raise DomainValidationError("latency_ms must be >= 0.")

        sanitized_attrs, redacted_keys = detect_and_scrub_pii(attributes or {})
        if reject_on_pii and redacted_keys:
            raise DomainValidationError(
                "PII detected in OTel span attributes.",
                code="PII_IN_SPAN_REJECTED",
            )

        existing_rows = self.db.conn.execute(
            """
            SELECT DISTINCT region_rollup
            FROM svd_b4_telemetry_spans
            WHERE tenant_id = ? AND stream_bi_id = ?
            """,
            (tenant_id, stream_bi_id),
        ).fetchall()
        existing_regions = {str(r["region_rollup"]) for r in existing_rows}
        effective_region = sanitize_region_rollup(
            region_rollup,
            existing_regions=existing_regions,
            max_cardinality=int(stream["max_label_cardinality"]),
        )

        gb = bytes_egress / 1_000_000_000.0
        cost_usd = round(gb * float(stream["rate_per_gb_usd"]), 6)
        anomaly_flagged = gb >= float(stream["anomaly_threshold_gb"])
        anomaly_int = 1 if anomaly_flagged else 0

        span_id = f"spn_{secrets.token_hex(8)}"
        now = utc_now_iso()
        attrs_json = canonical_json(sanitized_attrs)

        self.db.conn.execute(
            """
            INSERT INTO svd_b4_telemetry_spans (
                span_id, stream_bi_id, tenant_id, region_rollup,
                bytes_egress, cost_usd, latency_ms, anomaly_flagged,
                attributes_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                span_id,
                stream_bi_id,
                tenant_id,
                effective_region,
                int(bytes_egress),
                cost_usd,
                float(latency_ms),
                anomaly_int,
                attrs_json,
                now,
            ),
        )
        cur = self.db.conn.execute(
            """
            UPDATE svd_b4_telemetry_streams
            SET total_spans = total_spans + 1,
                total_egress_bytes = total_egress_bytes + ?,
                total_cost_usd = ROUND(total_cost_usd + ?, 6),
                anomalies_detected = anomalies_detected + ?,
                version = version + 1,
                updated_at = ?
            WHERE tenant_id = ? AND stream_bi_id = ? AND version = ? AND deleted = 0
            """,
            (
                int(bytes_egress),
                cost_usd,
                anomaly_int,
                now,
                tenant_id,
                stream_bi_id,
                expected_version,
            ),
        )
        if cur.rowcount != 1:
            self.db.conn.rollback()
            latest = self.get_stream(tenant_id, stream_bi_id)
            raise OptimisticLockError(
                f"Concurrent update conflict; current version is {latest['version']}.",
                current_version=int(latest["version"]),
            )
        self.db.conn.commit()

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=stream_bi_id,
            actor_id=actor_id,
            bytes_transferred=int(bytes_egress),
            bytes_saved=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=stream_bi_id,
            data={
                "action": "span_ingested",
                "stream_bi_id": stream_bi_id,
                "span_id": span_id,
                "region_rollup": effective_region,
                "bytes_egress": int(bytes_egress),
                "cost_usd": cost_usd,
                "latency_ms": float(latency_ms),
                "anomaly_flagged": anomaly_flagged,
                "redacted_pii_keys": redacted_keys,
                "actor_id": actor_id,
            },
        )

        updated = self.get_stream(tenant_id, stream_bi_id)
        updated["latest_span"] = {
            "span_id": span_id,
            "stream_bi_id": stream_bi_id,
            "tenant_id": tenant_id,
            "region_rollup": effective_region,
            "bytes_egress": int(bytes_egress),
            "cost_usd": cost_usd,
            "latency_ms": float(latency_ms),
            "anomaly_flagged": anomaly_flagged,
            "attributes": sanitized_attrs,
            "redacted_pii_keys": redacted_keys,
            "created_at": now,
        }
        return updated

    def list_spans(self, tenant_id: str, stream_bi_id: str) -> list[dict[str, Any]]:
        """List all ingested spans for a tenant's telemetry stream."""
        self.get_stream(tenant_id, stream_bi_id)
        rows = self.db.conn.execute(
            """
            SELECT *
            FROM svd_b4_telemetry_spans
            WHERE tenant_id = ? AND stream_bi_id = ?
            ORDER BY created_at ASC, rowid ASC
            """,
            (tenant_id, stream_bi_id),
        ).fetchall()
        return [self._row_to_span(row) for row in rows]

    def compute_cost_bi_report(
        self, tenant_id: str, stream_bi_id: str
    ) -> dict[str, Any]:
        """Compute per-region egress, cost, latency, and anomaly aggregates using SQL GROUP BY."""
        stream = self.get_stream(tenant_id, stream_bi_id)
        rows = self.db.conn.execute(
            """
            SELECT
                region_rollup,
                COUNT(*) AS span_count,
                COALESCE(SUM(bytes_egress), 0) AS bytes_egress,
                ROUND(COALESCE(SUM(cost_usd), 0.0), 6) AS cost_usd,
                ROUND(COALESCE(AVG(latency_ms), 0.0), 3) AS avg_latency_ms,
                COALESCE(SUM(anomaly_flagged), 0) AS anomaly_count
            FROM svd_b4_telemetry_spans
            WHERE tenant_id = ? AND stream_bi_id = ?
            GROUP BY region_rollup
            ORDER BY cost_usd DESC, region_rollup ASC
            """,
            (tenant_id, stream_bi_id),
        ).fetchall()

        by_region = [
            {
                "region_rollup": str(row["region_rollup"]),
                "span_count": int(row["span_count"]),
                "bytes_egress": int(row["bytes_egress"]),
                "cost_usd": float(row["cost_usd"]),
                "avg_latency_ms": float(row["avg_latency_ms"]),
                "anomaly_count": int(row["anomaly_count"]),
            }
            for row in rows
        ]
        return {
            "stream_bi_id": stream["stream_bi_id"],
            "project_key": stream["project_key"],
            "total_egress_bytes": int(stream["total_egress_bytes"]),
            "total_cost_usd": float(stream["total_cost_usd"]),
            "anomalies_detected": int(stream["anomalies_detected"]),
            "by_region": by_region,
        }

    def delete_stream(
        self,
        tenant_id: str,
        actor_id: str,
        stream_bi_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Delete child spans and soft-delete the telemetry stream while preserving usage ledger."""
        self.limiter.consume(tenant_id)
        stream = self.get_stream(tenant_id, stream_bi_id)
        if stream["version"] != expected_version:
            raise OptimisticLockError(
                f"Stale version {expected_version}; current version is {stream['version']}.",
                current_version=int(stream["version"]),
            )

        now = utc_now_iso()
        self.db.conn.execute(
            """
            DELETE FROM svd_b4_telemetry_spans
            WHERE tenant_id = ? AND stream_bi_id = ?
            """,
            (tenant_id, stream_bi_id),
        )
        cur = self.db.conn.execute(
            """
            UPDATE svd_b4_telemetry_streams
            SET deleted = 1,
                status = 'deleted',
                version = version + 1,
                updated_at = ?
            WHERE tenant_id = ? AND stream_bi_id = ? AND version = ? AND deleted = 0
            """,
            (now, tenant_id, stream_bi_id, expected_version),
        )
        if cur.rowcount != 1:
            self.db.conn.rollback()
            latest = self.get_stream(tenant_id, stream_bi_id)
            raise OptimisticLockError(
                f"Concurrent delete conflict; current version is {latest['version']}.",
                current_version=int(latest["version"]),
            )
        self.db.conn.commit()

        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=stream_bi_id,
            data={
                "action": "stream_deleted",
                "stream_bi_id": stream_bi_id,
                "project_key": stream["project_key"],
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "stream_bi_id": stream_bi_id}
