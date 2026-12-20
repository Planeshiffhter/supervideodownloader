"""R13-F55: Bandwidth Shaper & Off-Peak Queue service (Batch 3)."""

from __future__ import annotations

import secrets
import sqlite3
import time
from typing import Any

from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    utc_now_iso,
)

FEATURE_ID = "R13-F55"
EVENT_TYPE = "com.aether.r13.bandwidth_shaper_off_peak_queue.v1"
VALID_PRIORITY_CLASSES = ("critical", "standard", "bulk")

_PRIORITY_WEIGHTS: dict[str, float] = {
    "critical": 1.0,
    "standard": 0.7,
    "bulk": 0.4,
}

_PRIORITY_RANK: dict[str, int] = {
    "critical": 0,
    "standard": 1,
    "bulk": 2,
}


def is_off_peak_hour(utc_hour: int, start_hour: int, end_hour: int) -> bool:
    """Return True if utc_hour falls within [start_hour, end_hour), supporting wrap-around."""
    if not (0 <= utc_hour <= 23):
        raise DomainValidationError("utc_hour must be between 0 and 23.")
    if not (0 <= start_hour <= 23) or not (0 <= end_hour <= 23):
        raise DomainValidationError(
            "Off-peak start and end hours must be between 0 and 23."
        )
    if start_hour == end_hour:
        return True
    if start_hour < end_hour:
        return start_hour <= utc_hour < end_hour
    return utc_hour >= start_hour or utc_hour < end_hour


def compute_htb_allocation(
    *,
    wan_capacity_mbps: float,
    voip_reserve_mbps: float,
    peak_cap_mbps: float,
    priority_class: str,
    in_off_peak: bool,
) -> float:
    """Compute HTB bandwidth allocation preserving VoIP reserve with zero jitter impact."""
    if priority_class not in VALID_PRIORITY_CLASSES:
        raise DomainValidationError(
            f"Unsupported priority_class '{priority_class}'. "
            f"Expected one of {VALID_PRIORITY_CLASSES}."
        )
    usable = max(0.0, float(wan_capacity_mbps) - float(voip_reserve_mbps))
    base_mbps = usable if in_off_peak else min(usable, max(0.0, float(peak_cap_mbps)))
    weight = _PRIORITY_WEIGHTS[priority_class]
    return round(base_mbps * weight, 4)


class BandwidthShaperQueueService:
    """Live SQLite-backed HTB bandwidth shaper and R38 SLA off-peak queue service."""

    def __init__(
        self,
        db: Batch3SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    @staticmethod
    def _row_to_shaper(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "shaper_id": str(row["shaper_id"]),
            "tenant_id": str(row["tenant_id"]),
            "policy_name": str(row["policy_name"]),
            "wan_capacity_mbps": float(row["wan_capacity_mbps"]),
            "voip_reserve_mbps": float(row["voip_reserve_mbps"]),
            "peak_cap_mbps": float(row["peak_cap_mbps"]),
            "off_peak_start_hour": int(row["off_peak_start_hour"]),
            "off_peak_end_hour": int(row["off_peak_end_hour"]),
            "max_clock_drift_ms": int(row["max_clock_drift_ms"]),
            "jobs_dispatched": int(row["jobs_dispatched"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "job_id": str(row["job_id"]),
            "shaper_id": str(row["shaper_id"]),
            "tenant_id": str(row["tenant_id"]),
            "job_name": str(row["job_name"]),
            "bytes_remaining": int(row["bytes_remaining"]),
            "priority_class": str(row["priority_class"]),
            "sla_deadline_epoch": int(row["sla_deadline_epoch"]),
            "allocated_mbps": float(row["allocated_mbps"]),
            "scheduled_window": str(row["scheduled_window"]),
            "status": str(row["status"]),
            "created_at": str(row["created_at"]),
        }

    def _require_shaper_row(self, tenant_id: str, shaper_id: str) -> sqlite3.Row:
        row = self.db.conn.execute(
            """
            SELECT * FROM svd_b3_bandwidth_shapers
            WHERE tenant_id = ? AND shaper_id = ? AND deleted = 0
            """,
            (tenant_id, shaper_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Bandwidth shaper '{shaper_id}' not found.")
        return row

    @staticmethod
    def _check_optimistic_lock(row: sqlite3.Row, expected_version: int) -> None:
        current_version = int(row["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, but current version is {current_version}.",
                current_version=current_version,
            )

    @staticmethod
    def _check_ntp_drift(row: sqlite3.Row, ntp_drift_ms: int) -> None:
        max_drift = int(row["max_clock_drift_ms"])
        if abs(ntp_drift_ms) > max_drift:
            raise DomainValidationError(
                f"NTP clock drift {ntp_drift_ms}ms exceeds allowed maximum {max_drift}ms.",
                code="NTP_DRIFT_EXCEEDED",
            )

    def create_shaper(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        policy_name: str,
        wan_capacity_mbps: float,
        voip_reserve_mbps: float,
        peak_cap_mbps: float,
        off_peak_start_hour: int = 22,
        off_peak_end_hour: int = 6,
        max_clock_drift_ms: int = 500,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.limiter.consume(tenant_id)
        clean_name = policy_name.strip()
        if not clean_name:
            raise DomainValidationError("policy_name must be non-empty.")
        if wan_capacity_mbps <= 0:
            raise DomainValidationError("wan_capacity_mbps must be positive.")
        if voip_reserve_mbps < 0 or voip_reserve_mbps >= wan_capacity_mbps:
            raise DomainValidationError(
                "voip_reserve_mbps must be >= 0 and strictly less than wan_capacity_mbps."
            )
        usable_mbps = wan_capacity_mbps - voip_reserve_mbps
        if peak_cap_mbps <= 0 or peak_cap_mbps > usable_mbps:
            raise DomainValidationError(
                "peak_cap_mbps must be > 0 and <= (wan_capacity_mbps - voip_reserve_mbps)."
            )
        if not (0 <= off_peak_start_hour <= 23) or not (0 <= off_peak_end_hour <= 23):
            raise DomainValidationError(
                "off_peak_start_hour and off_peak_end_hour must be between 0 and 23."
            )
        if max_clock_drift_ms < 0:
            raise DomainValidationError("max_clock_drift_ms must be >= 0.")

        request_payload = {
            "policy_name": clean_name,
            "wan_capacity_mbps": float(wan_capacity_mbps),
            "voip_reserve_mbps": float(voip_reserve_mbps),
            "peak_cap_mbps": float(peak_cap_mbps),
            "off_peak_start_hour": int(off_peak_start_hour),
            "off_peak_end_hour": int(off_peak_end_hour),
            "max_clock_drift_ms": int(max_clock_drift_ms),
        }
        hit = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        shaper_id = f"shp_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO svd_b3_bandwidth_shapers (
                shaper_id, tenant_id, policy_name, wan_capacity_mbps,
                voip_reserve_mbps, peak_cap_mbps, off_peak_start_hour,
                off_peak_end_hour, max_clock_drift_ms, jobs_dispatched,
                status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'active', 1, 0, ?, ?)
            """,
            (
                shaper_id,
                tenant_id,
                clean_name,
                float(wan_capacity_mbps),
                float(voip_reserve_mbps),
                float(peak_cap_mbps),
                int(off_peak_start_hour),
                int(off_peak_end_hour),
                int(max_clock_drift_ms),
                now,
                now,
            ),
        )
        self.db.conn.commit()

        record = self.get_shaper(tenant_id, shaper_id)
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=shaper_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=shaper_id,
            data={
                "action": "shaper.created",
                "actor_id": actor_id,
                "shaper_id": shaper_id,
                "policy_name": clean_name,
                "wan_capacity_mbps": float(wan_capacity_mbps),
                "voip_reserve_mbps": float(voip_reserve_mbps),
                "peak_cap_mbps": float(peak_cap_mbps),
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

    def list_shapers(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self.db.conn.execute(
            """
            SELECT * FROM svd_b3_bandwidth_shapers
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC, shaper_id DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_shaper(r) for r in rows]

    def get_shaper(self, tenant_id: str, shaper_id: str) -> dict[str, Any]:
        return self._row_to_shaper(self._require_shaper_row(tenant_id, shaper_id))

    def enqueue_job(
        self,
        tenant_id: str,
        actor_id: str,
        shaper_id: str,
        *,
        job_name: str,
        bytes_remaining: int,
        priority_class: str,
        sla_deadline_epoch: int,
        expected_version: int,
        current_utc_hour: int = 14,
        ntp_drift_ms: int = 0,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        row = self._require_shaper_row(tenant_id, shaper_id)
        self._check_optimistic_lock(row, expected_version)
        self._check_ntp_drift(row, ntp_drift_ms)

        clean_job_name = job_name.strip()
        if not clean_job_name:
            raise DomainValidationError("job_name must be non-empty.")
        if bytes_remaining <= 0:
            raise DomainValidationError("bytes_remaining must be positive.")
        if priority_class not in VALID_PRIORITY_CLASSES:
            raise DomainValidationError(
                f"Invalid priority_class '{priority_class}'. "
                f"Expected one of {VALID_PRIORITY_CLASSES}."
            )
        if not (0 <= current_utc_hour <= 23):
            raise DomainValidationError("current_utc_hour must be between 0 and 23.")

        in_off_peak = is_off_peak_hour(
            current_utc_hour,
            int(row["off_peak_start_hour"]),
            int(row["off_peak_end_hour"]),
        )
        current_epoch = int(time.time()) if now_epoch is None else int(now_epoch)
        remaining_seconds = sla_deadline_epoch - current_epoch
        peak_cap_mbps = float(row["peak_cap_mbps"])
        required_transfer_seconds = (bytes_remaining * 8.0) / (
            peak_cap_mbps * 1_000_000.0
        )

        urgent_sla = (
            priority_class == "critical"
            or remaining_seconds <= 3600
            or remaining_seconds <= required_transfer_seconds
        )
        if in_off_peak:
            scheduled_window = "off_peak"
        else:
            scheduled_window = "immediate_peak" if urgent_sla else "off_peak"

        allocated_mbps = compute_htb_allocation(
            wan_capacity_mbps=float(row["wan_capacity_mbps"]),
            voip_reserve_mbps=float(row["voip_reserve_mbps"]),
            peak_cap_mbps=peak_cap_mbps,
            priority_class=priority_class,
            in_off_peak=in_off_peak,
        )

        job_id = f"job_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO svd_b3_queued_jobs (
                job_id, shaper_id, tenant_id, job_name, bytes_remaining,
                priority_class, sla_deadline_epoch, allocated_mbps,
                scheduled_window, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?)
            """,
            (
                job_id,
                shaper_id,
                tenant_id,
                clean_job_name,
                int(bytes_remaining),
                priority_class,
                int(sla_deadline_epoch),
                allocated_mbps,
                scheduled_window,
                now,
            ),
        )
        self.db.conn.execute(
            """
            UPDATE svd_b3_bandwidth_shapers
            SET version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND shaper_id = ? AND deleted = 0
            """,
            (now, tenant_id, shaper_id),
        )
        self.db.conn.commit()

        job_row = self.db.conn.execute(
            "SELECT * FROM svd_b3_queued_jobs WHERE tenant_id = ? AND job_id = ?",
            (tenant_id, job_id),
        ).fetchone()
        enqueued_job = self._row_to_job(job_row)

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=shaper_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=shaper_id,
            data={
                "action": "job.enqueued",
                "actor_id": actor_id,
                "shaper_id": shaper_id,
                "job_id": job_id,
                "priority_class": priority_class,
                "scheduled_window": scheduled_window,
                "allocated_mbps": allocated_mbps,
            },
        )
        updated = self.get_shaper(tenant_id, shaper_id)
        updated["enqueued_job"] = enqueued_job
        return updated

    def dispatch_next_slot(
        self,
        tenant_id: str,
        actor_id: str,
        shaper_id: str,
        *,
        current_utc_hour: int,
        expected_version: int,
        ntp_drift_ms: int = 0,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        row = self._require_shaper_row(tenant_id, shaper_id)
        self._check_optimistic_lock(row, expected_version)
        self._check_ntp_drift(row, ntp_drift_ms)

        if not (0 <= current_utc_hour <= 23):
            raise DomainValidationError("current_utc_hour must be between 0 and 23.")

        in_off_peak = is_off_peak_hour(
            current_utc_hour,
            int(row["off_peak_start_hour"]),
            int(row["off_peak_end_hour"]),
        )
        if in_off_peak:
            candidates = self.db.conn.execute(
                """
                SELECT * FROM svd_b3_queued_jobs
                WHERE tenant_id = ? AND shaper_id = ? AND status = 'queued'
                """,
                (tenant_id, shaper_id),
            ).fetchall()
        else:
            candidates = self.db.conn.execute(
                """
                SELECT * FROM svd_b3_queued_jobs
                WHERE tenant_id = ? AND shaper_id = ?
                  AND status = 'queued' AND scheduled_window = 'immediate_peak'
                """,
                (tenant_id, shaper_id),
            ).fetchall()

        if not candidates:
            updated = self.get_shaper(tenant_id, shaper_id)
            updated["dispatched_job"] = None
            return updated

        selected = min(
            candidates,
            key=lambda r: (
                _PRIORITY_RANK[str(r["priority_class"])],
                int(r["sla_deadline_epoch"]),
                str(r["created_at"]),
                str(r["job_id"]),
            ),
        )
        selected_id = str(selected["job_id"])
        selected_priority = str(selected["priority_class"])
        allocated_mbps = compute_htb_allocation(
            wan_capacity_mbps=float(row["wan_capacity_mbps"]),
            voip_reserve_mbps=float(row["voip_reserve_mbps"]),
            peak_cap_mbps=float(row["peak_cap_mbps"]),
            priority_class=selected_priority,
            in_off_peak=in_off_peak,
        )
        now = utc_now_iso()
        self.db.conn.execute(
            """
            UPDATE svd_b3_queued_jobs
            SET status = 'dispatched', allocated_mbps = ?
            WHERE tenant_id = ? AND job_id = ?
            """,
            (allocated_mbps, tenant_id, selected_id),
        )
        self.db.conn.execute(
            """
            UPDATE svd_b3_bandwidth_shapers
            SET jobs_dispatched = jobs_dispatched + 1,
                version = version + 1,
                updated_at = ?
            WHERE tenant_id = ? AND shaper_id = ? AND deleted = 0
            """,
            (now, tenant_id, shaper_id),
        )
        self.db.conn.commit()

        dispatched_row = self.db.conn.execute(
            "SELECT * FROM svd_b3_queued_jobs WHERE tenant_id = ? AND job_id = ?",
            (tenant_id, selected_id),
        ).fetchone()
        dispatched_job = self._row_to_job(dispatched_row)

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=shaper_id,
            actor_id=actor_id,
            bytes_transferred=int(selected["bytes_remaining"]),
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=shaper_id,
            data={
                "action": "job.dispatched",
                "actor_id": actor_id,
                "shaper_id": shaper_id,
                "job_id": selected_id,
                "priority_class": selected_priority,
                "allocated_mbps": allocated_mbps,
                "in_off_peak": in_off_peak,
            },
        )
        updated = self.get_shaper(tenant_id, shaper_id)
        updated["dispatched_job"] = dispatched_job
        return updated

    def list_jobs(self, tenant_id: str, shaper_id: str) -> list[dict[str, Any]]:
        self._require_shaper_row(tenant_id, shaper_id)
        rows = self.db.conn.execute(
            """
            SELECT * FROM svd_b3_queued_jobs
            WHERE tenant_id = ? AND shaper_id = ?
            ORDER BY created_at ASC, job_id ASC
            """,
            (tenant_id, shaper_id),
        ).fetchall()
        return [self._row_to_job(r) for r in rows]

    def delete_shaper(
        self,
        tenant_id: str,
        actor_id: str,
        shaper_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        row = self._require_shaper_row(tenant_id, shaper_id)
        self._check_optimistic_lock(row, expected_version)
        now = utc_now_iso()
        self.db.conn.execute(
            """
            DELETE FROM svd_b3_queued_jobs
            WHERE tenant_id = ? AND shaper_id = ?
            """,
            (tenant_id, shaper_id),
        )
        self.db.conn.execute(
            """
            UPDATE svd_b3_bandwidth_shapers
            SET deleted = 1, status = 'deleted', version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND shaper_id = ? AND deleted = 0
            """,
            (now, tenant_id, shaper_id),
        )
        self.db.conn.commit()
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=shaper_id,
            data={
                "action": "shaper.deleted",
                "actor_id": actor_id,
                "shaper_id": shaper_id,
            },
        )
        return {"deleted": True, "shaper_id": shaper_id}
