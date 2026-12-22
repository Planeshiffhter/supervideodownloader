"""R13-F41: Rust QUIC/HTTP3 Transfer Core — Live SQLite service with BBRv2 tuning & HTTP/2 fallback."""

from __future__ import annotations

import secrets
import math
from typing import Any

from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F41"
EVENT_TYPE = "com.aether.r13.rust_quic_http3_transfer_core.v1"
VALID_CONGESTION_PROFILES = frozenset(
    {"bbrv2_high_bdp", "bbrv2_balanced", "cubic_fallback"}
)
VALID_STATUSES = frozenset({"queued", "running", "completed", "failed"})


def select_congestion_profile(rtt_ms: float, loss_pct: float) -> str:
    """R38 congestion profile tuner choosing optimal congestion control for WAN conditions."""
    if (
        isinstance(rtt_ms, bool)
        or isinstance(loss_pct, bool)
        or not isinstance(rtt_ms, (int, float))
        or not isinstance(loss_pct, (int, float))
        or abs(rtt_ms) > 2**63 - 1
        or abs(loss_pct) > 100
        or not math.isfinite(rtt_ms)
        or not math.isfinite(loss_pct)
        or rtt_ms < 0
        or loss_pct < 0
        or loss_pct > 100
    ):
        raise DomainValidationError(
            "rtt_ms must be >= 0 and loss_pct must be within [0, 100]."
        )
    if rtt_ms >= 60.0 and loss_pct <= 2.5:
        return "bbrv2_high_bdp"
    if loss_pct <= 5.0:
        return "bbrv2_balanced"
    return "cubic_fallback"


class QuicTransferCoreService:
    """Live SQLite-backed R13-F41 Rust QUIC/HTTP3 transfer orchestrator with HTTP/2 fallback."""

    def __init__(
        self,
        db: Batch1SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "transfer_id": str(row["transfer_id"]),
            "tenant_id": str(row["tenant_id"]),
            "url": str(row["url"]),
            "protocol": str(row["protocol"]),
            "congestion_profile": str(row["congestion_profile"]),
            "max_streams": int(row["max_streams"]),
            "status": str(row["status"]),
            "tls_zero_log": bool(row["tls_zero_log"]),
            "udp_fallback_used": bool(row["udp_fallback_used"]),
            "bytes_total": int(row["bytes_total"]),
            "bytes_completed": int(row["bytes_completed"]),
            "throughput_gbps": 0.0,
            "throughput_measured": False,
            "transport_verified": False,
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_transfer(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        url: str,
        bytes_total: int,
        max_streams: int = 16,
        rtt_ms: float = 80.0,
        loss_pct: float = 0.2,
        udp_blocked: bool = False,
        tls_zero_log: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._db.transaction():
            self._limiter.consume(tenant_id)
            safe_url = validate_public_https_url(url)
            if type(bytes_total) is not int or not 0 < bytes_total <= 2**63 - 1:
                raise DomainValidationError("bytes_total must be a positive integer.")
            if type(max_streams) is not int or not 1 <= max_streams <= 256:
                raise DomainValidationError("max_streams must be between 1 and 256.")

            if type(udp_blocked) is not bool or type(tls_zero_log) is not bool:
                raise DomainValidationError("Transfer flags must be boolean.")
            profile = select_congestion_profile(rtt_ms, loss_pct)
            req_payload = {
                "url": safe_url,
                "bytes_total": bytes_total,
                "max_streams": max_streams,
                "rtt_ms": rtt_ms,
                "loss_pct": loss_pct,
                "udp_blocked": udp_blocked,
                "tls_zero_log": tls_zero_log,
            }
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=req_payload,
            )
            if hit is not None:
                return hit.status, hit.body

            degraded = self._breaker.is_degraded(tenant_id)
            use_http2_fallback = bool(udp_blocked or degraded)
            protocol = (
                "http2_tls13_fallback" if use_http2_fallback else "http3_quic_bbrv2"
            )
            if udp_blocked:
                self._breaker.record_failure(tenant_id)

            transfer_id = f"quic_{secrets.token_hex(8)}"
            now = utc_now_iso()
            self._db.conn.execute(
                """
                INSERT INTO svd_b1_quic_transfers (
                    transfer_id, tenant_id, url, protocol, congestion_profile,
                    max_streams, status, tls_zero_log, udp_fallback_used,
                    bytes_total, bytes_completed, throughput_gbps, version, deleted,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, 0, 0.0, 1, 0, ?, ?)
                """,
                (
                    transfer_id,
                    tenant_id,
                    safe_url,
                    protocol,
                    profile,
                    max_streams,
                    1 if tls_zero_log else 0,
                    1 if use_http2_fallback else 0,
                    bytes_total,
                    now,
                    now,
                ),
            )
            record = self.get_transfer(tenant_id, transfer_id)
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=transfer_id,
                actor_id=actor_id,
                units_consumed=1,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=transfer_id,
                data={
                    "action": "created",
                    "protocol": protocol,
                    "udp_fallback_used": use_http2_fallback,
                },
            )
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                response_status=201,
                response_body=record,
            )
            return 201, record

    def list_transfers(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b1_quic_transfers
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_transfer(self, tenant_id: str, transfer_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b1_quic_transfers
            WHERE tenant_id = ? AND transfer_id = ? AND deleted = 0
            """,
            (tenant_id, transfer_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"QUIC transfer '{transfer_id}' not found.")
        return self._row_to_dict(row)

    def update_progress(
        self,
        tenant_id: str,
        actor_id: str,
        transfer_id: str,
        *,
        bytes_completed: int,
        expected_version: int,
        status: str | None = None,
    ) -> dict[str, Any]:
        with self._db.transaction():
            if type(expected_version) is not int or expected_version <= 0:
                raise DomainValidationError(
                    "expected_version must be a positive integer."
                )
            current = self.get_transfer(tenant_id, transfer_id)
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    f"Expected version {expected_version}, current is {current['version']}.",
                    current_version=current["version"],
                )
            if current["status"] in {"completed", "failed"}:
                raise DomainValidationError("Terminal transfers cannot be updated.")
            if (
                type(bytes_completed) is not int
                or not current["bytes_completed"]
                <= bytes_completed
                <= current["bytes_total"]
            ):
                raise DomainValidationError(
                    "bytes_completed must be monotonic and within the declared total."
                )
            next_status = (
                status
                if status is not None
                else (
                    "completed"
                    if bytes_completed == current["bytes_total"]
                    else "running"
                )
            )
            if not isinstance(next_status, str) or next_status not in {
                "running",
                "completed",
                "failed",
            }:
                raise DomainValidationError(f"Invalid transfer status: {next_status}")

            if (next_status == "completed") != (
                bytes_completed == current["bytes_total"]
            ):
                raise DomainValidationError(
                    "Completed status requires exactly the declared byte total."
                )
            delta_bytes = bytes_completed - current["bytes_completed"]
            # Metadata updates are not network measurements. Leave throughput unknown (0).
            measured_gbps = 0.0
            now = utc_now_iso()
            cur = self._db.conn.execute(
                """
                UPDATE svd_b1_quic_transfers
                SET bytes_completed = ?, status = ?, throughput_gbps = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND transfer_id = ? AND version = ? AND deleted = 0
                """,
                (
                    bytes_completed,
                    next_status,
                    measured_gbps,
                    now,
                    tenant_id,
                    transfer_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    "Concurrent modification detected.",
                    current_version=current["version"],
                )
            if delta_bytes > 0:
                self._db.append_usage_ledger(
                    tenant_id=tenant_id,
                    feature_id=FEATURE_ID,
                    resource_id=transfer_id,
                    actor_id=actor_id,
                    bytes_transferred=delta_bytes,
                    units_consumed=1,
                )
            updated = self.get_transfer(tenant_id, transfer_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=transfer_id,
                data={
                    "action": "progress",
                    "status": next_status,
                    "bytes_completed": bytes_completed,
                },
            )
            return updated

    def delete_transfer(
        self,
        tenant_id: str,
        actor_id: str,
        transfer_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        with self._db.transaction():
            if type(expected_version) is not int or expected_version <= 0:
                raise DomainValidationError(
                    "expected_version must be a positive integer."
                )
            current = self.get_transfer(tenant_id, transfer_id)
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    f"Expected version {expected_version}, current is {current['version']}.",
                    current_version=current["version"],
                )
            cur = self._db.conn.execute(
                """
                UPDATE svd_b1_quic_transfers
                SET deleted = 1, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND transfer_id = ? AND version = ? AND deleted = 0
                """,
                (utc_now_iso(), tenant_id, transfer_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    "Concurrent modification detected.",
                    current_version=current["version"],
                )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=transfer_id,
                data={"action": "deleted", "actor_id": actor_id},
            )
            return {"deleted": True, "transfer_id": transfer_id}
