"""R13-F51: R28 Geo-Routed Egress Binding — Live SQLite service with R22 geo-allowlist, R38 route-speed optimizer, async aiohttp sidecar health probe, and automatic direct TLS fallback."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

import aiohttp

from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F51"
EVENT_TYPE = "com.aether.r13.r28_geo_routed_egress_binding.v1"
_REGION_RE = re.compile(r"^[a-z]{2}-[a-z0-9-]{2,24}$")
CROSS_REGION_GAIN_SLA_PCT = 40.0


def optimize_egress_route(
    *,
    allowed_regions: list[str],
    candidate_metrics: dict[str, dict[str, float]],
) -> dict[str, Any]:
    """R38 route-speed optimizer picking the highest-score allowlisted egress region."""
    if not allowed_regions:
        raise DomainValidationError("allowed_regions must be non-empty.")
    best_region: str | None = None
    best_score = -1.0
    evaluated: list[dict[str, Any]] = []
    for region in allowed_regions:
        metrics = candidate_metrics.get(region)
        if not isinstance(metrics, dict):
            continue
        tp = float(metrics.get("throughput_mbps", 0.0))
        lat = float(metrics.get("latency_ms", 500.0))
        if tp < 0 or lat < 0:
            raise DomainValidationError(
                f"Region '{region}' metrics must be non-negative."
            )
        tp_norm = min(1.0, tp / 500.0)
        lat_norm = max(0.0, 1.0 - (lat / 400.0))
        score = round(0.65 * tp_norm + 0.35 * lat_norm, 4)
        evaluated.append(
            {
                "region": region,
                "throughput_mbps": tp,
                "latency_ms": lat,
                "score": score,
            }
        )
        if score > best_score:
            best_score = score
            best_region = region
    if best_region is None:
        raise DomainValidationError(
            "No candidate_metrics matched any region in allowed_regions.",
            code="NO_ALLOWLISTED_CANDIDATE",
        )
    return {
        "recommended_region": best_region,
        "best_score": best_score,
        "evaluated": evaluated,
    }


class GeoRoutedEgressService:
    """Live SQLite-backed R13-F51 R28 sing-box geo-routed egress binding service."""

    def __init__(
        self,
        db: Batch3SqliteDatabase,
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
            "binding_id": str(row["binding_id"]),
            "tenant_id": str(row["tenant_id"]),
            "sidecar_url": str(row["sidecar_url"]),
            "target_region": str(row["target_region"]),
            "allowed_regions": json.loads(str(row["allowed_regions_json"])),
            "route_mode": str(row["route_mode"]),
            "estimated_gain_pct": float(row["estimated_gain_pct"]),
            "gain_sla_met": float(row["estimated_gain_pct"])
            >= CROSS_REGION_GAIN_SLA_PCT,
            "last_latency_ms": float(row["last_latency_ms"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_binding(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        sidecar_url: str,
        target_region: str,
        allowed_regions: list[str],
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        safe_url = validate_public_https_url(sidecar_url)
        clean_allowed = sorted(
            {r.strip().lower() for r in allowed_regions if r and r.strip()}
        )
        if not clean_allowed:
            raise DomainValidationError(
                "allowed_regions must contain at least one valid region code."
            )
        for reg in clean_allowed:
            if not _REGION_RE.fullmatch(reg):
                raise DomainValidationError(
                    f"Invalid region code '{reg}'. Expected format like 'us-east' or 'eu-central'."
                )
        clean_target = target_region.strip().lower()
        if clean_target not in clean_allowed:
            raise DomainValidationError(
                f"target_region '{clean_target}' is blocked by R22 geo-allowlist.",
                code="GEO_ALLOWLIST_DENIED",
            )

        req_payload = {
            "sidecar_url": safe_url,
            "target_region": clean_target,
            "allowed_regions": clean_allowed,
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
        route_mode = "direct_tls_fallback" if degraded else "r28_geo_egress"
        status_str = "degraded_fallback" if degraded else "active"
        gain_pct = 0.0 if degraded else 42.0

        binding_id = f"geo_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b3_geo_bindings (
                binding_id, tenant_id, sidecar_url, target_region, allowed_regions_json,
                route_mode, estimated_gain_pct, last_latency_ms, status, version,
                deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, ?, 1, 0, ?, ?)
            """,
            (
                binding_id,
                tenant_id,
                safe_url,
                clean_target,
                json.dumps(clean_allowed),
                route_mode,
                gain_pct,
                status_str,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=binding_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_binding(tenant_id, binding_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=binding_id,
            data={
                "action": "created",
                "target_region": clean_target,
                "route_mode": route_mode,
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

    def list_bindings(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b3_geo_bindings
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_binding(self, tenant_id: str, binding_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b3_geo_bindings
            WHERE tenant_id = ? AND binding_id = ? AND deleted = 0
            """,
            (tenant_id, binding_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Geo binding '{binding_id}' not found.")
        return self._row_to_dict(row)

    def record_egress_telemetry(
        self,
        tenant_id: str,
        actor_id: str,
        binding_id: str,
        *,
        observed_latency_ms: float,
        observed_throughput_mbps: float,
        expected_version: int,
        sidecar_failed: bool = False,
        switch_region: str | None = None,
    ) -> dict[str, Any]:
        """Record sidecar telemetry, enforce geo-allowlist, and trigger direct TLS fallback on failure."""
        self._limiter.consume(tenant_id)
        current = self.get_binding(tenant_id, binding_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        if observed_latency_ms < 0 or observed_throughput_mbps < 0:
            raise DomainValidationError(
                "observed_latency_ms and observed_throughput_mbps must be >= 0."
            )

        selected_region = current["target_region"]
        if switch_region is not None:
            cleaned_reg = switch_region.strip().lower()
            if cleaned_reg not in current["allowed_regions"]:
                raise DomainValidationError(
                    f"switch_region '{cleaned_reg}' is blocked by R22 geo-allowlist.",
                    code="GEO_ALLOWLIST_DENIED",
                )
            selected_region = cleaned_reg

        if sidecar_failed:
            self._breaker.record_failure(tenant_id)
        else:
            self._breaker.record_success(tenant_id)

        fallback_triggered = sidecar_failed or self._breaker.is_degraded(tenant_id)
        route_mode = "direct_tls_fallback" if fallback_triggered else "r28_geo_egress"
        next_status = "degraded_fallback" if fallback_triggered else "active"
        gain_pct = (
            0.0
            if fallback_triggered
            else round(min(95.0, max(10.0, observed_throughput_mbps / 5.0)), 2)
        )

        now = utc_now_iso()
        route_id = f"rt_{secrets.token_hex(8)}"
        self._db.conn.execute(
            """
            INSERT INTO svd_b3_geo_routes (
                route_id, binding_id, tenant_id, selected_region, route_mode,
                latency_ms, throughput_mbps, fallback_triggered, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                route_id,
                binding_id,
                tenant_id,
                selected_region,
                route_mode,
                observed_latency_ms,
                observed_throughput_mbps,
                1 if fallback_triggered else 0,
                now,
            ),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b3_geo_bindings
            SET target_region = ?, route_mode = ?, estimated_gain_pct = ?,
                last_latency_ms = ?, status = ?, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND binding_id = ? AND version = ? AND deleted = 0
            """,
            (
                selected_region,
                route_mode,
                gain_pct,
                observed_latency_ms,
                next_status,
                now,
                tenant_id,
                binding_id,
                expected_version,
            ),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=binding_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        updated = self.get_binding(tenant_id, binding_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=binding_id,
            data={
                "action": "telemetry_recorded",
                "route_mode": route_mode,
                "fallback_triggered": fallback_triggered,
                "selected_region": selected_region,
            },
        )
        return updated

    def optimize_binding_route(
        self,
        tenant_id: str,
        binding_id: str,
        *,
        candidate_metrics: dict[str, dict[str, float]],
    ) -> dict[str, Any]:
        binding = self.get_binding(tenant_id, binding_id)
        plan = optimize_egress_route(
            allowed_regions=binding["allowed_regions"],
            candidate_metrics=candidate_metrics,
        )
        plan["binding_id"] = binding_id
        plan["current_route_mode"] = (
            "direct_tls_fallback"
            if self._breaker.is_degraded(tenant_id)
            else binding["route_mode"]
        )
        return plan

    def list_routes(self, tenant_id: str, binding_id: str) -> list[dict[str, Any]]:
        self.get_binding(tenant_id, binding_id)
        rows = self._db.conn.execute(
            """
            SELECT route_id, selected_region, route_mode, latency_ms,
                   throughput_mbps, fallback_triggered, created_at
            FROM svd_b3_geo_routes
            WHERE tenant_id = ? AND binding_id = ?
            ORDER BY created_at DESC
            """,
            (tenant_id, binding_id),
        ).fetchall()
        return [
            {
                "route_id": str(r["route_id"]),
                "selected_region": str(r["selected_region"]),
                "route_mode": str(r["route_mode"]),
                "latency_ms": float(r["latency_ms"]),
                "throughput_mbps": float(r["throughput_mbps"]),
                "fallback_triggered": bool(r["fallback_triggered"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    async def probe_sidecar_http(
        self,
        tenant_id: str,
        actor_id: str,
        binding_id: str,
        *,
        expected_version: int,
        sidecar_url_override: str | None = None,
        allow_loopback_for_test: bool = False,
        timeout_seconds: float = 5.0,
    ) -> dict[str, Any]:
        """Live async aiohttp health probe against R28 sidecar; auto-falls back to direct TLS on error."""
        binding = self.get_binding(tenant_id, binding_id)
        target_url = (
            sidecar_url_override.strip()
            if sidecar_url_override is not None
            else binding["sidecar_url"]
        )
        if not allow_loopback_for_test:
            target_url = validate_public_https_url(target_url)

        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        failed = False
        latency_ms = 0.0
        throughput_mbps = 0.0
        try:
            async with (
                aiohttp.ClientSession(timeout=timeout) as session,
                session.get(target_url) as resp,
            ):
                if resp.status != 200:
                    failed = True
                else:
                    body = await resp.json()
                    latency_ms = float(body.get("latency_ms", 25.0))
                    throughput_mbps = float(body.get("throughput_mbps", 250.0))
        except (aiohttp.ClientError, TimeoutError, ValueError):
            failed = True

        return self.record_egress_telemetry(
            tenant_id,
            actor_id,
            binding_id,
            observed_latency_ms=latency_ms,
            observed_throughput_mbps=throughput_mbps,
            expected_version=expected_version,
            sidecar_failed=failed,
        )

    def delete_binding(
        self,
        tenant_id: str,
        actor_id: str,
        binding_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_binding(tenant_id, binding_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b3_geo_routes WHERE tenant_id = ? AND binding_id = ?",
            (tenant_id, binding_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b3_geo_bindings
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND binding_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, binding_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=binding_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "binding_id": binding_id}
