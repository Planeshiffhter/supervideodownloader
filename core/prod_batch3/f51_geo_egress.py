"""R13-F51: inert binding review and fail-closed policy evidence."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

import hashlib
import math
from functools import wraps
from urllib.parse import urlparse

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


def _atomic(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._db.transaction():
            return method(self, *args, **kwargs)

    return wrapped


def _bounded_number(value, maximum):
    return (
        type(value) in (int, float) and 0 <= value <= maximum and math.isfinite(value)
    )


def optimize_egress_route(*, allowed_regions, candidate_metrics):
    """No selection of alternative egress regions from caller metrics."""
    raise DomainValidationError(
        "External route selection is not configured.", code="EGRESS_DISABLED"
    )


class GeoRoutedEgressService:
    """Inert metadata only; no transport, region switching, or fallback."""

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
            "sidecar_url": None,
            "target_region": str(row["target_region"]),
            "allowed_regions": json.loads(str(row["allowed_regions_json"])),
            "route_mode": "blocked",
            "estimated_gain_pct": 0.0,
            "gain_sla_met": False,
            "transport_authorized": False,
            "last_latency_ms": float(row["last_latency_ms"]),
            "status": "blocked"
            if row["status"] != "review_pending"
            else "review_pending",
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @_atomic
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
        if (
            not isinstance(sidecar_url, str)
            or len(sidecar_url) > 2048
            or any(ord(c) < 33 for c in sidecar_url)
        ):
            raise DomainValidationError("Invalid inert locator.")
        try:
            parsed = urlparse(sidecar_url)
        except ValueError as exc:
            raise DomainValidationError("Invalid inert locator.") from exc
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise DomainValidationError("Credentials, queries and fragments forbidden.")
        safe_url = hashlib.sha256(
            validate_public_https_url(sidecar_url).encode()
        ).hexdigest()
        if (
            not isinstance(allowed_regions, list)
            or not 1 <= len(allowed_regions) <= 16
            or any(not isinstance(r, str) for r in allowed_regions)
        ):
            raise DomainValidationError("Invalid region list.")
        if not isinstance(target_region, str):
            raise DomainValidationError("Invalid target region.")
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
            "sidecar_locator_sha256": safe_url,
            "actor_id": actor_id,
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
            self.get_binding(tenant_id, hit.body["binding_id"])
            return hit.status, hit.body

        route_mode = "blocked"
        status_str = "review_pending"
        gain_pct = 0.0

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
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=binding_id,
            actor_id=actor_id,
            units_consumed=0,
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

    @_atomic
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
        """Record bounded declared observations without changing network route."""
        self._limiter.consume(tenant_id)
        current = self.get_binding(tenant_id, binding_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        if (
            not _bounded_number(observed_latency_ms, 60000)
            or not _bounded_number(observed_throughput_mbps, 100000)
            or type(sidecar_failed) is not bool
        ):
            raise DomainValidationError(
                "observed_latency_ms and observed_throughput_mbps must be >= 0."
            )

        selected_region = current["target_region"]
        if switch_region is not None:
            raise DomainValidationError(
                "Region switching is disabled.", code="EGRESS_DISABLED"
            )
        fallback_triggered = False
        route_mode = "blocked"
        next_status = "blocked" if sidecar_failed else "review_pending"
        gain_pct = 0.0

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
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=binding_id,
            actor_id=actor_id,
            units_consumed=0,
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
        self.get_binding(tenant_id, binding_id)
        raise DomainValidationError(
            "External route selection is not configured.", code="EGRESS_DISABLED"
        )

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
                "route_mode": "blocked",
                "latency_ms": float(r["latency_ms"]),
                "throughput_mbps": float(r["throughput_mbps"]),
                "fallback_triggered": False,
                "historical_observation_only": True,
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
        """Fail closed; never contact an untrusted sidecar."""
        self.get_binding(tenant_id, binding_id)
        raise DomainValidationError(
            "External sidecar access is disabled.", code="EGRESS_DISABLED"
        )

    @_atomic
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
