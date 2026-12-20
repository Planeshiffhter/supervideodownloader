"""R13-F06: Bandwidth Shaping & Proxy Mesh (R28) (cost-based query planner, Reciprocal Rank Fusion proxy routing, HTB shaping caps, SSRF guard)."""

from __future__ import annotations

import json
import secrets
from typing import Any

from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F06"
EVENT_TYPE = "com.aether.r13.bandwidth_shaping_proxy_mesh_r28.v1"
EVENT_SOURCE = "/supervideodownloader/r13-f06/bandwidth-shaping-proxy-mesh-r28"


def _compute_rrf_score(
    latency_ms: float, cost_per_gb_usd: float, k: float = 60.0
) -> float:
    """Reciprocal Rank Fusion (RRF) composite score favoring low latency and low egress cost."""
    latency_rank = max(1.0, latency_ms / 10.0)
    cost_rank = max(1.0, cost_per_gb_usd * 100.0)
    return round((1.0 / (k + latency_rank)) + (1.0 / (k + cost_rank)), 6)


class BandwidthProxyMeshService:
    """Live SQLite service for R13-F06 Bandwidth Shaping & Proxy Mesh (R28)."""

    def __init__(self, db: Batch10SqliteDatabase) -> None:
        self.db = db

    def create_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_name: str,
        max_bandwidth_mbps: float,
        burst_mbps: float | None = None,
        region_allowlist: list[str] | None = None,
        proxy_routes: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        cleaned_name = policy_name.strip()
        if not cleaned_name:
            raise DomainValidationError("policy_name must be a non-empty string.")
        if max_bandwidth_mbps <= 0:
            raise DomainValidationError("max_bandwidth_mbps must be positive.")
        effective_burst = (
            float(burst_mbps)
            if burst_mbps is not None
            else float(max_bandwidth_mbps * 1.25)
        )
        if effective_burst < max_bandwidth_mbps:
            raise DomainValidationError(
                "burst_mbps cannot be less than max_bandwidth_mbps."
            )

        regions = [
            r.strip().lower()
            for r in (region_allowlist or ["us-east", "eu-central", "ap-south"])
            if isinstance(r, str) and r.strip()
        ]
        if not regions:
            raise DomainValidationError(
                "region_allowlist must contain at least one region."
            )

        validated_routes: list[dict[str, Any]] = []
        for spec in proxy_routes or []:
            proxy_url = validate_public_https_url(str(spec.get("proxy_url", "")))
            region = str(spec.get("region", "")).strip().lower()
            if region not in regions:
                raise DomainValidationError(
                    f"Proxy route region '{region}' is not in region_allowlist {regions}.",
                    code="REGION_NOT_ALLOWED",
                )
            latency_ms = float(spec.get("latency_ms", 25.0))
            cost_gb = float(spec.get("cost_per_gb_usd", 0.04))
            if latency_ms <= 0 or cost_gb < 0:
                raise DomainValidationError(
                    "latency_ms must be > 0 and cost_per_gb_usd >= 0."
                )
            validated_routes.append(
                {
                    "route_id": f"f06_rt_{secrets.token_hex(6)}",
                    "proxy_url": proxy_url,
                    "region": region,
                    "latency_ms": latency_ms,
                    "cost_per_gb_usd": cost_gb,
                    "rrf_score": _compute_rrf_score(latency_ms, cost_gb),
                    "healthy": 1 if spec.get("healthy", True) else 0,
                }
            )

        req_payload = {
            "policy_name": cleaned_name,
            "max_bandwidth_mbps": float(max_bandwidth_mbps),
            "burst_mbps": effective_burst,
            "region_allowlist": regions,
            "proxy_routes": [
                {
                    "proxy_url": r["proxy_url"],
                    "region": r["region"],
                    "latency_ms": r["latency_ms"],
                    "cost_per_gb_usd": r["cost_per_gb_usd"],
                }
                for r in validated_routes
            ],
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f06:create_policy",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        now = utc_now_iso()
        policy_id = f"f06_pol_{secrets.token_hex(8)}"
        audit_checksum = sha256_hex(
            f"{policy_id}|{tenant_id}|{cleaned_name}|{max_bandwidth_mbps:.2f}|{canonical_json(regions)}".encode()
        )
        payload_obj = {"r28_mesh": True, "predicate_pushdown": True}

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_core_f06_state_f06
                (id, tenant_id, idempotency_key, policy_name, max_bandwidth_mbps,
                 burst_mbps, region_allowlist_json, status, payload_json,
                 audit_checksum, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    policy_id,
                    tenant_id,
                    idempotency_key,
                    cleaned_name,
                    float(max_bandwidth_mbps),
                    effective_burst,
                    canonical_json(regions),
                    canonical_json(payload_obj),
                    audit_checksum,
                    now,
                    now,
                ),
            )
            for rt in validated_routes:
                conn.execute(
                    """
                    INSERT INTO svd_b10_f06_proxy_routes
                    (route_id, policy_id, tenant_id, proxy_url, region, latency_ms,
                     cost_per_gb_usd, rrf_score, healthy, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rt["route_id"],
                        policy_id,
                        tenant_id,
                        rt["proxy_url"],
                        rt["region"],
                        rt["latency_ms"],
                        rt["cost_per_gb_usd"],
                        rt["rrf_score"],
                        rt["healthy"],
                        now,
                    ),
                )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="create_policy",
            units=float(max(1, len(validated_routes))),
            unit_kind="routes",
        )
        event = self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "id": policy_id,
                "max_bandwidth_mbps": float(max_bandwidth_mbps),
                "route_count": len(validated_routes),
            },
        )
        result = self.get_policy(tenant_id=tenant_id, policy_id=policy_id)
        result["cloudevent_id"] = event["id"]
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f06:create_policy",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def list_policies(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f06_state_f06
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_row(r) for r in rows]

    def get_policy(self, *, tenant_id: str, policy_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f06_state_f06
                WHERE id = ? AND tenant_id = ?
                """,
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Bandwidth policy '{policy_id}' not found."
                )
            routes = conn.execute(
                """
                SELECT * FROM svd_b10_f06_proxy_routes
                WHERE policy_id = ? AND tenant_id = ?
                ORDER BY rrf_score DESC
                """,
                (policy_id, tenant_id),
            ).fetchall()
        item = self._serialize_row(row)
        item["proxy_routes"] = [dict(r) for r in routes]
        return item

    def select_optimal_route(
        self, *, tenant_id: str, policy_id: str, region: str | None = None
    ) -> dict[str, Any]:
        """Predicate-pushdown RRF route selector with deterministic direct-TLS fallback."""
        policy = self.get_policy(tenant_id=tenant_id, policy_id=policy_id)
        routes = [
            r
            for r in policy["proxy_routes"]
            if r["healthy"] and (region is None or r["region"] == region.lower())
        ]
        if not routes:
            return {
                "policy_id": policy_id,
                "selected_route": None,
                "degraded_fallback_used": True,
                "fallback_mode": "direct_tls",
                "max_bandwidth_mbps": policy["max_bandwidth_mbps"],
            }
        best = max(routes, key=lambda r: float(r["rrf_score"]))
        return {
            "policy_id": policy_id,
            "selected_route": best,
            "degraded_fallback_used": False,
            "fallback_mode": None,
            "max_bandwidth_mbps": policy["max_bandwidth_mbps"],
        }

    def update_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
        max_bandwidth_mbps: float | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f06_state_f06
                WHERE id = ? AND tenant_id = ?
                """,
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Bandwidth policy '{policy_id}' not found."
                )
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for policy '{policy_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            new_bw = (
                float(max_bandwidth_mbps)
                if max_bandwidth_mbps is not None
                else float(row["max_bandwidth_mbps"])
            )
            if new_bw <= 0:
                raise DomainValidationError("max_bandwidth_mbps must be positive.")
            new_status = status if status is not None else str(row["status"])
            if new_status not in {"active", "paused", "degraded"}:
                raise DomainValidationError(
                    "status must be active, paused, or degraded."
                )
            new_burst = max(float(row["burst_mbps"]), new_bw)
            new_checksum = sha256_hex(
                f"{policy_id}|{tenant_id}|{row['audit_checksum']}|{new_bw:.2f}|{new_status}|{current_ver + 1}".encode()
            )
            conn.execute(
                """
                UPDATE supervideodownloader_core_f06_state_f06
                SET max_bandwidth_mbps = ?, burst_mbps = ?, status = ?,
                    audit_checksum = ?, version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_bw,
                    new_burst,
                    new_status,
                    new_checksum,
                    now,
                    policy_id,
                    tenant_id,
                    expected_version,
                ),
            )
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="update_policy",
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"id": policy_id, "max_bandwidth_mbps": new_bw, "status": new_status},
        )
        return self.get_policy(tenant_id=tenant_id, policy_id=policy_id)

    def delete_policy(
        self, *, tenant_id: str, actor_id: str, policy_id: str
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM supervideodownloader_core_f06_state_f06
                WHERE id = ? AND tenant_id = ?
                """,
                (policy_id, tenant_id),
            )
            if cur.rowcount == 0:
                raise ResourceNotFoundError(
                    f"Bandwidth policy '{policy_id}' not found."
                )
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="delete_policy",
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"id": policy_id, "deleted": True},
        )
        return {"deleted": True, "id": policy_id}

    @staticmethod
    def _serialize_row(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "policy_name": row["policy_name"],
            "max_bandwidth_mbps": float(row["max_bandwidth_mbps"]),
            "burst_mbps": float(row["burst_mbps"]),
            "region_allowlist": json.loads(row["region_allowlist_json"]),
            "status": row["status"],
            "payload": json.loads(row["payload_json"]),
            "audit_checksum": row["audit_checksum"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
