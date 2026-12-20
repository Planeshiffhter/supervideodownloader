"""R13-F56: Cloud-to-Cloud Zero-Egress Relay — Live SQLite service with R38 cheapest-region planner, ephemeral RAM-only relay, R2 zero-egress routing, and async aiohttp streaming relay."""

from __future__ import annotations

import secrets
from typing import Any

import aiohttp

from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F56"
EVENT_TYPE = "com.aether.r13.cloud_to_cloud_zero_egress_relay.v1"
VALID_PROVIDERS = frozenset({"s3", "r2", "gcs"})
EGRESS_USD_PER_GB: dict[str, float] = {"r2": 0.0, "s3": 0.09, "gcs": 0.08}
PLATFORM_RELAY_RATE_USD_PER_GB = 0.04


def plan_cheapest_c2c_route(
    *, source_provider: str, dest_provider: str, size_gb: float
) -> dict[str, Any]:
    """R38 cheapest-region/provider planner routing via R2 zero-egress whenever possible."""
    if size_gb <= 0:
        raise DomainValidationError("size_gb must be positive.")
    src = source_provider.strip().lower()
    dst = dest_provider.strip().lower()
    if src not in VALID_PROVIDERS or dst not in VALID_PROVIDERS:
        raise DomainValidationError(f"Providers must be in {sorted(VALID_PROVIDERS)}.")
    direct_egress_cost = round(size_gb * EGRESS_USD_PER_GB[src], 4)
    if src == "r2" or dst == "r2":
        strategy = "r2_zero_egress"
        egress_cost = 0.0 if src == "r2" else round(size_gb * 0.01, 4)
    elif src == dst:
        strategy = "intra_cloud_direct"
        egress_cost = 0.0
    else:
        strategy = "r2_cf_edge_bridge"
        egress_cost = round(size_gb * 0.02, 4)
    return {
        "source_provider": src,
        "dest_provider": dst,
        "size_gb": size_gb,
        "route_strategy": strategy,
        "direct_egress_usd": direct_egress_cost,
        "optimized_egress_usd": egress_cost,
        "estimated_savings_usd": round(max(0.0, direct_egress_cost - egress_cost), 4),
        "platform_relay_fee_usd": round(size_gb * PLATFORM_RELAY_RATE_USD_PER_GB, 4),
    }


class CloudToCloudRelayService:
    """Live SQLite-backed R13-F56 Cloud-to-Cloud Zero-Egress RAM-only Relay."""

    def __init__(
        self,
        db: Batch4SqliteDatabase,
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
            "relay_id": str(row["relay_id"]),
            "tenant_id": str(row["tenant_id"]),
            "source_provider": str(row["source_provider"]),
            "source_url": str(row["source_url"]),
            "dest_provider": str(row["dest_provider"]),
            "dest_url": str(row["dest_url"]),
            "region": str(row["region"]),
            "route_strategy": str(row["route_strategy"]),
            "ephemeral_ram_only": bool(row["ephemeral_ram_only"]),
            "bytes_relayed": int(row["bytes_relayed"]),
            "estimated_egress_usd": float(row["estimated_egress_usd"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_relay(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        source_provider: str,
        source_url: str,
        dest_provider: str,
        dest_url: str,
        region: str,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        src_p = source_provider.strip().lower()
        dst_p = dest_provider.strip().lower()
        if src_p not in VALID_PROVIDERS or dst_p not in VALID_PROVIDERS:
            raise DomainValidationError(
                f"source_provider and dest_provider must be in {sorted(VALID_PROVIDERS)}."
            )
        safe_src = validate_public_https_url(source_url)
        safe_dst = validate_public_https_url(dest_url)
        clean_region = region.strip().lower()
        if not clean_region:
            raise DomainValidationError("region must be a non-empty string.")

        plan = plan_cheapest_c2c_route(
            source_provider=src_p, dest_provider=dst_p, size_gb=1.0
        )
        req_payload = {
            "source_provider": src_p,
            "source_url": safe_src,
            "dest_provider": dst_p,
            "dest_url": safe_dst,
            "region": clean_region,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        relay_id = f"c2c_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b4_c2c_relays (
                relay_id, tenant_id, source_provider, source_url, dest_provider,
                dest_url, region, route_strategy, ephemeral_ram_only,
                bytes_relayed, estimated_egress_usd, status, version, deleted,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 0.0, 'ready', 1, 0, ?, ?)
            """,
            (
                relay_id,
                tenant_id,
                src_p,
                safe_src,
                dst_p,
                safe_dst,
                clean_region,
                plan["route_strategy"],
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=relay_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_relay(tenant_id, relay_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=relay_id,
            data={"action": "created", "route_strategy": plan["route_strategy"]},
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

    def list_relays(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b4_c2c_relays
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_relay(self, tenant_id: str, relay_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b4_c2c_relays
            WHERE tenant_id = ? AND relay_id = ? AND deleted = 0
            """,
            (tenant_id, relay_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"C2C relay '{relay_id}' not found.")
        return self._row_to_dict(row)

    def relay_ram_buffer(
        self,
        tenant_id: str,
        actor_id: str,
        relay_id: str,
        *,
        payload_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        """Process an ephemeral RAM-only relay hop (never writes payload to disk)."""
        self._limiter.consume(tenant_id)
        current = self.get_relay(tenant_id, relay_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        if not payload_bytes:
            raise DomainValidationError("payload_bytes must be non-empty.")

        byte_len = len(payload_bytes)
        digest = sha256_hex(payload_bytes)
        size_gb = max(byte_len / 1_000_000_000.0, 0.000001)
        plan = plan_cheapest_c2c_route(
            source_provider=current["source_provider"],
            dest_provider=current["dest_provider"],
            size_gb=size_gb,
        )
        hop_cost = plan["optimized_egress_usd"]
        now = utc_now_iso()
        hop_id = f"hop_{secrets.token_hex(8)}"

        self._db.conn.execute(
            """
            INSERT INTO svd_b4_c2c_hops (
                hop_id, relay_id, tenant_id, bytes_relayed, sha256_hex,
                egress_cost_usd, route_strategy, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                hop_id,
                relay_id,
                tenant_id,
                byte_len,
                digest,
                hop_cost,
                plan["route_strategy"],
                now,
            ),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b4_c2c_relays
            SET bytes_relayed = bytes_relayed + ?,
                estimated_egress_usd = estimated_egress_usd + ?,
                status = 'relayed',
                version = version + 1,
                updated_at = ?
            WHERE tenant_id = ? AND relay_id = ? AND version = ? AND deleted = 0
            """,
            (
                byte_len,
                hop_cost,
                now,
                tenant_id,
                relay_id,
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
            resource_id=relay_id,
            actor_id=actor_id,
            bytes_transferred=byte_len,
            bytes_saved=byte_len,
            units_consumed=1,
        )
        updated = self.get_relay(tenant_id, relay_id)
        updated["latest_hop"] = {
            "hop_id": hop_id,
            "bytes_relayed": byte_len,
            "sha256_hex": digest,
            "egress_cost_usd": hop_cost,
            "route_strategy": plan["route_strategy"],
            "ephemeral_ram_only": True,
        }
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=relay_id,
            data={"action": "hop_relayed", "bytes_relayed": byte_len, "sha256": digest},
        )
        return updated

    async def execute_relay_http(
        self,
        tenant_id: str,
        actor_id: str,
        relay_id: str,
        *,
        expected_version: int,
        source_url_override: str | None = None,
        dest_url_override: str | None = None,
        allow_loopback_for_test: bool = False,
        timeout_seconds: float = 5.0,
    ) -> dict[str, Any]:
        """Live async aiohttp RAM-only relay: GET source -> SHA-256 -> PUT destination."""
        relay = self.get_relay(tenant_id, relay_id)
        src_url = source_url_override or relay["source_url"]
        dst_url = dest_url_override or relay["dest_url"]
        if not allow_loopback_for_test:
            src_url = validate_public_https_url(src_url)
            dst_url = validate_public_https_url(dst_url)

        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(src_url) as get_resp:
                if get_resp.status != 200:
                    self._breaker.record_failure(tenant_id)
                    raise DomainValidationError(
                        f"Source GET returned HTTP {get_resp.status}.",
                        code="RELAY_SOURCE_FAILED",
                    )
                payload = await get_resp.read()
            digest = sha256_hex(payload)
            async with session.put(
                dst_url,
                data=payload,
                headers={"X-SVD-SHA256": digest},
            ) as put_resp:
                if put_resp.status not in {200, 201, 204}:
                    self._breaker.record_failure(tenant_id)
                    raise DomainValidationError(
                        f"Destination PUT returned HTTP {put_resp.status}.",
                        code="RELAY_DEST_FAILED",
                    )
        self._breaker.record_success(tenant_id)
        return self.relay_ram_buffer(
            tenant_id,
            actor_id,
            relay_id,
            payload_bytes=payload,
            expected_version=expected_version,
        )

    def list_hops(self, tenant_id: str, relay_id: str) -> list[dict[str, Any]]:
        self.get_relay(tenant_id, relay_id)
        rows = self._db.conn.execute(
            """
            SELECT hop_id, bytes_relayed, sha256_hex, egress_cost_usd,
                   route_strategy, created_at
            FROM svd_b4_c2c_hops
            WHERE tenant_id = ? AND relay_id = ?
            ORDER BY created_at DESC
            """,
            (tenant_id, relay_id),
        ).fetchall()
        return [
            {
                "hop_id": str(r["hop_id"]),
                "bytes_relayed": int(r["bytes_relayed"]),
                "sha256_hex": str(r["sha256_hex"]),
                "egress_cost_usd": float(r["egress_cost_usd"]),
                "route_strategy": str(r["route_strategy"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def delete_relay(
        self,
        tenant_id: str,
        actor_id: str,
        relay_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_relay(tenant_id, relay_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b4_c2c_hops WHERE tenant_id = ? AND relay_id = ?",
            (tenant_id, relay_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b4_c2c_relays
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND relay_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, relay_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=relay_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "relay_id": relay_id}
