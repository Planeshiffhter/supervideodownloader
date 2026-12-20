"""R13-F69: Proxy-Free LAN Peer Cache (mDNS) production service."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
from typing import Any

from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
)

_FEATURE_ID = "R13-F69"
_EVENT_SOURCE = "/svd/batch6/r13-f69"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_DISCOVERY_MODES = frozenset({"mdns", "manual_seed"})
_VALID_CACHE_STATUSES = frozenset({"active", "paused", "disabled"})


def _validate_sha256(value: str, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(
            f"{field_name} must be a 64-character hex SHA-256 string.",
            code="INVALID_SHA256",
        )
    normalized = value.strip().lower()
    if not _SHA256_RE.match(normalized):
        raise DomainValidationError(
            f"{field_name} must be a 64-character hex SHA-256 string.",
            code="INVALID_SHA256",
        )
    return normalized


def _validate_private_subnet(
    subnet_cidr: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not isinstance(subnet_cidr, str) or not subnet_cidr.strip():
        raise DomainValidationError(
            "subnet_cidr must be a non-empty CIDR string.",
            code="INVALID_SUBNET",
        )
    try:
        net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
    except ValueError as exc:
        raise DomainValidationError(
            f"Invalid subnet_cidr '{subnet_cidr}': {exc}",
            code="INVALID_SUBNET",
        ) from exc
    if not net.is_private:
        raise DomainValidationError(
            f"subnet_cidr '{subnet_cidr}' must be a private LAN range.",
            code="NON_PRIVATE_SUBNET",
        )
    return net


def _validate_mdns_service_name(mdns_service_name: str) -> str:
    if not isinstance(mdns_service_name, str) or not mdns_service_name.strip():
        raise DomainValidationError(
            "mdns_service_name must be a non-empty string ending with '.local'.",
            code="INVALID_MDNS_SERVICE_NAME",
        )
    cleaned = mdns_service_name.strip().lower()
    if not cleaned.endswith(".local") or len(cleaned) <= len(".local"):
        raise DomainValidationError(
            "mdns_service_name must end with '.local'.",
            code="INVALID_MDNS_SERVICE_NAME",
        )
    return cleaned


def _row_to_cache(row: Any) -> dict[str, Any]:
    return {
        "cache_id": row["cache_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "mdns_service_name": row["mdns_service_name"],
        "subnet_cidr": row["subnet_cidr"],
        "allow_manual_seed": bool(row["allow_manual_seed"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deleted_at": row["deleted_at"],
    }


def _row_to_peer(row: Any) -> dict[str, Any]:
    return {
        "peer_id": row["peer_id"],
        "cache_id": row["cache_id"],
        "tenant_id": row["tenant_id"],
        "peer_hostname": row["peer_hostname"],
        "lan_ip": row["lan_ip"],
        "quic_port": int(row["quic_port"]),
        "discovery_mode": row["discovery_mode"],
        "peer_pubkey_sha256": row["peer_pubkey_sha256"],
        "cached_hashes": json.loads(row["cached_hashes_json"]),
        "link_speed_gbps": float(row["link_speed_gbps"]),
        "last_seen_at": row["last_seen_at"],
    }


class LanPeerCacheService:
    """Manages proxy-free mDNS LAN peer caches, peer registration, and resolution."""

    def __init__(self, db: Batch6SqliteDatabase) -> None:
        self.db = db

    def create_cache(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        mdns_service_name: str = "_svd-lan._udp.local",
        subnet_cidr: str = "192.168.0.0/16",
        allow_manual_seed: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        if not isinstance(name, str) or not name.strip():
            raise DomainValidationError("name must be a non-empty string.")
        cleaned_name = name.strip()
        cleaned_service = _validate_mdns_service_name(mdns_service_name)
        net = _validate_private_subnet(subnet_cidr)
        normalized_cidr = str(net)

        request_payload = {
            "actor_id": actor_id,
            "name": cleaned_name,
            "mdns_service_name": cleaned_service,
            "subnet_cidr": normalized_cidr,
            "allow_manual_seed": bool(allow_manual_seed),
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f69.create_cache",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        cache_id = f"lpc_{secrets.token_hex(12)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_lan_caches
                (cache_id, tenant_id, owner_actor_id, name, mdns_service_name,
                 subnet_cidr, allow_manual_seed, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    cache_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    cleaned_service,
                    normalized_cidr,
                    1 if allow_manual_seed else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_lan_caches WHERE cache_id = ?",
                (cache_id,),
            ).fetchone()

        result = _row_to_cache(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=cache_id,
            operation="create_cache",
            units=1.0,
            unit_kind="ops",
            metadata={"subnet_cidr": normalized_cidr},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f69.cache.created",
            source=_EVENT_SOURCE,
            subject=f"lan_cache/{cache_id}",
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "cache_id": cache_id,
                "name": cleaned_name,
                "mdns_service_name": cleaned_service,
                "subnet_cidr": normalized_cidr,
                "allow_manual_seed": bool(allow_manual_seed),
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f69.create_cache",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_caches(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_lan_caches
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC, cache_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_cache(row) for row in rows]

    def get_cache(self, *, tenant_id: str, cache_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_lan_caches
                WHERE tenant_id = ? AND cache_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, cache_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"LAN cache '{cache_id}' not found for tenant '{tenant_id}'."
                )
            peer_rows = conn.execute(
                """
                SELECT * FROM svd_b6_lan_peers
                WHERE tenant_id = ? AND cache_id = ?
                ORDER BY link_speed_gbps DESC, last_seen_at DESC
                """,
                (tenant_id, cache_id),
            ).fetchall()
        result = _row_to_cache(row)
        result["peers"] = [_row_to_peer(peer) for peer in peer_rows]
        return result

    def update_cache(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cache_id: str,
        expected_version: int,
        name: str | None = None,
        allow_manual_seed: bool | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        current = self.get_cache(tenant_id=tenant_id, cache_id=cache_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for LAN cache '{cache_id}'.",
                current_version=current["version"],
            )

        new_name = current["name"]
        if name is not None:
            if not isinstance(name, str) or not name.strip():
                raise DomainValidationError("name must be a non-empty string.")
            new_name = name.strip()

        new_allow_seed = (
            current["allow_manual_seed"]
            if allow_manual_seed is None
            else bool(allow_manual_seed)
        )
        new_status = current["status"]
        if status is not None:
            if status not in _VALID_CACHE_STATUSES:
                raise DomainValidationError(
                    f"Invalid cache status '{status}'.",
                    code="INVALID_STATUS",
                )
            new_status = status

        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE svd_b6_lan_caches
                SET name = ?, allow_manual_seed = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE cache_id = ? AND tenant_id = ? AND version = ?
                  AND deleted_at IS NULL
                """,
                (
                    new_name,
                    1 if new_allow_seed else 0,
                    new_status,
                    now,
                    cache_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    "SELECT version FROM svd_b6_lan_caches WHERE cache_id = ?",
                    (cache_id,),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version mismatch for LAN cache '{cache_id}'.",
                    current_version=int(latest["version"]) if latest else -1,
                )
            row = conn.execute(
                "SELECT * FROM svd_b6_lan_caches WHERE cache_id = ?",
                (cache_id,),
            ).fetchone()

        result = _row_to_cache(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=cache_id,
            operation="update_cache",
            units=1.0,
            unit_kind="ops",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f69.cache.updated",
            source=_EVENT_SOURCE,
            subject=f"lan_cache/{cache_id}",
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "cache_id": cache_id,
                "version": result["version"],
                "status": result["status"],
                "allow_manual_seed": result["allow_manual_seed"],
            },
        )
        return result

    def delete_cache(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cache_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        current = self.get_cache(tenant_id=tenant_id, cache_id=cache_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for LAN cache '{cache_id}'.",
                current_version=current["version"],
            )

        now = utc_now_iso()
        with self.db.connect() as conn:
            peer_cursor = conn.execute(
                """
                DELETE FROM svd_b6_lan_peers
                WHERE cache_id = ? AND tenant_id = ?
                """,
                (cache_id, tenant_id),
            )
            parent_cursor = conn.execute(
                """
                UPDATE svd_b6_lan_caches
                SET deleted_at = ?, status = 'deleted',
                    version = version + 1, updated_at = ?
                WHERE cache_id = ? AND tenant_id = ? AND version = ?
                  AND deleted_at IS NULL
                """,
                (now, now, cache_id, tenant_id, expected_version),
            )
            if parent_cursor.rowcount != 1:
                latest = conn.execute(
                    "SELECT version FROM svd_b6_lan_caches WHERE cache_id = ?",
                    (cache_id,),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version mismatch for LAN cache '{cache_id}'.",
                    current_version=int(latest["version"]) if latest else -1,
                )

        new_version = expected_version + 1
        peers_removed = int(peer_cursor.rowcount)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=cache_id,
            operation="delete_cache",
            units=1.0,
            unit_kind="ops",
            metadata={"peers_removed": peers_removed},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f69.cache.deleted",
            source=_EVENT_SOURCE,
            subject=f"lan_cache/{cache_id}",
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "cache_id": cache_id,
                "version": new_version,
                "deleted_at": now,
                "peers_removed": peers_removed,
            },
        )
        return {
            "cache_id": cache_id,
            "deleted": True,
            "deleted_at": now,
            "version": new_version,
            "peers_removed": peers_removed,
        }

    def register_peer(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cache_id: str,
        peer_hostname: str,
        lan_ip: str,
        quic_port: int = 4433,
        discovery_mode: str = "mdns",
        peer_pubkey_sha256: str,
        cached_hashes: list[str],
        link_speed_gbps: float = 5.0,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        cache = self.get_cache(tenant_id=tenant_id, cache_id=cache_id)

        if not isinstance(peer_hostname, str) or not peer_hostname.strip():
            raise DomainValidationError("peer_hostname must be a non-empty string.")
        cleaned_hostname = peer_hostname.strip()

        if discovery_mode not in _VALID_DISCOVERY_MODES:
            raise DomainValidationError(
                f"Invalid discovery_mode '{discovery_mode}'.",
                code="INVALID_DISCOVERY_MODE",
            )
        if discovery_mode == "manual_seed" and not cache["allow_manual_seed"]:
            raise DomainValidationError(
                "Manual seed discovery is disabled for this LAN cache.",
                code="MANUAL_SEED_DISABLED",
            )

        try:
            ip = ipaddress.ip_address(lan_ip.strip())
        except ValueError as exc:
            raise DomainValidationError(
                f"Invalid lan_ip '{lan_ip}': {exc}",
                code="PEER_OUTSIDE_SUBNET",
            ) from exc

        subnet = ipaddress.ip_network(cache["subnet_cidr"], strict=False)
        if not ip.is_private or ip not in subnet:
            raise DomainValidationError(
                f"Peer IP '{ip}' is outside private subnet '{subnet}'.",
                code="PEER_OUTSIDE_SUBNET",
            )

        if not isinstance(quic_port, int) or not (1 <= quic_port <= 65535):
            raise DomainValidationError("quic_port must be between 1 and 65535.")

        if link_speed_gbps <= 0:
            raise DomainValidationError("link_speed_gbps must be positive.")

        pubkey_hex = _validate_sha256(
            peer_pubkey_sha256, field_name="peer_pubkey_sha256"
        )
        normalized_hashes: list[str] = []
        seen: set[str] = set()
        for asset_hash in cached_hashes:
            digest = _validate_sha256(asset_hash, field_name="cached_hashes item")
            if digest not in seen:
                seen.add(digest)
                normalized_hashes.append(digest)

        now = utc_now_iso()
        peer_id = f"lpp_{secrets.token_hex(12)}"
        hashes_json = json.dumps(normalized_hashes)
        normalized_ip = str(ip)

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_lan_peers
                (peer_id, cache_id, tenant_id, peer_hostname, lan_ip, quic_port,
                 discovery_mode, peer_pubkey_sha256, cached_hashes_json,
                 link_speed_gbps, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_id, lan_ip, quic_port) DO UPDATE SET
                    peer_hostname = excluded.peer_hostname,
                    discovery_mode = excluded.discovery_mode,
                    peer_pubkey_sha256 = excluded.peer_pubkey_sha256,
                    cached_hashes_json = excluded.cached_hashes_json,
                    link_speed_gbps = excluded.link_speed_gbps,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    peer_id,
                    cache_id,
                    tenant_id,
                    cleaned_hostname,
                    normalized_ip,
                    quic_port,
                    discovery_mode,
                    pubkey_hex,
                    hashes_json,
                    float(link_speed_gbps),
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM svd_b6_lan_peers
                WHERE cache_id = ? AND lan_ip = ? AND quic_port = ?
                """,
                (cache_id, normalized_ip, quic_port),
            ).fetchone()

        result = _row_to_peer(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=cache_id,
            operation="register_peer",
            units=1.0,
            unit_kind="ops",
            metadata={
                "peer_id": result["peer_id"],
                "discovery_mode": discovery_mode,
                "cached_hash_count": len(normalized_hashes),
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f69.peer.registered",
            source=_EVENT_SOURCE,
            subject=f"lan_cache/{cache_id}/peer/{result['peer_id']}",
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "cache_id": cache_id,
                "peer_id": result["peer_id"],
                "lan_ip": normalized_ip,
                "quic_port": quic_port,
                "discovery_mode": discovery_mode,
                "link_speed_gbps": float(link_speed_gbps),
                "cached_hash_count": len(normalized_hashes),
            },
        )
        return result

    def resolve_asset(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cache_id: str,
        asset_sha256: str,
        asset_size_bytes: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.get_cache(tenant_id=tenant_id, cache_id=cache_id)
        target_hash = _validate_sha256(asset_sha256, field_name="asset_sha256")
        if not isinstance(asset_size_bytes, int) or asset_size_bytes < 0:
            raise DomainValidationError("asset_size_bytes must be a non-negative int.")

        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_lan_peers
                WHERE tenant_id = ? AND cache_id = ?
                ORDER BY link_speed_gbps DESC, last_seen_at DESC
                """,
                (tenant_id, cache_id),
            ).fetchall()

        candidates = [
            peer
            for peer in (_row_to_peer(row) for row in rows)
            if target_hash in peer["cached_hashes"]
        ]
        if not candidates:
            self.db.record_usage(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=_FEATURE_ID,
                resource_id=cache_id,
                operation="resolve_asset_miss",
                units=1.0,
                unit_kind="ops",
                metadata={"asset_sha256": target_hash},
            )
            return {
                "cache_hit": False,
                "selected_peer": None,
                "candidate_count": 0,
                "peer_auth_token": None,
                "wan_bytes_saved": 0,
                "fallback": "origin_wan",
            }

        selected = candidates[0]
        peer_id = selected["peer_id"]
        token_msg = f"{tenant_id}|{cache_id}|{peer_id}|{target_hash}"
        peer_auth_token = hmac_sha256_hex(self.db.signing_secret, token_msg)
        bits_per_sec = max(1.0, selected["link_speed_gbps"] * 1_000_000_000.0)
        estimated_transfer_sec = round((asset_size_bytes * 8.0) / bits_per_sec, 4)

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=cache_id,
            operation="resolve_asset_hit",
            units=float(asset_size_bytes),
            unit_kind="wan_bytes_saved",
            metadata={"peer_id": peer_id, "asset_sha256": target_hash},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f69.asset.resolved",
            source=_EVENT_SOURCE,
            subject=f"lan_cache/{cache_id}/asset/{target_hash[:12]}",
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "cache_id": cache_id,
                "peer_id": peer_id,
                "asset_sha256": target_hash,
                "wan_bytes_saved": asset_size_bytes,
                "candidate_count": len(candidates),
            },
        )
        return {
            "cache_hit": True,
            "selected_peer": selected,
            "candidate_count": len(candidates),
            "peer_auth_token": peer_auth_token,
            "wan_bytes_saved": asset_size_bytes,
            "estimated_transfer_sec": estimated_transfer_sec,
        }
