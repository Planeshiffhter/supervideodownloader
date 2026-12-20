"""R13-F66: Multi-WAN Bonding (Wi-Fi + 5G).

Implements TLS 1.3 per-subflow multipath WAN bonding (QUIC multipath / MPTCP)
with R38 link-quality scoring, weighted packet striping across Wi-Fi + 5G +
Ethernet/Starlink links, and asymmetric-RTT packet reorder buffer sizing.
"""

from __future__ import annotations

import secrets
from typing import Any

from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    utc_now_iso,
)

SUPPORTED_PROTOCOLS = {"quic_multipath", "mptcp"}
SUPPORTED_LINK_TYPES = {"wifi", "5g", "lte", "ethernet", "starlink"}
APPROVED_TLS13_CIPHERS = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
}


def compute_link_quality_score(
    *, bandwidth_mbps: float, rtt_ms: float, loss_pct: float
) -> float:
    """R38 deterministic link-quality score balancing throughput, RTT, and packet loss."""
    effective_bw = max(0.1, bandwidth_mbps * (1.0 - min(0.95, loss_pct / 100.0)))
    latency_penalty = 1.0 + (rtt_ms / 100.0)
    loss_penalty = 1.0 + (loss_pct * 0.5)
    return round(effective_bw / (latency_penalty * loss_penalty), 4)


class MultiWanBondingService:
    """Live SQLite-backed Multi-WAN Bonding service (R13-F66)."""

    def __init__(self, db: Batch6SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(
        row: Any, subflows: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        return {
            "bond_id": row["bond_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "protocol": row["protocol"],
            "reorder_buffer_kb": int(row["reorder_buffer_kb"]),
            "min_tls_version": row["min_tls_version"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "subflows": subflows if subflows is not None else [],
        }

    @staticmethod
    def _subflow_to_dict(row: Any) -> dict[str, Any]:
        return {
            "subflow_id": row["subflow_id"],
            "bond_id": row["bond_id"],
            "interface_name": row["interface_name"],
            "link_type": row["link_type"],
            "bandwidth_mbps": float(row["bandwidth_mbps"]),
            "rtt_ms": float(row["rtt_ms"]),
            "loss_pct": float(row["loss_pct"]),
            "tls_cipher": row["tls_cipher"],
            "quality_score": float(row["quality_score"]),
            "status": row["status"],
            "updated_at": row["updated_at"],
        }

    def create_bond(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        protocol: str = "quic_multipath",
        reorder_buffer_kb: int = 4096,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        if not cleaned_name:
            raise DomainValidationError("Bond name must not be empty.")
        if protocol not in SUPPORTED_PROTOCOLS:
            raise DomainValidationError(
                f"Unsupported protocol '{protocol}'. Allowed: {sorted(SUPPORTED_PROTOCOLS)}."
            )
        if reorder_buffer_kb < 256 or reorder_buffer_kb > 262_144:
            raise DomainValidationError(
                "reorder_buffer_kb must be between 256 KiB and 262144 KiB."
            )

        req_payload = {
            "name": cleaned_name,
            "protocol": protocol,
            "reorder_buffer_kb": reorder_buffer_kb,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f66.create_bond",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        bond_id = f"bond_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_wan_bonds
                (bond_id, tenant_id, owner_actor_id, name, protocol,
                 reorder_buffer_kb, min_tls_version, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'TLS1.3', 'active', 1, ?, ?)
                """,
                (
                    bond_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    protocol,
                    reorder_buffer_kb,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_wan_bonds WHERE bond_id = ?",
                (bond_id,),
            ).fetchone()

        result = self._row_to_dict(row, [])
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F66",
            resource_id=bond_id,
            operation="create_bond",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f66.wan_bond.created",
            source="/supervideodownloader/r13-f66",
            subject=bond_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"bond_id": bond_id, "protocol": protocol},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f66.create_bond",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_bonds(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_wan_bonds
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
            out = []
            for r in rows:
                srows = conn.execute(
                    "SELECT * FROM svd_b6_wan_subflows WHERE bond_id = ? ORDER BY quality_score DESC",
                    (r["bond_id"],),
                ).fetchall()
                out.append(
                    self._row_to_dict(r, [self._subflow_to_dict(s) for s in srows])
                )
        return out

    def get_bond(self, *, tenant_id: str, bond_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_wan_bonds
                WHERE tenant_id = ? AND bond_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, bond_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"WAN bond '{bond_id}' not found.")
            srows = conn.execute(
                "SELECT * FROM svd_b6_wan_subflows WHERE bond_id = ? ORDER BY quality_score DESC",
                (bond_id,),
            ).fetchall()
        return self._row_to_dict(row, [self._subflow_to_dict(s) for s in srows])

    def update_bond(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bond_id: str,
        expected_version: int,
        name: str | None = None,
        reorder_buffer_kb: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_bond(tenant_id=tenant_id, bond_id=bond_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on WAN bond '{bond_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Bond name must not be empty.")
        new_buf = (
            reorder_buffer_kb
            if reorder_buffer_kb is not None
            else current["reorder_buffer_kb"]
        )
        if new_buf < 256 or new_buf > 262_144:
            raise DomainValidationError("reorder_buffer_kb out of bounds.")
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")

        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b6_wan_bonds
                SET name = ?, reorder_buffer_kb = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND bond_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_buf,
                    new_status,
                    now,
                    tenant_id,
                    bond_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on WAN bond '{bond_id}'.",
                    current_version=current["version"],
                )
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F66",
            resource_id=bond_id,
            operation="update_bond",
        )
        return self.get_bond(tenant_id=tenant_id, bond_id=bond_id)

    def delete_bond(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bond_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_bond(tenant_id=tenant_id, bond_id=bond_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting WAN bond '{bond_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b6_wan_subflows WHERE tenant_id = ? AND bond_id = ?",
                (tenant_id, bond_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b6_wan_bonds
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND bond_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, bond_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on WAN bond '{bond_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f66.wan_bond.deleted",
            source="/supervideodownloader/r13-f66",
            subject=bond_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"bond_id": bond_id},
        )
        return {"deleted": True, "bond_id": bond_id}

    def upsert_subflow(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bond_id: str,
        interface_name: str,
        link_type: str,
        bandwidth_mbps: float,
        rtt_ms: float,
        loss_pct: float = 0.0,
        tls_cipher: str = "TLS_AES_256_GCM_SHA384",
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        self.get_bond(tenant_id=tenant_id, bond_id=bond_id)
        iface = interface_name.strip()
        if not iface:
            raise DomainValidationError("interface_name must not be empty.")
        ltype = link_type.strip().lower()
        if ltype not in SUPPORTED_LINK_TYPES:
            raise DomainValidationError(
                f"Unsupported link_type '{link_type}'. Allowed: {sorted(SUPPORTED_LINK_TYPES)}."
            )
        if bandwidth_mbps <= 0 or rtt_ms <= 0 or loss_pct < 0 or loss_pct >= 100:
            raise DomainValidationError(
                "bandwidth_mbps and rtt_ms must be > 0, and loss_pct must be in [0, 100)."
            )
        if tls_cipher not in APPROVED_TLS13_CIPHERS:
            raise DomainValidationError(
                f"Only TLS 1.3 ciphers are permitted: {sorted(APPROVED_TLS13_CIPHERS)}.",
                code="TLS13_REQUIRED",
            )

        score = compute_link_quality_score(
            bandwidth_mbps=bandwidth_mbps, rtt_ms=rtt_ms, loss_pct=loss_pct
        )
        subflow_id = f"sf_{secrets.token_hex(8)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_wan_subflows
                (subflow_id, bond_id, tenant_id, interface_name, link_type,
                 bandwidth_mbps, rtt_ms, loss_pct, tls_cipher, quality_score, status, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'up', ?)
                ON CONFLICT(bond_id, interface_name) DO UPDATE SET
                    link_type = excluded.link_type,
                    bandwidth_mbps = excluded.bandwidth_mbps,
                    rtt_ms = excluded.rtt_ms,
                    loss_pct = excluded.loss_pct,
                    tls_cipher = excluded.tls_cipher,
                    quality_score = excluded.quality_score,
                    status = 'up',
                    updated_at = excluded.updated_at
                """,
                (
                    subflow_id,
                    bond_id,
                    tenant_id,
                    iface,
                    ltype,
                    float(bandwidth_mbps),
                    float(rtt_ms),
                    float(loss_pct),
                    tls_cipher,
                    score,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_wan_subflows WHERE bond_id = ? AND interface_name = ?",
                (bond_id, iface),
            ).fetchone()
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F66",
            resource_id=bond_id,
            operation="upsert_subflow",
        )
        return self._subflow_to_dict(row)

    def schedule_multipath(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bond_id: str,
        payload_mb: float,
    ) -> dict[str, Any]:
        """Compute R38 weighted multipath striping and asymmetric-RTT reorder buffer plan."""
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)
        bond = self.get_bond(tenant_id=tenant_id, bond_id=bond_id)
        if payload_mb <= 0:
            raise DomainValidationError("payload_mb must be > 0.")
        active_flows = [s for s in bond["subflows"] if s["status"] == "up"]
        if not active_flows:
            raise DomainValidationError(
                "At least one active TLS 1.3 subflow is required to schedule multipath bonding.",
                code="NO_ACTIVE_SUBFLOWS",
            )

        total_score = sum(s["quality_score"] for s in active_flows)
        max_rtt = max(s["rtt_ms"] for s in active_flows)
        min_rtt = min(s["rtt_ms"] for s in active_flows)
        rtt_delta_ms = round(max_rtt - min_rtt, 3)

        # Effective aggregate throughput accounting for mild reorder overhead
        raw_total_bw = sum(
            s["bandwidth_mbps"] * (1.0 - s["loss_pct"] / 100.0) for s in active_flows
        )
        best_single_bw = max(
            s["bandwidth_mbps"] * (1.0 - s["loss_pct"] / 100.0) for s in active_flows
        )
        reorder_efficiency = max(0.85, 1.0 - (rtt_delta_ms / 2000.0))
        bonded_mbps = round(raw_total_bw * reorder_efficiency, 2)
        speedup_ratio = round(bonded_mbps / max(0.01, best_single_bw), 3)

        # Required reorder buffer = fastest_bw_bytes_per_ms * rtt_delta_ms
        required_reorder_kb = max(
            64, int((best_single_bw * 125.0 * max(1.0, rtt_delta_ms)) / 1024.0)
        )
        allocations = []
        for s in active_flows:
            weight = s["quality_score"] / max(1e-9, total_score)
            allocations.append(
                {
                    "interface_name": s["interface_name"],
                    "link_type": s["link_type"],
                    "weight": round(weight, 4),
                    "assigned_mb": round(payload_mb * weight, 3),
                    "tls_cipher": s["tls_cipher"],
                }
            )

        self._db.circuit_breaker.record_success(tenant_id)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F66",
            resource_id=bond_id,
            operation="schedule_multipath",
            units=payload_mb,
            unit_kind="mb",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f66.multipath.scheduled",
            source="/supervideodownloader/r13-f66",
            subject=bond_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "bond_id": bond_id,
                "bonded_mbps": bonded_mbps,
                "speedup_ratio": speedup_ratio,
            },
        )
        return {
            "bond_id": bond_id,
            "protocol": bond["protocol"],
            "payload_mb": payload_mb,
            "bonded_mbps": bonded_mbps,
            "best_single_link_mbps": round(best_single_bw, 2),
            "speedup_ratio": speedup_ratio,
            "asymmetric_rtt_delta_ms": rtt_delta_ms,
            "required_reorder_buffer_kb": required_reorder_kb,
            "configured_reorder_buffer_kb": bond["reorder_buffer_kb"],
            "reorder_buffer_sufficient": bond["reorder_buffer_kb"]
            >= required_reorder_kb,
            "allocations": allocations,
            "scheduled_at": utc_now_iso(),
        }
