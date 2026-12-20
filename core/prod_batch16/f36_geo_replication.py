"""R13-F36: Active-Active Multi-Region Geo-Replication (HLC Last-Write-Wins + RPO Topology)."""

from __future__ import annotations

import json
import secrets
from typing import Any

from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F36"
CLOUDEVENT_TYPE = "com.aether.r13.active_active_multi_region_geo_replication.v1"
VALID_STRATEGIES = frozenset({"lww_hlc", "home_wins"})


class GeoReplicationService:
    """Live SQLite service for R13-F36 active-active multi-region geo-replication."""

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_topology(row: Any) -> dict[str, Any]:
        return {
            "topology_id": row["topology_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "home_region": row["home_region"],
            "replica_regions": json.loads(row["replica_regions_json"]),
            "conflict_strategy": row["conflict_strategy"],
            "rpo_seconds": int(row["rpo_seconds"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_topologies(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_region_topology_f36
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_topology(r) for r in rows]

    def get_topology(self, tenant_id: str, topology_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_region_topology_f36
                WHERE tenant_id = ? AND topology_id = ?
                """,
                (tenant_id, topology_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Topology '{topology_id}' not found for tenant '{tenant_id}'."
                )
            events = conn.execute(
                """
                SELECT * FROM supervideodownloader_replication_events_f36
                WHERE tenant_id = ? AND topology_id = ?
                ORDER BY hlc_ts DESC LIMIT 50
                """,
                (tenant_id, topology_id),
            ).fetchall()
        doc = self._row_to_topology(row)
        doc["replication_events"] = [dict(e) for e in events]
        return doc

    def create_topology(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        home_region: str,
        replica_regions: list[str],
        conflict_strategy: str = "lww_hlc",
        rpo_seconds: int = 5,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        home = home_region.strip().lower()
        replicas = sorted({r.strip().lower() for r in replica_regions if r.strip()})
        if not home or not replicas:
            raise DomainValidationError(
                "home_region and non-empty replica_regions are required."
            )
        if conflict_strategy not in VALID_STRATEGIES:
            raise DomainValidationError(
                f"conflict_strategy must be one of {sorted(VALID_STRATEGIES)}."
            )
        if rpo_seconds < 1 or rpo_seconds > 3600:
            raise DomainValidationError("rpo_seconds must be between 1 and 3600.")

        payload_fp = {
            "home_region": home,
            "replica_regions": replicas,
            "conflict_strategy": conflict_strategy,
            "rpo_seconds": rpo_seconds,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        topology_id = f"top_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_region_topology_f36 (
                        topology_id, tenant_id, actor_id, home_region,
                        replica_regions_json, conflict_strategy, rpo_seconds,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        topology_id,
                        tenant_id,
                        actor_id,
                        home,
                        canonical_json(replicas),
                        conflict_strategy,
                        rpo_seconds,
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"home_region '{home}' already configured for tenant '{tenant_id}'.",
                    code="DUPLICATE_TOPOLOGY",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_topology",
            resource_id=topology_id,
            units=float(len(replicas)),
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=topology_id,
            data={"action": "topology.created", "home_region": home},
        )
        doc = self.get_topology(tenant_id, topology_id)
        doc["cloudevent"] = event
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
            status_code=201,
            response_payload=doc,
        )
        return 201, doc

    def replicate_event(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        topology_id: str,
        source_region: str,
        entity_key: str,
        hlc_ts: int,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Accept replication event only if it wins LWW-HLC against existing events for entity_key."""
        self.db.enforce_guards(tenant_id)
        topo = self.get_topology(tenant_id, topology_id)
        allowed_regions = {topo["home_region"], *topo["replica_regions"]}
        src = source_region.strip().lower()
        if src not in allowed_regions:
            raise DomainValidationError(
                f"source_region '{src}' is not part of topology '{topology_id}'."
            )
        if hlc_ts < 0:
            raise DomainValidationError("hlc_ts must be non-negative.")

        with self.db.connect() as conn:
            latest = conn.execute(
                """
                SELECT MAX(hlc_ts) AS max_hlc
                FROM supervideodownloader_replication_events_f36
                WHERE tenant_id = ? AND topology_id = ? AND entity_key = ?
                """,
                (tenant_id, topology_id, entity_key),
            ).fetchone()
            max_hlc = (
                int(latest["max_hlc"])
                if latest and latest["max_hlc"] is not None
                else -1
            )
            if hlc_ts < max_hlc:
                raise DomainValidationError(
                    f"Stale HLC timestamp {hlc_ts} < current {max_hlc} rejected by LWW-HLC.",
                    code="STALE_HLC_REJECTED",
                )
            repl_id = f"rep_{secrets.token_hex(10)}"
            payload_str = canonical_json(payload)
            digest = sha256_hex(payload_str.encode("utf-8"))
            conn.execute(
                """
                INSERT INTO supervideodownloader_replication_events_f36 (
                    repl_id, topology_id, tenant_id, actor_id, source_region,
                    entity_key, hlc_ts, payload_sha256, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    repl_id,
                    topology_id,
                    tenant_id,
                    actor_id,
                    src,
                    entity_key,
                    hlc_ts,
                    digest,
                    payload_str,
                    utc_now_iso(),
                ),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="replicate_event",
            resource_id=repl_id,
            units=1.0,
        )
        return {
            "repl_id": repl_id,
            "topology_id": topology_id,
            "entity_key": entity_key,
            "hlc_ts": hlc_ts,
            "payload_sha256": digest,
        }

    def delete_topology(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        topology_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_region_topology_f36
                WHERE tenant_id = ? AND topology_id = ?
                """,
                (tenant_id, topology_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Topology '{topology_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Topology version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_region_topology_f36
                WHERE tenant_id = ? AND topology_id = ?
                """,
                (tenant_id, topology_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_topology",
            resource_id=topology_id,
            units=1.0,
        )
        return {"deleted": True, "topology_id": topology_id}
