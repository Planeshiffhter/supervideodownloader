"""R13-F36: bounded local conflict-resolution journal, not a regional transport."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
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
REGION = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+){1,5}")
ENTITY = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def region(value):
    if (
        not isinstance(value, str)
        or len(value) > 48
        or not REGION.fullmatch(value.strip().lower())
    ):
        raise DomainValidationError("Invalid region label.")
    return value.strip().lower()


def payload_text(value):
    if not isinstance(value, dict):
        raise DomainValidationError("Event payload must be a JSON object.")
    try:
        raw = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise DomainValidationError("Invalid event payload.") from exc
    if len(raw) > 16384:
        raise DomainValidationError("Event payload exceeds the local limit.")
    return raw


class GeoReplicationService:
    """Records tenant-owned local plans and deterministic winning fixture events."""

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
            "status": "local_plan"
            if row["status"] == "local_plan"
            else "legacy_unverified",
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "regional_replication_verified": False,
            "rpo_verified": False,
        }

    def _find(self, conn, tenant, ident, actor=None):
        row = conn.execute(
            "SELECT * FROM supervideodownloader_region_topology_f36 WHERE tenant_id=? AND topology_id=?",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Topology not found.")
        return row

    def list_topologies(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_region_topology_f36 WHERE tenant_id=? ORDER BY created_at DESC LIMIT 256",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_topology(r) for r in rows]

    def get_topology(
        self, tenant_id: str, topology_id: str, actor_id: str | None = None
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            row = self._find(conn, tenant_id, topology_id, actor_id)
            events = conn.execute(
                "SELECT repl_id,source_region,entity_key,hlc_ts,payload_sha256,created_at FROM supervideodownloader_replication_events_f36 WHERE tenant_id=? AND topology_id=? ORDER BY hlc_ts DESC,source_region DESC,repl_id LIMIT 50",
                (tenant_id, topology_id),
            ).fetchall()
        doc = self._row_to_topology(row)
        doc["replication_events"] = (
            [dict(e) for e in events] if doc["status"] == "local_plan" else []
        )
        return doc

    def create_topology(
        self,
        *,
        tenant_id,
        actor_id,
        home_region,
        replica_regions,
        conflict_strategy="lww_hlc",
        rpo_seconds=5,
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        home = region(home_region)
        if not isinstance(replica_regions, list) or not 1 <= len(replica_regions) <= 16:
            raise DomainValidationError("One to sixteen replicas are required.")
        replicas = sorted(region(r) for r in replica_regions)
        if home in replicas or len(set(replicas)) != len(replicas):
            raise DomainValidationError("Region labels must be distinct.")
        if (
            not isinstance(conflict_strategy, str)
            or conflict_strategy not in VALID_STRATEGIES
        ):
            raise DomainValidationError("Invalid conflict strategy.")
        if type(rpo_seconds) is not int or not 1 <= rpo_seconds <= 3600:
            raise DomainValidationError("Invalid RPO target.")
        fp = dict(
            actor_id=actor_id,
            home_region=home,
            replica_regions=replicas,
            conflict_strategy=conflict_strategy,
            rpo_seconds=rpo_seconds,
        )
        ident = "top_" + secrets.token_hex(10)
        now = utc_now_iso()
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                connection=conn,
            )
            if cached:
                row = self._find(conn, tenant_id, cached[1]["topology_id"], actor_id)
                if row["status"] != "local_plan":
                    raise DomainValidationError("Unverified topology.")
                return cached
            try:
                conn.execute(
                    "INSERT INTO supervideodownloader_region_topology_f36 (topology_id,tenant_id,actor_id,home_region,replica_regions_json,conflict_strategy,rpo_seconds,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'local_plan',1,?,?)",
                    (
                        ident,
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
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Region already configured.", code="DUPLICATE_TOPOLOGY"
                ) from exc
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="create_topology",
                resource_id=ident,
                units=float(len(replicas)),
                connection=conn,
            )
            out = self.db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=ident,
                data={"action": "topology.local_plan_created"},
                connection=conn,
            )
            doc = self._row_to_topology(self._find(conn, tenant_id, ident, actor_id))
            doc["replication_events"] = []
            doc["cloudevent"] = out
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return 201, doc

    def replicate_event(
        self,
        *,
        tenant_id,
        actor_id,
        topology_id,
        source_region,
        entity_key,
        hlc_ts,
        payload,
    ):
        """Accept an explicitly supplied local event; never contact a region."""
        self.db.enforce_guards(tenant_id)
        src = region(source_region)
        if not isinstance(entity_key, str) or not ENTITY.fullmatch(entity_key):
            raise DomainValidationError("Invalid entity key.")
        if type(hlc_ts) is not int or not 0 <= hlc_ts <= 2**63 - 1:
            raise DomainValidationError("Invalid HLC timestamp.")
        raw = payload_text(payload)
        digest = sha256_hex(raw.encode())
        with self.db.transaction() as conn:
            topo = self._find(conn, tenant_id, topology_id, actor_id)
            if topo["status"] != "local_plan" or src not in {
                topo["home_region"],
                *json.loads(topo["replica_regions_json"]),
            }:
                raise DomainValidationError("Unverified topology or unknown region.")

            def receipt(row):
                return {
                    "repl_id": row["repl_id"],
                    "topology_id": topology_id,
                    "entity_key": entity_key,
                    "hlc_ts": hlc_ts,
                    "payload_sha256": digest,
                    "regional_replication_verified": False,
                }

            same = conn.execute(
                "SELECT * FROM supervideodownloader_replication_events_f36 WHERE tenant_id=? AND topology_id=? AND entity_key=? AND source_region=? AND hlc_ts=? LIMIT 2",
                (tenant_id, topology_id, entity_key, src, hlc_ts),
            ).fetchall()
            if same:
                if (
                    len(same) != 1
                    or same[0]["payload_sha256"] != digest
                    or same[0]["payload_json"] != raw
                ):
                    raise DomainValidationError("Conflicting event identity.")
                return receipt(same[0])
            home = topo["home_region"]
            priority = topo["conflict_strategy"] == "home_wins"
            latest = conn.execute(
                "SELECT * FROM supervideodownloader_replication_events_f36 WHERE tenant_id=? AND topology_id=? AND entity_key=? ORDER BY CASE WHEN ? AND source_region=? THEN 1 ELSE 0 END DESC,hlc_ts DESC,source_region DESC LIMIT 1",
                (tenant_id, topology_id, entity_key, priority, home),
            ).fetchone()
            if latest:

                def rank(r, t):
                    return (int(priority and r == home), t, r)

                if rank(src, hlc_ts) < rank(latest["source_region"], latest["hlc_ts"]):
                    raise DomainValidationError(
                        "Local event loses conflict resolution.",
                        code="STALE_HLC_REJECTED",
                    )
            ident = "rep_" + secrets.token_hex(10)
            conn.execute(
                "INSERT INTO supervideodownloader_replication_events_f36 (repl_id,topology_id,tenant_id,actor_id,source_region,entity_key,hlc_ts,payload_sha256,payload_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    ident,
                    topology_id,
                    tenant_id,
                    actor_id,
                    src,
                    entity_key,
                    hlc_ts,
                    digest,
                    raw,
                    utc_now_iso(),
                ),
            )
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="replicate_event",
                resource_id=ident,
                units=1.0,
                connection=conn,
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=ident,
                data={"action": "local_event.recorded", "topology_id": topology_id},
                connection=conn,
            )
            return receipt({"repl_id": ident})

    def routing_review(self, *, tenant_id, actor_id, topology_id):
        """Return home affinity as advisory metadata, never a live route."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            row = self._find(conn, tenant_id, topology_id, actor_id)
            doc = self._row_to_topology(row)
            count = conn.execute(
                "SELECT count(*) FROM supervideodownloader_replication_events_f36 WHERE tenant_id=? AND topology_id=?",
                (tenant_id, topology_id),
            ).fetchone()[0]
        return {
            "topology_id": topology_id,
            "status": doc["status"],
            "preferred_home_region": doc["home_region"]
            if doc["status"] == "local_plan"
            else None,
            "local_events": count if doc["status"] == "local_plan" else None,
            "routing_authoritative": False,
            "regional_replication_verified": False,
            "rpo_verified": False,
        }

    def delete_topology(self, *, tenant_id, actor_id, topology_id, expected_version):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, topology_id, actor_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Topology version mismatch.", current_version=row["version"]
                )
            if conn.execute(
                "SELECT 1 FROM supervideodownloader_replication_events_f36 WHERE tenant_id=? AND topology_id=? LIMIT 1",
                (tenant_id, topology_id),
            ).fetchone():
                raise DomainValidationError(
                    "Topology with local journal cannot be deleted."
                )
            conn.execute(
                "DELETE FROM supervideodownloader_region_topology_f36 WHERE tenant_id=? AND topology_id=?",
                (tenant_id, topology_id),
            )
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_topology",
                resource_id=topology_id,
                connection=conn,
            )
        return {"deleted": True, "topology_id": topology_id}
