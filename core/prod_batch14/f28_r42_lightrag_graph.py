"""R13-F28: R42 LightRAG Multi-Hop Context Enrichment (Entity/Edge Graph + Hierarchical DAG Guard + 2-Hop BFS)."""

from __future__ import annotations

import json
import secrets
from collections import deque
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    check_dag_acyclic,
    utc_now_iso,
)

FEATURE_CODE = "R13-F28"
CLOUDEVENT_TYPE = "com.aether.r13.r42_lightrag_multi_hop_context_enrichment.v1"


class LightRagGraphService:
    """Live SQLite knowledge graph service for R13-F28 LightRAG multi-hop context enrichment."""

    def __init__(self, db: Batch14SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_entity(row: Any) -> dict[str, Any]:
        return {
            "entity_id": row["entity_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "entity_key": row["entity_key"],
            "entity_type": row["entity_type"],
            "summary": row["summary"],
            "attributes": json.loads(row["attributes_json"]),
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_entities(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_graph_sync_entities_f28
                WHERE tenant_id = ?
                ORDER BY entity_key ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def get_entity(self, tenant_id: str, entity_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_graph_sync_entities_f28
                WHERE tenant_id = ? AND entity_id = ?
                """,
                (tenant_id, entity_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Graph entity '{entity_id}' not found for tenant '{tenant_id}'."
                )
        return self._row_to_entity(row)

    def create_entity(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        entity_key: str,
        entity_type: str,
        summary: str = "",
        attributes: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        key = entity_key.strip()
        etype = entity_type.strip()
        if not key or not etype:
            raise DomainValidationError(
                "entity_key and entity_type must be non-empty strings."
            )
        attrs = attributes if isinstance(attributes, dict) else {}
        payload_fp = {
            "entity_key": key,
            "entity_type": etype,
            "summary": summary,
            "attributes": attrs,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        entity_id = f"ent_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_graph_sync_entities_f28 (
                        entity_id, tenant_id, actor_id, entity_key, entity_type,
                        summary, attributes_json, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        entity_id,
                        tenant_id,
                        actor_id,
                        key,
                        etype,
                        summary,
                        canonical_json(attrs),
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"entity_key '{key}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_ENTITY",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_entity",
            resource_id=entity_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=entity_id,
            data={"action": "entity.created", "entity_key": key},
        )
        doc = self.get_entity(tenant_id, entity_id)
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

    def link_entities(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        source_entity_id: str,
        target_entity_id: str,
        relation_type: str,
        weight: float = 1.0,
        is_hierarchical: bool = False,
    ) -> dict[str, Any]:
        """Add a directed edge between tenant entities with optional DAG acyclicity enforcement."""
        self.db.enforce_guards(tenant_id)
        rel = relation_type.strip()
        if not rel:
            raise DomainValidationError("relation_type must be non-empty.")
        if weight <= 0:
            raise DomainValidationError("weight must be > 0.")

        with self.db.connect() as conn:
            for eid in (source_entity_id, target_entity_id):
                found = conn.execute(
                    """
                    SELECT 1 FROM supervideodownloader_graph_sync_entities_f28
                    WHERE tenant_id = ? AND entity_id = ?
                    """,
                    (tenant_id, eid),
                ).fetchone()
                if found is None:
                    raise ResourceNotFoundError(
                        f"Graph entity '{eid}' not found for tenant '{tenant_id}'."
                    )

            if is_hierarchical:
                edge_rows = conn.execute(
                    """
                    SELECT source_entity_id, target_entity_id
                    FROM supervideodownloader_graph_edges_f28
                    WHERE tenant_id = ? AND is_hierarchical = 1
                    """,
                    (tenant_id,),
                ).fetchall()
                graph: dict[str, list[str]] = {}
                for er in edge_rows:
                    graph.setdefault(er["source_entity_id"], []).append(
                        er["target_entity_id"]
                    )
                check_dag_acyclic(
                    graph, source=source_entity_id, target=target_entity_id
                )

            edge_id = f"edg_{secrets.token_hex(10)}"
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO supervideodownloader_graph_edges_f28 (
                    edge_id, tenant_id, source_entity_id, target_entity_id,
                    relation_type, weight, is_hierarchical, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    edge_id,
                    tenant_id,
                    source_entity_id,
                    target_entity_id,
                    rel,
                    float(weight),
                    1 if is_hierarchical else 0,
                    now,
                ),
            )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="link_entities",
            resource_id=edge_id,
            units=1.0,
        )
        return {
            "edge_id": edge_id,
            "source_entity_id": source_entity_id,
            "target_entity_id": target_entity_id,
            "relation_type": rel,
            "weight": float(weight),
            "is_hierarchical": is_hierarchical,
        }

    def query_multi_hop(
        self,
        *,
        tenant_id: str,
        seed_entity_id: str,
        max_hops: int = 2,
    ) -> dict[str, Any]:
        """Deterministic BFS multi-hop neighborhood extraction for LightRAG enrichment."""
        self.db.enforce_guards(tenant_id)
        if max_hops < 1 or max_hops > 4:
            raise DomainValidationError("max_hops must be between 1 and 4.")

        seed = self.get_entity(tenant_id, seed_entity_id)
        with self.db.connect() as conn:
            all_edges = conn.execute(
                """
                SELECT * FROM supervideodownloader_graph_edges_f28
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchall()
            adj: dict[str, list[Any]] = {}
            for e in all_edges:
                adj.setdefault(e["source_entity_id"], []).append(e)

            visited: dict[str, int] = {seed_entity_id: 0}
            queue: deque[tuple[str, int]] = deque([(seed_entity_id, 0)])
            traversed_edges: list[dict[str, Any]] = []

            while queue:
                curr, depth = queue.popleft()
                if depth >= max_hops:
                    continue
                for e in adj.get(curr, []):
                    nxt = e["target_entity_id"]
                    traversed_edges.append(
                        {
                            "edge_id": e["edge_id"],
                            "source_entity_id": e["source_entity_id"],
                            "target_entity_id": nxt,
                            "relation_type": e["relation_type"],
                            "weight": float(e["weight"]),
                            "hop": depth + 1,
                        }
                    )
                    if nxt not in visited:
                        visited[nxt] = depth + 1
                        queue.append((nxt, depth + 1))

            placeholders = ",".join("?" for _ in visited)
            node_rows = conn.execute(
                f"""
                SELECT * FROM supervideodownloader_graph_sync_entities_f28
                WHERE tenant_id = ? AND entity_id IN ({placeholders})
                """,
                (tenant_id, *visited.keys()),
            ).fetchall()

        nodes = []
        for r in node_rows:
            d = self._row_to_entity(r)
            d["hop_distance"] = visited[r["entity_id"]]
            nodes.append(d)
        nodes.sort(key=lambda x: (x["hop_distance"], x["entity_key"]))
        return {
            "seed_entity_id": seed["entity_id"],
            "max_hops": max_hops,
            "nodes": nodes,
            "edges": traversed_edges,
        }

    def delete_entity(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        entity_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_graph_sync_entities_f28
                WHERE tenant_id = ? AND entity_id = ?
                """,
                (tenant_id, entity_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Graph entity '{entity_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Entity version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_graph_sync_entities_f28
                WHERE tenant_id = ? AND entity_id = ?
                """,
                (tenant_id, entity_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_entity",
            resource_id=entity_id,
            units=1.0,
        )
        return {"deleted": True, "entity_id": entity_id}
