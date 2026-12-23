"""R13-F28: R42 LightRAG Multi-Hop Context Enrichment (Entity/Edge Graph + Hierarchical DAG Guard + 2-Hop BFS)."""

from __future__ import annotations

import json
import secrets
import math
import re
import sqlite3
from collections import deque
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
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
        with self.db.use_connection() as conn:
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
        with self.db.use_connection() as conn:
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
        key = (
            entity_key.strip()
            if isinstance(entity_key, str) and len(entity_key) <= 128
            else ""
        )
        etype = (
            entity_type.strip()
            if isinstance(entity_type, str) and len(entity_type) <= 64
            else ""
        )
        if not key or not etype:
            raise DomainValidationError(
                "entity_key and entity_type must be non-empty strings."
            )
        if not isinstance(summary, str) or len(summary) > 4096:
            raise DomainValidationError("Invalid entity summary.")
        attrs = {} if attributes is None else attributes
        if not isinstance(attrs, dict):
            raise DomainValidationError("Entity attributes must be an object.")
        try:
            if len(json.dumps(attrs, allow_nan=False).encode()) > 16384:
                raise ValueError("attributes too large")
        except (ValueError, TypeError, RecursionError) as exc:
            raise DomainValidationError("Invalid entity attributes.") from exc
        payload_fp = {
            "operation": "entity.create",
            "actor_id": actor_id,
            "entity_key": key,
            "entity_type": etype,
            "summary": summary,
            "attributes": attrs,
        }
        entity_id = f"ent_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.transaction() as conn:
                cached = self.db.check_idempotency(
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=payload_fp,
                    connection=conn,
                )
                if cached is not None:
                    if not conn.execute(
                        "SELECT 1 FROM supervideodownloader_graph_sync_entities_f28 WHERE tenant_id=? AND entity_id=?",
                        (tenant_id, cached[1]["entity_id"]),
                    ).fetchone():
                        raise ResourceNotFoundError("Entity no longer exists.")
                    return cached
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
                self.db.append_usage_ledger(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    operation="create_entity",
                    resource_id=entity_id,
                    units=1.0,
                )
                event = self.db.emit_cloudevent(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    event_type=CLOUDEVENT_TYPE,
                    subject=entity_id,
                    data={"action": "entity.created", "entity_key": key},
                )
                doc = self._row_to_entity(
                    conn.execute(
                        "SELECT * FROM supervideodownloader_graph_sync_entities_f28 WHERE tenant_id=? AND entity_id=?",
                        (tenant_id, entity_id),
                    ).fetchone()
                )
                doc["cloudevent"] = event
                self.db.save_idempotency(
                    connection=conn,
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=payload_fp,
                    status_code=201,
                    response_payload=doc,
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"entity_key '{key}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_ENTITY",
                ) from exc
            raise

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
        rel = relation_type.strip() if isinstance(relation_type, str) else ""
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", rel):
            raise DomainValidationError("relation_type must be non-empty.")
        if (
            type(weight) not in (int, float)
            or not 0 < weight <= 1e6
            or not math.isfinite(weight)
        ):
            raise DomainValidationError("weight must be > 0.")

        if type(is_hierarchical) is not bool:
            raise DomainValidationError("is_hierarchical must be a boolean.")
        with self.db.transaction() as conn:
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

            existing = conn.execute(
                "SELECT * FROM supervideodownloader_graph_edges_f28 WHERE tenant_id=? AND source_entity_id=? AND target_entity_id=? AND relation_type=?",
                (tenant_id, source_entity_id, target_entity_id, rel),
            ).fetchone()
            if existing is not None:
                if (
                    existing["weight"] != float(weight)
                    or bool(existing["is_hierarchical"]) != is_hierarchical
                ):
                    raise DomainValidationError("Existing edge parameters conflict.")
                return {
                    "edge_id": existing["edge_id"],
                    "source_entity_id": source_entity_id,
                    "target_entity_id": target_entity_id,
                    "relation_type": rel,
                    "weight": float(weight),
                    "is_hierarchical": is_hierarchical,
                }
            if is_hierarchical:
                edge_rows = conn.execute(
                    """
                    SELECT source_entity_id, target_entity_id
                    FROM supervideodownloader_graph_edges_f28
                    WHERE tenant_id = ? AND is_hierarchical = 1 LIMIT 10001
                    """,
                    (tenant_id,),
                ).fetchall()
                if len(edge_rows) > 10000:
                    raise DomainValidationError("Hierarchy exceeds validation limit.")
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
                connection=conn,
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

    def _walk(self, conn, tenant_id, seed_entity_id, max_hops, load_node):
        if type(max_hops) is not int or not 1 <= max_hops <= 4:
            raise DomainValidationError("max_hops must be an integer between 1 and 4.")
        seed = load_node(seed_entity_id)
        if seed is None:
            raise ResourceNotFoundError("Context seed not found.")
        visited = {seed_entity_id: 0}
        nodes = [seed | {"hop_distance": 0}]
        queue = deque([(seed_entity_id, 0)])
        edges = []
        truncated = False
        examined = 0
        while queue and examined < 512:
            current, depth = queue.popleft()
            if depth >= max_hops:
                continue
            rows = conn.execute(
                """SELECT e.* FROM supervideodownloader_graph_edges_f28 e
                JOIN supervideodownloader_graph_sync_entities_f28 t ON t.entity_id=e.target_entity_id AND t.tenant_id=e.tenant_id
                WHERE e.tenant_id=? AND e.source_entity_id=?
                ORDER BY e.target_entity_id,e.relation_type,e.edge_id LIMIT ?""",
                (tenant_id, current, 513 - examined),
            ).fetchall()
            for edge in rows:
                if examined >= 512:
                    truncated = True
                    break
                examined += 1
                target = edge["target_entity_id"]
                if (
                    not math.isfinite(edge["weight"])
                    or not 0 < edge["weight"] <= 1e6
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", edge["relation_type"])
                ):
                    continue
                if target not in visited:
                    if len(nodes) >= 128:
                        truncated = True
                        continue
                    node = load_node(target)
                    if node is None:
                        continue
                    visited[target] = depth + 1
                    nodes.append(node | {"hop_distance": depth + 1})
                    queue.append((target, depth + 1))
                edges.append(
                    {
                        "edge_id": edge["edge_id"],
                        "source_entity_id": current,
                        "target_entity_id": target,
                        "relation_type": edge["relation_type"],
                        "weight": edge["weight"],
                        "hop": depth + 1,
                    }
                )
        if queue:
            truncated = True
        return {
            "seed_entity_id": seed_entity_id,
            "max_hops": max_hops,
            "nodes": nodes,
            "edges": edges,
            "truncated": truncated,
        }

    def query_multi_hop(self, *, tenant_id, seed_entity_id, max_hops=2):
        """Internal graph neighborhood; no external model or artifact access."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")

            def load_node(entity_id):
                row = conn.execute(
                    "SELECT * FROM supervideodownloader_graph_sync_entities_f28 WHERE tenant_id=? AND entity_id=?",
                    (tenant_id, entity_id),
                ).fetchone()
                return self._row_to_entity(row) if row is not None else None

            return self._walk(conn, tenant_id, seed_entity_id, max_hops, load_node)

    def query_workspace_context(self, *, tenant_id, seed_entity_id, max_hops=2):
        """Retrieve only actual active, explicitly bound F14 workspace documents."""
        from core.prod_batch11.f14_r24_hybrid_search import _held_artifact

        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")

            def load_node(entity_id):
                row = conn.execute(
                    "SELECT entity_type,attributes_json FROM supervideodownloader_graph_sync_entities_f28 WHERE tenant_id=? AND entity_id=?",
                    (tenant_id, entity_id),
                ).fetchone()
                if row is None or row["entity_type"] != "workspace_document":
                    return None
                try:
                    attrs = json.loads(row["attributes_json"])
                    if (
                        not isinstance(attrs, dict)
                        or set(attrs) != {"source_kind", "f14_document_id"}
                        or attrs["source_kind"] != "workspace"
                        or not isinstance(attrs["f14_document_id"], str)
                    ):
                        return None
                    doc = conn.execute(
                        """SELECT d.* FROM svd_b11_f14_search_documents d
                        JOIN supervideodownloader_search_sync_checkpoints_f14 c
                        ON c.id=d.checkpoint_id AND c.tenant_id=d.tenant_id
                        WHERE d.id=? AND d.tenant_id=? AND c.status='active'""",
                        (attrs["f14_document_id"], tenant_id),
                    ).fetchone()
                    if doc is None:
                        return None
                    meta = json.loads(doc["metadata_json"])
                    if (
                        not isinstance(meta, dict)
                        or meta.get("source_kind") != "workspace"
                        or _held_artifact(conn, tenant_id, doc["external_doc_id"], meta)
                    ):
                        return None
                    if (
                        len(doc["title"]) > 4096
                        or len(doc["body_text"]) > 131072
                        or len(doc["embedding_json"]) > 65536
                        or len(doc["metadata_json"]) > 16384
                    ):
                        return None
                    payload = canonical_json(
                        {
                            "external_doc_id": doc["external_doc_id"],
                            "title": doc["title"],
                            "body_text": doc["body_text"],
                            "embedding": json.loads(doc["embedding_json"]),
                            "metadata": meta,
                        }
                    )
                    if sha256_hex(payload.encode()) != doc["content_hash"]:
                        return None
                except (ValueError, TypeError, RecursionError, sqlite3.Error):
                    return None
                return {
                    "entity_id": entity_id,
                    "document_id": doc["id"],
                    "checkpoint_id": doc["checkpoint_id"],
                    "title": doc["title"][:256],
                    "excerpt": doc["body_text"][:2048],
                    "excerpt_truncated": len(doc["body_text"]) > 2048,
                    "content_hash": doc["content_hash"],
                }

            result = self._walk(conn, tenant_id, seed_entity_id, max_hops, load_node)
            return result | {
                "source": "f14_workspace",
                "external_model_called": False,
                "content_is_untrusted_data": True,
                "release_authoritative": False,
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
        with self.db.transaction() as conn:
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_entity",
                resource_id=entity_id,
                units=1.0,
            )
            return {"deleted": True, "entity_id": entity_id}
