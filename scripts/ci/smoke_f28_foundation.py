"""Verify the local F14-backed graph against explicit workspace and held fixtures."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch11.f14_r24_hybrid_search import HybridSearchAdapterService
from core.prod_batch11.repositories import (
    Batch11SqliteDatabase,
    canonical_json,
    sha256_hex,
)
from core.prod_batch14.f28_r42_lightrag_graph import LightRagGraphService
from core.prod_batch14.f28_runtime import BASE
from core.prod_batch14.repositories import Batch14SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f28-") as tmp:
        db = Path(tmp) / "graph.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="admin", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        searchdb = Batch11SqliteDatabase(db)
        search = HybridSearchAdapterService(searchdb, signing_secret="s" * 32)
        chk = search.create_checkpoint(
            "a", "admin", index_name="fixture", vector_dims=2
        )
        graph = LightRagGraphService(Batch14SqliteDatabase(db, signing_secret="s" * 32))
        ids = []
        docs = []
        for name in ("A", "B", "C", "held", "behind-held"):
            doc = search.index_document(
                "a",
                "admin",
                chk["id"],
                external_doc_id="note-" + name,
                title=name,
                body_text="Fixture " + name,
                embedding=[1, 0],
                metadata={"source_kind": "workspace"},
            )
            docs.append(doc["id"])
            _, node = graph.create_entity(
                tenant_id="a",
                actor_id="admin",
                entity_key=name,
                entity_type="workspace_document",
                summary="Untrusted graph summary",
                attributes={"source_kind": "workspace", "f14_document_id": doc["id"]},
            )
            ids.append(node["entity_id"])
        for x, y in ((0, 1), (1, 2), (1, 3), (3, 4)):
            graph.link_entities(
                tenant_id="a",
                actor_id="admin",
                source_entity_id=ids[x],
                target_entity_id=ids[y],
                relation_type="related",
            )
        # A synthetic legacy catalog row explicitly marked held by provenance.
        # This fixture contains no media or private bytes.
        meta = {"source_kind": "workspace", "release_status": "held"}
        content = canonical_json(
            {
                "external_doc_id": "note-held",
                "title": "held",
                "body_text": "Fixture held",
                "embedding": [1.0, 0.0],
                "metadata": meta,
            }
        )
        with closing(searchdb.connect()) as conn, conn:
            conn.execute(
                "UPDATE svd_b11_f14_search_documents SET metadata_json=?,content_hash=? WHERE id=?",
                (canonical_json(meta), sha256_hex(content.encode()), docs[3]),
            )
        path = BASE + "/" + ids[0] + "/context"

        def call(base, credential, suffix=""):
            code, raw = request(
                base,
                path + suffix,
                headers={"X-API-Key": credential} if credential else {},
            )
            try:
                return code, json.loads(raw)
            except ValueError:
                return code, raw

        with service(db, env, "--f28-context") as base:
            assert call(base, None)[0] == 401 and call(base, viewer)[0] == 403
            assert (
                call(base, foreign)[0] == 404
                and call(base, key, "?tenant_id=b")[0] == 400
            )
            code, result = call(base, key)
            assert code == 200 and [n["title"] for n in result["nodes"]] == [
                "A",
                "B",
                "C",
            ]
            assert len(result["edges"]) == 2 and not result["external_model_called"]
            assert all(
                "summary" not in n and "attributes" not in n for n in result["nodes"]
            )
            assert len(call(base, key, "?max_hops=1")[1]["nodes"]) == 2
            assert (
                request(
                    base, BASE + "/" + ids[3] + "/context", headers={"X-API-Key": key}
                )[0]
                == 404
            )
        with service(db, env, "--f28-context") as base:
            assert call(base, key) == (code, result)
            search.update_checkpoint(
                "a", "admin", chk["id"], expected_version=1, status="paused"
            )
            assert call(base, key)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
    print(
        "F28 local workspace graph smoke passed: two-hop grounded docs, held-source exclusion, paused checkpoint, tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
