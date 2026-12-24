"""Exercise the composed F14 search visibility with a real F08 scan record."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch10.f08_malware_quarantine import MalwareQuarantineScannerService
from core.prod_batch10.repositories import Batch10SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service

COLLECTION = "/api/v2/supervideodownloader/r24-hybrid-lexical-vector-search-adapter"


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f14-") as fixture:
        db = Path(fixture) / "search.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": key,
            "Idempotency-Key": "fixture",
        }
        with service(db, env, "--f14-search") as base:
            assert (
                request(
                    base,
                    COLLECTION,
                    body={"index_name": "fixture", "vector_dims": 4},
                    headers={"Content-Type": "application/json"},
                )[0]
                == 401
            )
            code, payload = request(
                base,
                COLLECTION,
                headers=headers,
                body={"index_name": "fixture", "vector_dims": 4},
            )
            assert code == 201
            route = COLLECTION + "/" + json.loads(payload)["id"]
            document = {
                "external_doc_id": "fixture-name",
                "title": "fixture document",
                "body_text": "fixture text",
                "embedding": [1, 0, 0, 0],
                "source_kind": "workspace",
            }
            code, _ = request(
                base, route + "/documents", headers=headers, body=document
            )
            assert code == 201
            query = {"query_text": "fixture", "query_embedding": [1, 0, 0, 0]}
            assert (
                len(
                    json.loads(
                        request(base, route + "/search", headers=headers, body=query)[1]
                    )["results"]
                )
                == 1
            )

            # A previously indexed generic ID is held once the scanner records it.
            scanner = MalwareQuarantineScannerService(
                Batch10SqliteDatabase(
                    db, signing_secret="s" * 32, encryption_key="e" * 32
                )
            )
            _, policy = scanner.create_scanner(
                tenant_id="fixture", actor_id="operator", scanner_name="fixture"
            )
            verdict = scanner.scan_artifact(
                tenant_id="fixture",
                actor_id="operator",
                scanner_id=policy["id"],
                artifact_name="fixture-name",
                artifact_bytes=b"ordinary fixture",
            )
            assert verdict["verdict"] == "clean"
            code, _ = request(
                base, route + "/documents", headers=headers, body=document
            )
            assert code == 409
            code, payload = request(
                base, route + "/search", headers=headers, body=query
            )
            assert code == 200 and json.loads(payload)["results"] == []
            assert (
                request(
                    base,
                    route + "/search",
                    headers={"Content-Type": "application/json", "X-API-Key": other},
                    body=query,
                )[0]
                == 404
            )
        with service(db, env, "--f14-search") as base:
            code, payload = request(
                base, route + "/search", headers=headers, body=query
            )
            assert code == 200 and json.loads(payload)["total_candidates"] == 0
    print(
        "F14 smoke passed: authenticated workspace search, scanner hold, restart and tenant isolation."
    )


if __name__ == "__main__":
    main()
