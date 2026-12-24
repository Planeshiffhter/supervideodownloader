"""Compose the real F01/F02/F11/F14 HTTP surfaces in one process."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from blake3 import blake3

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch11.f11_usage_routes import USAGE_PATH
from scripts.ci.smoke_f01_runtime import COLLECTION as F01, request, service
from scripts.ci.smoke_f02_runtime import COLLECTION as F02

F14 = "/api/v2/supervideodownloader/r24-hybrid-lexical-vector-search-adapter"
FLAGS = ("--f01-console", "--f02-api", "--f11-usage", "--f14-search")


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    today = datetime.now(UTC).date()
    usage = (
        USAGE_PATH
        + "?"
        + urlencode(
            {
                "start_date": today.isoformat(),
                "end_date": (today + timedelta(days=1)).isoformat(),
            }
        )
    )
    with TemporaryDirectory(prefix="svd-shared-") as fixture:
        db = Path(fixture) / "shared.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        headers = {"Content-Type": "application/json", "X-API-Key": key}
        other = {"X-API-Key": foreign}
        with service(db, env, *FLAGS) as base:
            for path in (F01, F02, usage):
                assert request(base, path)[0] == 401
            assert request(base, F01, headers=headers)[0] == 200
            with closing(sqlite3.connect(db)) as conn:
                baseline = conn.execute(
                    "SELECT count(*) FROM svd_b11_usage_ledger"
                ).fetchone()[0]
            code, data = request(
                base,
                F02,
                headers=headers | {"Idempotency-Key": "shared-fixture"},
                body={
                    "source_url": "https://models.example.com/fixture",
                    "dataset_name": "fixture",
                    "total_bytes": 3,
                    "chunk_size_bytes": 3,
                    "expected_blake3": blake3(b"abc").hexdigest(),
                },
            )
            assert code == 201
            job = json.loads(data)
            assert job["status"] == "queued"
            detail = F02 + "/" + job["id"]
            assert request(base, detail, headers=other)[0] == 404
            code, data = request(
                base,
                F14,
                headers=headers | {"Idempotency-Key": "checkpoint-fixture"},
                body={"index_name": "fixture", "vector_dims": 4},
            )
            assert code == 201
            checkpoint = F14 + "/" + json.loads(data)["id"]
            code, _ = request(
                base,
                checkpoint + "/documents",
                headers=headers | {"Idempotency-Key": "workspace-fixture"},
                body={
                    "external_doc_id": "workspace-fixture",
                    "title": "fixture",
                    "body_text": "fixture text",
                    "embedding": [1, 0, 0, 0],
                    "source_kind": "workspace",
                },
            )
            assert code == 201
            query = {"query_text": "fixture", "query_embedding": [1, 0, 0, 0]}
            code, data = request(
                base, checkpoint + "/search", headers=headers, body=query
            )
            assert code == 200 and len(json.loads(data)["results"]) == 1
            assert (
                request(
                    base,
                    checkpoint + "/search",
                    headers=other | {"Content-Type": "application/json"},
                    body=query,
                )[0]
                == 404
            )
            with closing(sqlite3.connect(db)) as conn:
                before_read = conn.execute(
                    "SELECT count(*) FROM svd_b11_usage_ledger"
                ).fetchone()[0]
                assert before_read >= baseline
            code, data = request(base, usage, headers=headers)
            report = json.loads(data)
            assert code == 200 and not report["billing_authoritative"]
            assert any(
                row["feature_id"] == "R13-F02" and row["operation"] == "create_fetch"
                for row in report["usage"]
            )
            assert request(base, usage, headers=headers) == (code, data)
            assert json.loads(request(base, usage, headers=other)[1])["usage"] == []
            with closing(sqlite3.connect(db)) as conn:
                assert (
                    conn.execute(
                        "SELECT count(*) FROM svd_b11_usage_ledger"
                    ).fetchone()[0]
                    == before_read
                )
        with service(db, env, *FLAGS) as base:
            assert request(base, detail, headers=headers)[0] == 200
            assert json.loads(request(base, usage, headers=headers)[1]) == report
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            for path in (F01, detail, usage):
                assert request(base, path, headers=headers)[0] == 401
            assert (
                request(base, checkpoint + "/search", headers=headers, body=query)[0]
                == 401
            )
    print(
        "Shared listener smoke passed: four mounted surfaces, metering, restart, tenant isolation, revocation."
    )


if __name__ == "__main__":
    main()
