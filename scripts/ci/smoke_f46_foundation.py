"""Actual local manifest and short-final-piece review using synthetic bytes."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch2.f46_runtime import BASE
from core.prod_batch2.repositories import Batch2SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key, body=None, version="1", source="peer"):
    headers = {
        "X-API-Key": key,
        "Idempotency-Key": "fixture",
        "X-Expected-Version": version,
        "X-Declared-Source": source,
        "Content-Type": "application/json"
        if isinstance(body, dict)
        else "application/octet-stream",
    }
    req = Request(
        base + route,
        data=json.dumps(body).encode() if isinstance(body, dict) else body,
        headers=headers,
    )
    try:
        response = urlopen(req, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.loads(response.read())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f46-") as temp:
        db = Path(temp) / "fixture.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, owner = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
        first, final = b"abc", b"de"
        manifest = {
            "info_hash_sha256": "a" * 64,
            "tracker_url": "https://tracker.example.test/announce",
            "webseed_url": "https://seed.example.test/file",
            "bytes_total": 5,
            "piece_size_bytes": 3,
            "piece_hashes_sha256": [
                hashlib.sha256(x).hexdigest() for x in (first, final)
            ],
        }
        with service(db, env, "--f46-review") as base:
            assert call(base, BASE, "", manifest)[0] == 401
            code, doc = call(base, BASE, owner, manifest)
            assert code == 201 and call(base, BASE, owner, manifest) == (code, doc)
            route = BASE + "/" + doc["swarm_id"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
            assert call(base, route + "/pieces/0", owner, b"x")[0] == 400
            status, a = call(base, route + "/pieces/0", owner, first)
            assert status == 200 and a["local_bytes_verified"] == 3
            status, b = call(
                base, route + "/pieces/1", owner, final, version="2", source="webseed"
            )
            assert (
                status == 200
                and b["status"] == "reviewed_held"
                and b["local_bytes_verified"] == 5
            )
            assert (
                not b["network_verified"]
                and not b["artifact_retained"]
                and not b["release_authorized"]
            )
            assert call(
                base, route + "/pieces/1", owner, final, version="2", source="webseed"
            )[1]["replayed"]
        with closing(
            Batch2SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert store.sum_usage_ledger(tenant_id="a", feature_id="R13-F46") == {
                "bytes_transferred": 0,
                "bytes_saved": 0,
                "units_consumed": 0,
                "entries": 2,
            }
        with service(db, env, "--f46-review") as base:
            assert call(base, route, owner)[1]["local_bytes_verified"] == 5
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        print(
            "F46 local two-piece manifest, short-final-piece, replay, scope, restart and revoke; no tracker, peer, storage or WebSeed traffic."
        )


if __name__ == "__main__":
    main()
