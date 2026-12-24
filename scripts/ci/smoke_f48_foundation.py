"""Actual synthetic fragment retention and integrity through a local listener."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch2.f48_runtime import BASE
from core.prod_batch2.f48_live_ingest import build_mp4_moof_segment
from core.prod_batch2.repositories import Batch2SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key, body=None, version="1", sequence="1"):
    headers = {
        "X-API-Key": key,
        "Idempotency-Key": "fixture",
        "X-Expected-Version": version,
        "X-Moof-Sequence": sequence,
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
        res = urlopen(req, timeout=3)
    except HTTPError as exc:
        res = exc
    with res:
        return res.status, json.loads(res.read())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f48-") as tmp:
        db = Path(tmp) / "fixture.db"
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
        first = build_mp4_moof_segment(1, b"synthetic-1")
        second = build_mp4_moof_segment(2, b"synthetic-2")
        manifest = {
            "stream_name": "fixture",
            "source_url": "https://fixture.example.test/live",
        }
        with service(db, env, "--f48-review") as base:
            assert call(base, BASE, "", manifest)[0] == 401
            code, doc = call(base, BASE, owner, manifest)
            assert code == 201 and call(base, BASE, owner, manifest) == (code, doc)
            route = BASE + "/" + doc["ingest_id"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
            assert call(base, route + "/fragment", owner, first)[1][
                "committed_bytes"
            ] == len(first)
            corrupt = call(
                base, route + "/fragment", owner, second[:-1], version="2", sequence="2"
            )[1]
            assert corrupt["qc_glitch_flagged"] and corrupt["committed_bytes"] == len(
                first
            )
            checked = call(
                base, route + "/fragment", owner, second, version="3", sequence="2"
            )[1]
            assert (
                checked["committed_bytes"] == len(first + second)
                and not checked["release_authorized"]
            )
            assert call(
                base, route + "/fragment", owner, second, version="3", sequence="2"
            )[1]["replayed"]
            assert (
                call(base, route + "/integrity", owner)[1]["retained_sha256"]
                == hashlib.sha256(first + second).hexdigest()
            )
        with service(db, env, "--f48-review") as base:
            assert call(base, route + "/integrity", owner)[1]["retained_bytes"] == len(
                first + second
            )
            assert call(base, route + "/retire", owner, {"expected_version": 4})[1][
                "deleted"
            ]
            assert call(base, route, owner)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        with closing(
            Batch2SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b2_f48_retained_segments"
                ).fetchone()[0]
                == 0
            )
            assert store.sum_usage_ledger(tenant_id="a", feature_id="R13-F48") == {
                "bytes_transferred": 0,
                "bytes_saved": 0,
                "units_consumed": 0,
                "entries": 2,
            }
        print(
            "F48 exact private synthetic fragment bytes, corrupt-tail rollback, replay, digest, restart, isolation and retirement; no decoding or network traffic."
        )


if __name__ == "__main__":
    main()
