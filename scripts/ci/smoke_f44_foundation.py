"""Actual local safetensors file review, mounted metadata, and held state."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch1.f44_hf_sharder import HuggingFaceSharderService, FEATURE_ID
from core.prod_batch1.f44_runtime import BASE
from core.prod_batch1.repositories import Batch1SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f44-") as tmp:
        db = Path(tmp) / "shards.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
        header = b'{"fixture":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}'
        raw = len(header).to_bytes(8, "little") + header + b"abcd"
        path = Path(tmp) / "fixture.safetensors"
        path.write_bytes(raw)
        proposal = {
            "repo_id": "fixture/model",
            "revision": "a" * 40,
            "shard_filename": "fixture.safetensors",
            "expected_sha256": hashlib.sha256(raw).hexdigest(),
        }

        def call(base, route, cred, body=None):
            code, data = request(
                base,
                route,
                headers={
                    "X-API-Key": cred,
                    "Content-Type": "application/json",
                    "Idempotency-Key": "fixture",
                },
                body=body,
            )
            return code, json.loads(data)

        with service(db, env, "--f44-review") as base:
            assert call(base, BASE, "", proposal)[0] == 401
            code, doc = call(base, BASE, key, proposal)
            assert code == 201 and call(base, BASE, key, proposal) == (code, doc)
            route = BASE + "/" + doc["job_id"]
            assert (
                call(base, route, other)[0] == 404
                and call(base, route, foreign)[0] == 404
            )
        with closing(Batch1SqliteDatabase(db, signing_secret="s" * 32)) as store:
            svc = HuggingFaceSharderService(store)
            checked = svc.verify_local_file(
                "a", "owner", doc["job_id"], path=path, expected_version=1
            )
            assert (
                checked["verified_sha256"] == proposal["expected_sha256"]
                and checked["safetensors_structure_checked"]
            )
            assert (
                checked["status"] == "verified_held"
                and not checked["release_authorized"]
            )
            usage = store.sum_usage_ledger(tenant_id="a", feature_id=FEATURE_ID)
            assert usage["bytes_transferred"] == 0 and usage["units_consumed"] == 0
        with service(db, env, "--f44-review") as base:
            assert call(base, route, key) == (200, checked)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, key)[0] == 401
        print(
            "F44 actual local safetensors header/digest and held review, restart, tenant/actor isolation and revocation; no network transfer."
        )


if __name__ == "__main__":
    main()
