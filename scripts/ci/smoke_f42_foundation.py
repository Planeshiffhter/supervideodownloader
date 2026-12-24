"""Actual local receipt review and bounded synthetic range cache diagnostic."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch1.f42_fixture_cache import FIXTURE
from core.prod_batch1.f42_nvme_prefetch import NvmeByteRangePrefetchService
from core.prod_batch1.f42_runtime import BASE
from core.prod_batch1.repositories import Batch1SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f42-") as tmp:
        db = Path(tmp) / "ranges.db"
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
        with closing(Batch1SqliteDatabase(db, signing_secret="s" * 32)) as store:
            svc = NvmeByteRangePrefetchService(store)
            args = dict(
                asset_key="synthetic-fixture",
                byte_start=0,
                byte_end=4095,
                payload_bytes=FIXTURE[:4096],
                asset_size=len(FIXTURE),
                idempotency_key="fixture",
            )
            code, doc = svc.prefetch_range("a", "owner", **args)
            assert code == 201 and svc.prefetch_range("a", "owner", **args) == (
                code,
                doc,
            )
            usage = store.sum_usage_ledger(tenant_id="a", feature_id="R13-F42")
            assert (
                usage["bytes_transferred"] == 0
                and usage["units_consumed"] == 0
                and usage["entries"] == 1
            )
        path = BASE + "/ranges/" + doc["range_id"]

        def call(base, path, cred):
            code, raw = request(base, path, headers={"X-API-Key": cred})
            return code, json.loads(raw)

        with service(db, env, "--f42-review") as base:
            assert call(base, path, "")[0] == 401
            assert (
                call(base, path, foreign)[0] == 404
                and call(base, path, other)[0] == 404
            )
            assert call(base, path, key) == (200, doc)
            code, report = call(base, BASE + "/synthetic-diagnostic", key)
            assert (
                code == 200
                and report["hits"] == 3
                and report["misses"] == 3
                and report["evictions"] == 1
            )
            assert not report["nvme_verified"] and not report["payload_released"]
        with service(db, env, "--f42-review") as base:
            assert call(base, path, key) == (200, doc)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        print(
            "F42 local listener: exact synthetic receipt; 3 actual fixture cache hits, 3 misses, 1 eviction; no payload release or network usage."
        )


if __name__ == "__main__":
    main()
