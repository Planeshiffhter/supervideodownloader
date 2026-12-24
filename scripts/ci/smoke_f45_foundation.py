"""Actual local hash review, actor isolation, replay and restart."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch1.f45_runtime import BASE
from core.prod_batch1.repositories import Batch1SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key, body=None, idem="fixture"):
    request = Request(
        base + route,
        data=body,
        headers={
            "X-API-Key": key,
            "Content-Type": "application/octet-stream",
            "Idempotency-Key": idem,
        },
    )
    try:
        response = urlopen(request, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.loads(response.read())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f45-") as directory:
        db = Path(directory) / "fixture.db"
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
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        raw = b"abc"
        with service(db, env, "--f45-review") as base:
            assert call(base, BASE, "", raw)[0] == 401
            assert call(base, BASE, viewer, raw)[0] == 403
            code, receipt = call(base, BASE, owner, raw)
            assert (
                code == 201
                and receipt["blake3_hex"]
                == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
            )
            assert receipt["sha256_hex"] == hashlib.sha256(raw).hexdigest()
            assert call(base, BASE, owner, raw) == (code, receipt)
            code2, repeat = call(base, BASE, owner, raw, idem="second")
            assert code2 == 200 and repeat["ref_count"] == 2 and repeat["deduplicated"]
            assert not repeat["storage_verified"] and not repeat["release_authorized"]
            assert repeat["network_bytes_saved"] == 0
            route = BASE + "/" + receipt["chunk_id"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
            status, separate = call(base, BASE, other, raw)
            assert status == 201 and separate["chunk_id"] != receipt["chunk_id"]
        with closing(Batch1SqliteDatabase(db, signing_secret="s" * 32)) as store:
            ledger = store.sum_usage_ledger(tenant_id="a", feature_id="R13-F45")
            assert ledger == {
                "bytes_transferred": 0,
                "bytes_saved": 0,
                "units_consumed": 0,
                "entries": 3,
            }
        with service(db, env, "--f45-review") as base:
            status, found = call(base, route, owner)
            assert status == 200 and found["ref_count"] == 2
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        print(
            "F45 local BLAKE3/SHA-256 bytes, exact replay, repeated metadata, distinct actor, restart and revoked key; no storage or network savings."
        )


if __name__ == "__main__":
    main()
