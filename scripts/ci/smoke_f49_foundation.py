"""Actual local WebCrypto client roundtrip across the mounted opaque API."""

import json
import os
import subprocess
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch2.f49_runtime import BASE
from core.prod_batch2.repositories import Batch2SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def call(base, route, key, body=None):
    status, raw = request(
        base,
        route,
        headers={"X-API-Key": key, "Content-Type": "application/json"},
        body=body,
    )
    return status, json.loads(raw)


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f49-") as tmp:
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
        with service(db, env, "--f49-review") as base:
            client = subprocess.run(
                ["node", "scripts/ci/smoke_f49_client.mjs"],
                env=dict(
                    env,
                    F49_FIXTURE_BASE=base,
                    F49_FIXTURE_API_KEY=owner,
                    F49_FIXTURE_OTHER_KEY=other,
                ),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            receipt = json.loads(client.stdout)
            route = BASE + "/" + receipt["stream_id"]
            assert call(base, route, foreign)[0] == 404
        with service(db, env, "--f49-review") as base:
            assert (
                call(base, route + "/chunks/1", owner)[1]["ciphertext_sha256"]
                == receipt["ciphertext_sha256"]
            )
            assert call(base, route + "/retire", owner, {"expected_version": 2})[1][
                "deleted"
            ]
            assert call(base, route + "/chunks/1", owner)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        with closing(
            Batch2SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert (
                store.conn.execute("SELECT COUNT(*) FROM svd_b2_f49_chunks").fetchone()[
                    0
                ]
                == 0
            )
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b2_e2ee_streams"
                ).fetchone()[0]
                == 0
            )
            assert (
                store.sum_usage_ledger(tenant_id="a", feature_id="R13-F49")[
                    "units_consumed"
                ]
                == 0
            )
        print(
            "Actual WebCrypto roundtrip, opaque storage/replay, restart, owner scope, retirement and key revocation; no server plaintext/key."
        )


if __name__ == "__main__":
    main()
