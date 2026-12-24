"""Actual local owner-supplied metadata import, revocation and retirement."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch2.f47_runtime import BASE
from core.prod_batch2.repositories import Batch2SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def call(base, route, key, body=None, idem="fixture"):
    status, raw = request(
        base,
        route,
        headers={
            "X-API-Key": key,
            "Content-Type": "application/json",
            "Idempotency-Key": idem,
        },
        body=body,
    )
    return status, json.loads(raw)


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f47-") as temp:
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
        draft = {
            "platform": "youtube",
            "channel_id": "fixture-creator",
            "requested_scope": "youtube.readonly",
            "local_permission": True,
            "local_limit": 2,
        }
        batch = {
            "items": [
                {"item_id": "a", "title": "Fixture tutorial"},
                {"item_id": "b", "title": "Fixture HDR"},
            ],
            "expected_version": 1,
        }
        with service(db, env, "--f47-review") as base:
            assert call(base, BASE, "", draft)[0] == 401
            code, doc = call(base, BASE, owner, draft)
            assert (
                code == 201
                and not doc["consent_granted"]
                and not doc["provider_verified"]
            )
            assert call(base, BASE, owner, draft) == (code, doc)
            route = BASE + "/" + doc["archive_id"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
            code, receipt = call(base, route + "/items", owner, batch)
            assert (
                code == 200
                and receipt["local_items"] == 2
                and receipt["items_synced"] == 0
            )
            assert call(base, route + "/items", owner, batch) == (code, receipt)
            assert (
                call(base, route + "/items?after=a", owner)[1]["items"][0]["item_id"]
                == "b"
            )
            assert call(base, route + "/items", other, batch)[0] == 404
        with service(db, env, "--f47-review") as base:
            assert (
                call(base, route + "/items", owner)[1]["items"][0]["title"]
                == "Fixture tutorial"
            )
            assert (
                call(base, route + "/revoke", owner, {"expected_version": 2})[1][
                    "local_permission"
                ]
                is False
            )
            assert call(base, route + "/items", owner, batch)[0] == 400
            assert call(base, route + "/items", owner)[0] == 400
            assert call(base, route + "/retire", owner, {"expected_version": 3})[1][
                "deleted"
            ]
            assert call(base, route, owner)[0] == 404
            assert call(base, BASE, owner, draft)[0] == 400
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        with closing(
            Batch2SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b2_f47_local_items"
                ).fetchone()[0]
                == 0
            )
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b2_oauth_tokens"
                ).fetchone()[0]
                == 0
            )
            assert (
                store.sum_usage_ledger(tenant_id="a", feature_id="R13-F47")[
                    "units_consumed"
                ]
                == 0
            )
        print(
            "F47 actual local metadata import, replay, pagination, isolation, restart, revoke/retire and API key revocation; no provider credentials or media traffic."
        )


if __name__ == "__main__":
    main()
