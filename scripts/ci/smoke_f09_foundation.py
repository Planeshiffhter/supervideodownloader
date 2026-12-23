"""Exercise tenant-scoped relationship revisions on the shared local listener."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch10.f09_routes import BASE, TUPLES, CHECK
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f09-") as tmp:
        db = Path(tmp) / "policy.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, admin = auth.issue_api_key(
                tenant_id="fixture", actor_id="admin", roles=["admin"]
            )
            key_id, viewer = auth.issue_api_key(
                tenant_id="fixture", actor_id="viewer", roles=["viewer"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["admin"]
            )
        h = {
            "X-API-Key": admin,
            "Content-Type": "application/json",
            "Idempotency-Key": "policy",
        }
        v = {"X-API-Key": viewer}
        foreign = {"X-API-Key": other}
        with service(db, env, "--f09-rebac") as base:
            code, raw = request(base, BASE, headers=h, body={"namespace": "fixture"})
            assert code == 201
            policy = json.loads(raw)
            change = TUPLES.format(policy_id=policy["id"])
            check = (
                CHECK.format(policy_id=policy["id"])
                + "?"
                + urlencode(
                    {
                        "object_ref": "video:fixture",
                        "relation": "viewer",
                        "min_revision": 1,
                    }
                )
            )
            args = dict(
                object_ref="video:fixture",
                relation="viewer",
                subject_ref="user:viewer",
                active=True,
                expected_version=1,
            )
            assert request(base, check)[0] == 401
            assert (
                request(
                    base,
                    change,
                    headers=v | {"Content-Type": "application/json"},
                    body=args,
                )[0]
                == 403
            )
            assert request(base, check, headers=foreign)[0] == 404
            assert not json.loads(request(base, check, headers=v)[1])["allowed"]
            assert request(base, change, headers=h, body=args)[0] == 200
            grant = json.loads(request(base, check, headers=v)[1])
            assert (
                grant["allowed"]
                and grant["zed_token"] == 2
                and not grant["resource_access_authorized"]
            )
            assert request(base, change, headers=h, body=args)[0] == 409
            assert (
                request(
                    base,
                    change,
                    headers=h,
                    body=args | {"active": False, "expected_version": 2},
                )[0]
                == 200
            )
            denied = json.loads(request(base, check, headers=v)[1])
            assert not denied["allowed"] and denied["zed_token"] == 3
        with service(db, env, "--f09-rebac") as base:
            assert json.loads(request(base, check, headers=v)[1]) == denied
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, check, headers=v)[0] == 401
    print(
        "F09 local listener smoke passed: admin grant/revoke, self-check, tenant isolation, stale revision, restart and credential revocation."
    )


if __name__ == "__main__":
    main()
