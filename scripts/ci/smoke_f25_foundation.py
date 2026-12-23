"""Test the real local rollout API and transitive kill switches."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch13.f25_runtime import BASE
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f25-") as tmp:
        db = Path(tmp) / "flags.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, admin = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            viewer_id, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="viewer", roles=["viewer"]
            )

        def call(base, path, credential, body=None, key="create"):
            headers = {"Content-Type": "application/json", "Idempotency-Key": key}
            if credential:
                headers["X-API-Key"] = credential
            code, raw = request(base, BASE + path, headers=headers, body=body)
            return code, json.loads(raw)

        with service(db, env, "--f25-flags") as base:
            for flag, pct, prereqs in (
                ("root", 0, []),
                ("child", 100, ["root"]),
                ("leaf", 100, ["child"]),
            ):
                code, doc = call(
                    base,
                    "",
                    admin,
                    {
                        "flag_key": flag,
                        "enabled": True,
                        "rollout_pct": pct,
                        "prerequisites": prereqs,
                    },
                    key=flag,
                )
                assert code == 201 and "salt" not in doc
                if flag == "root":
                    root = doc["flag_id"]
                if flag == "leaf":
                    leaf = doc["flag_id"]
            path = "/" + leaf + "/evaluate"
            assert call(base, path, None, {})[0] == 401
            assert call(base, path, foreign, {})[0] == 404
            assert call(base, path, viewer, {"subject_id": "another"})[0] == 400
            assert (
                call(
                    base,
                    "/" + root + "/update",
                    viewer,
                    {"expected_version": 1, "rollout_pct": 100},
                )[0]
                == 403
            )
            code, doc = call(base, path, viewer, {})
            assert (
                code == 200
                and doc["subject_id"] == "viewer"
                and not doc["rollout_eligible"]
                and not doc["resource_access_authorized"]
            )
            assert (
                call(
                    base,
                    "/" + root + "/update",
                    admin,
                    {"expected_version": 1, "rollout_pct": 100},
                )[0]
                == 200
            )
            assert (
                call(
                    base,
                    "/" + root + "/update",
                    admin,
                    {"expected_version": 1, "rollout_pct": 0},
                )[0]
                == 409
            )
            code, doc = call(base, path, viewer, {})
            assert (
                code == 200
                and doc["rollout_eligible"]
                and doc["assigned_variant"] == "treatment"
            )
            assert call(base, path, viewer, {}) == (code, doc)
        with service(db, env, "--f25-flags") as base:
            assert call(base, path, viewer, {}) == (code, doc)
            assert (
                call(
                    base,
                    "/" + root + "/update",
                    admin,
                    {"expected_version": 2, "kill_switch": True},
                )[0]
                == 200
            )
            assert not call(base, path, viewer, {})[1]["rollout_eligible"]
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(viewer_id)
            assert call(base, path, viewer, {})[0] == 401
    print(
        "F25 local rollout smoke passed: same-subject transitive eligibility, sticky replay, version conflict, kill switch, tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
