"""Real local API checklist on synthetic tenant-isolated transfer state."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch15.f35_runtime import BASE
from core.prod_batch15.repositories import Batch15SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f35-") as tmp:
        db = Path(tmp) / "review.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="operator", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="operator", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        state = Batch15SqliteDatabase(db, signing_secret="s" * 32)
        with state.use_connection() as conn:
            for ident, tenant, status in [
                ("one", "a", "queued"),
                ("two", "a", "failed"),
                ("foreign", "b", "completed"),
            ]:
                conn.execute(
                    """INSERT INTO supervideodownloader_core_f01_state_f01
                (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,audit_checksum,created_at,updated_at)
                VALUES (?,?,?,'[]','[]','[]',?,'fixture','fixture','fixture')""",
                    (ident, tenant, "https://example.invalid/private-fixture", status),
                )
            conn.execute("""INSERT INTO supervideodownloader_core_f02_state_f02
            (id,tenant_id,source_url,dataset_name,total_bytes,chunk_size_bytes,expected_blake2b_256,status,audit_checksum,created_at,updated_at)
            VALUES ('f2','a','https://example.invalid/private-fixture','fixture',1,1,'fixture','queued','fixture','fixture','fixture')""")

        def call(base, path, cred, body=None, idem=None):
            headers = {"X-API-Key": cred, "Content-Type": "application/json"}
            if idem:
                headers["Idempotency-Key"] = idem
            code, raw = request(base, path, headers=headers, body=body)
            return code, json.loads(raw)

        proposal = {
            "goal": "Review fixture status",
            "plan": ["f01_status_summary", "f02_status_summary"],
            "max_steps": 2,
            "max_cost_usd": 0,
        }
        with service(db, env, "--f35-review") as base:
            assert call(base, BASE, "", proposal, "create")[0] == 401
            assert call(base, BASE, viewer, proposal, "create")[0] == 403
            assert (
                call(base, BASE, key, proposal | {"plan": ["unsupported"]}, "bad")[0]
                == 400
            )
            code, doc = call(base, BASE, key, proposal, "create")
            assert code == 201 and doc["review_steps_completed"] == 0
            path = BASE + "/" + doc["run_id"]
            assert (
                call(base, path, other)[0] == 404
                and call(base, path, foreign)[0] == 404
            )
            assert (
                call(base, path + "/complete", key, {"expected_version": 1})[0] == 400
            )
            code, first = call(
                base, path + "/review-next", key, {"expected_version": 1}, "step-one"
            )
            assert code == 200 and first["traces"][0]["observation"]["counts"] == {
                "queued": 1,
                "failed": 1,
            }
            assert (
                first["steps_executed"] == 0
                and not first["autonomous_execution_enabled"]
            )
            assert call(
                base, path + "/review-next", key, {"expected_version": 1}, "step-one"
            ) == (code, first)
        with service(db, env, "--f35-review") as base:
            assert call(base, path, key) == (200, first)
            code, second = call(
                base, path + "/review-next", key, {"expected_version": 2}, "step-two"
            )
            assert code == 200 and second["traces"][1]["observation"]["counts"] == {
                "queued": 1
            }
            assert (
                "private-fixture" not in str(second) and second["cost_spent_usd"] == 0
            )
            code, done = call(base, path + "/complete", key, {"expected_version": 3})
            assert (
                code == 200
                and done["status"] == "review_complete"
                and not done["release_authoritative"]
            )
            code, another = call(base, BASE, key, proposal, "another")
            assert code == 201
            stop = BASE + "/" + another["run_id"]
            assert (
                call(base, stop + "/cancel", key, {"expected_version": 1})[1]["status"]
                == "review_cancelled"
            )
            assert (
                call(
                    base, stop + "/review-next", key, {"expected_version": 2}, "blocked"
                )[0]
                == 400
            )
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        with state.use_connection() as conn:
            assert (
                conn.execute(
                    "SELECT count(*) FROM supervideodownloader_core_f01_state_f01"
                ).fetchone()[0]
                == 3
            )
            assert (
                conn.execute(
                    "SELECT count(*) FROM supervideodownloader_core_f02_state_f02"
                ).fetchone()[0]
                == 1
            )
    print(
        "F35 local review smoke passed: actual tenant counts, one receipt per explicit check, zero cost/external actions, restart, cancellation, isolation and revocation."
    )


if __name__ == "__main__":
    main()
