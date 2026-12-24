"""Exercise the actual local admin analytics listener with isolated fixtures."""

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch13.f23_r37_embedded_analytics import EmbeddedAnalyticsService
from core.prod_batch13.f23_runtime import OVERVIEW
from core.prod_batch13.repositories import Batch13SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f23-") as tmp:
        db = Path(tmp) / "analytics.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="admin", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        sdk = EmbeddedAnalyticsService(
            Batch13SqliteDatabase(db, signing_secret="s" * 32)
        )
        _, dash = sdk.create_dashboard(
            tenant_id="a", actor_id="admin", slug="one", title="One"
        )
        sdk.create_dashboard(
            tenant_id="b", actor_id="admin", slug="private", title="Foreign"
        )
        sdk.mint_embed_jwt(
            tenant_id="a",
            actor_id="admin",
            dashboard_id=dash["dashboard_id"],
            viewer_subject="fixture",
        )
        # Synthetic persisted job states; no network transfer is performed.
        with closing(sqlite3.connect(db)) as conn, conn:
            for job, tenant, status in (
                ("a1", "a", "queued"),
                ("a2", "a", "completed"),
                ("b1", "b", "failed"),
            ):
                conn.execute(
                    """INSERT INTO supervideodownloader_core_f01_state_f01
                    (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,audit_checksum,created_at,updated_at)
                    VALUES(?,?, 'https://example.invalid', '[]','[]','[]',?,'fixture','2026-01-01','2026-01-01')""",
                    (job, tenant, status),
                )

        def call(base, credential, suffix=""):
            headers = {"X-API-Key": credential} if credential else {}
            code, raw = request(base, OVERVIEW + suffix, headers=headers)
            return code, json.loads(raw)

        with service(db, env, "--f23-analytics") as base:
            assert call(base, None)[0] == 401
            assert call(base, viewer)[0] == 403
            assert call(base, key, "?tenant_id=b")[0] == 400
            code, result = call(base, key)
            assert code == 200 and result["dashboards"] == {"total": 1, "active": 1}
            assert result["active_embed_receipts"] == 1
            assert result["recorded_transfer_state"]["f01"] == {
                "total": 2,
                "queued": 1,
                "recorded_completed": 1,
                "failed": 0,
            }
            assert not result["release_authoritative"]
            _, other = call(base, foreign)
            assert other["recorded_transfer_state"]["f01"]["total"] == 1
            assert other["active_embed_receipts"] == 0
            sdk.update_dashboard(
                tenant_id="a",
                actor_id="admin",
                dashboard_id=dash["dashboard_id"],
                expected_version=1,
                status="paused",
            )
        with service(db, env, "--f23-analytics") as base:
            code, result = call(base, key)
            assert (
                code == 200
                and result["dashboards"]["active"] == 0
                and result["active_embed_receipts"] == 0
            )
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
    print(
        "F23 local analytics smoke passed: persisted aggregates, admin/tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
