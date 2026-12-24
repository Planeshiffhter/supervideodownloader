"""Actual isolated listener and local event journal, not regional deployment."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch16.f36_geo_replication import GeoReplicationService
from core.prod_batch16.f36_runtime import BASE
from core.prod_batch16.repositories import Batch16SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f36-") as tmp:
        db = Path(tmp) / "routing.db"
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
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )

        def call(base, path, cred, body=None):
            code, raw = request(
                base,
                path,
                headers={
                    "X-API-Key": cred,
                    "Content-Type": "application/json",
                    "Idempotency-Key": "fixture",
                },
                body=body,
            )
            return code, json.loads(raw)

        proposal = {
            "home_region": "us-east-1",
            "replica_regions": ["eu-west-1"],
            "conflict_strategy": "home_wins",
        }
        with service(db, env, "--f36-routing") as base:
            assert call(base, BASE, "", proposal)[0] == 401
            assert call(base, BASE, viewer, proposal)[0] == 403
            code, doc = call(base, BASE, key, proposal)
            assert (
                code == 201
                and doc["status"] == "local_plan"
                and not doc["regional_replication_verified"]
            )
            assert call(base, BASE, key, proposal) == (code, doc)
            ident = doc["topology_id"]
            path = BASE + "/" + ident + "/routing-review"
            assert (
                call(base, path, other)[0] == 404
                and call(base, path, foreign)[0] == 404
            )
            assert call(base, path, key)[1]["local_events"] == 0
        svc = GeoReplicationService(Batch16SqliteDatabase(db, signing_secret="s" * 32))
        data = dict(
            tenant_id="a",
            actor_id="owner",
            topology_id=ident,
            source_region="us-east-1",
            entity_key="fixture",
            hlc_ts=1,
            payload={"fixture": "synthetic"},
        )
        assert svc.replicate_event(**data) == svc.replicate_event(**data)
        with service(db, env, "--f36-routing") as base:
            code, review = call(base, path, key)
            assert (
                code == 200
                and review["local_events"] == 1
                and review["preferred_home_region"] == "us-east-1"
            )
            assert not review["routing_authoritative"] and not review["rpo_verified"]
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        print(
            "F36 local listener: one replay-safe local event, home affinity, tenant/actor isolation, restart and revocation; no regional traffic."
        )


if __name__ == "__main__":
    main()
