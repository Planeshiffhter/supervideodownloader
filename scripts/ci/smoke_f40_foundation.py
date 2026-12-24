"""Actual local multi-feature composition and standalone fallback."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch16.f36_runtime import BASE as TOPOLOGIES
from core.prod_batch16.f37_runtime import BASE as LISTINGS
from core.prod_batch16.f38_runtime import BASE as PROFILES
from core.prod_batch16.f40_runtime import BASE
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f40-") as tmp:
        db = Path(tmp) / "integration.db"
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

        def call(base, path, cred, body=None, idem="fixture"):
            code, raw = request(
                base,
                path,
                headers={
                    "X-API-Key": cred,
                    "Content-Type": "application/json",
                    "Idempotency-Key": idem,
                },
                body=body,
            )
            return code, json.loads(raw)

        proposal = {
            "platform_version": "fixture-1",
            "reported_batches": 16,
            "reported_features": 80,
            "reported_tests": 1000,
        }
        with service(
            db, env, "--f36-routing", "--f37-review", "--f38-workspace", "--f40-review"
        ) as base:
            assert call(base, BASE, "", proposal)[0] == 401
            assert call(base, BASE, viewer, proposal)[0] == 403
            code, doc = call(base, BASE, key, proposal)
            assert code == 201 and not doc["verified"] and not doc["release_authorized"]
            assert call(base, BASE, key, proposal) == (code, doc)
            path = BASE + "/" + doc["cert_id"]
            assert (
                call(base, path, foreign)[0] == 404
                and call(base, path, other)[0] == 404
            )
            code, top = call(
                base,
                TOPOLOGIES,
                key,
                {"home_region": "us-east-1", "replica_regions": ["eu-west-1"]},
            )
            assert code == 201 and not top["regional_replication_verified"]
            code, listing = call(
                base,
                LISTINGS,
                key,
                {"dataset_slug": "fixture", "title": "Local fixture"},
            )
            assert code == 201 and not listing["published"]
            code, profile = call(
                base,
                PROFILES,
                key,
                {
                    "app_name": "Local fixture",
                    "base_url": "https://example.invalid",
                    "enabled_modules": ["queue", "settings"],
                },
            )
            assert code == 201 and not profile["deployment_verified"]
            assert (
                call(base, PROFILES + "/" + profile["profile_id"] + "/bootstrap", key)[
                    0
                ]
                == 200
            )
            code, review = call(base, path, key)
            assert code == 200 and all(review["local_routes_registered"].values())
            assert all(review["local_schema_present"].values())
            assert (
                review["mode"] == "standalone_local"
                and not review["release_authorized"]
                and review["peer_requests_made"] == 0
            )
        # Restart without the optional modules; no attempted external peer connection.
        with service(db, env, "--f40-review") as base:
            code, review = call(base, path, key)
            assert code == 200 and review["local_schema_present"]["F36"]
            assert review["local_routes_registered"] == {
                "health": True,
                "F36": False,
                "F37": False,
                "F38": False,
                "F40": True,
            }
            assert (
                review["review"] == doc
                and not review["cross_repo_verified"]
                and review["peer_requests_made"] == 0
            )
            assert call(base, path, foreign)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        print(
            "F40 composed local listener: actual F36/F37/F38 actions; F40 alone after restart, no peer requests, scoped evidence, no release certification."
        )


if __name__ == "__main__":
    main()
