"""Actual local marketplace review API; synthetic data, no external access."""

import json
import os
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch16.f37_runtime import BASE
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f37-") as tmp:
        db = Path(tmp) / "review.db"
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

        draft = {
            "dataset_slug": "fixture",
            "title": "Synthetic local catalog",
            "manifest_text": '{"fixture":true}',
            "price_usd": 1.25,
        }
        with service(db, env, "--f37-review") as base:
            assert call(base, BASE, "", draft)[0] == 401
            assert call(base, BASE, viewer, draft)[0] == 403
            code, doc = call(base, BASE, key, draft)
            assert code == 201 and doc["status"] == "draft" and not doc["published"]
            assert call(base, BASE, key, draft) == (code, doc)
            path = BASE + "/" + doc["listing_id"]
            assert (
                call(base, path, other)[0] == 404
                and call(base, path, foreign)[0] == 404
            )
            proposal = {
                "grantee_org": "org-b",
                "scope": "read",
                "expires_at": (datetime.now(UTC) + timedelta(days=1))
                .replace(microsecond=0)
                .isoformat(),
            }
            code, grant = call(base, path + "/propose-grant", key, proposal, "proposal")
            assert (
                code == 201
                and grant["status"] == "pending_review"
                and not grant["access_granted"]
            )
            assert "grant_signature_hmac" not in grant
            assert call(base, path + "/propose-grant", key, proposal, "proposal") == (
                code,
                grant,
            )
        with service(db, env, "--f37-review") as base:
            assert call(base, path, key)[1]["grants"] == [grant]
            assert call(base, path + "/retire", key, {"expected_version": 2})[0] == 409
            code, retired = call(base, path + "/retire", key, {"expected_version": 1})
            assert code == 200 and retired["retired"]
            doc = call(base, path, key)[1]
            assert (
                doc["status"] == "retired" and doc["grants"][0]["status"] == "revoked"
            )
            assert (
                call(base, path + "/propose-grant", key, proposal, "proposal")[0] == 400
            )
            assert call(base, path, foreign)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        print(
            "F37 actual local listener: one draft/proposal, no publication or access, retirement preserves history, restart and revocation."
        )


if __name__ == "__main__":
    main()
