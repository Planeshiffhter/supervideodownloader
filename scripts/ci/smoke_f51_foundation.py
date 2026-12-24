"""Real local listener for fixed operator-region policy review; no egress."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch3.f51_runtime import BASE
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key, body=None, idem="one"):
    req = Request(
        base + route,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "X-API-Key": key,
            "Content-Type": "application/json",
            "Idempotency-Key": idem,
        },
    )
    try:
        res = urlopen(req, timeout=3)
    except HTTPError as exc:
        res = exc
    with res:
        return res.status, json.loads(res.read())


def main():
    env = dict(
        os.environ,
        SVD_SIGNING_SECRET="s" * 32,
        SVD_ENCRYPTION_KEY="e" * 32,
        SVD_F51_DEPLOYMENT_REGION="us-east",
        SVD_F51_ALLOWED_REGIONS="us-east,eu-central",
    )
    with TemporaryDirectory(prefix="svd-f51-") as tmp:
        db = Path(tmp) / "fixture.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            kid, owner = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
        claim = {"declared_region": "us-east"}
        with service(db, env, "--f51-review") as base:
            assert call(base, BASE, "", claim)[0] == 401
            code, doc = call(base, BASE, owner, claim)
            assert (
                code == 201
                and doc["policy_matches"]
                and not doc["transport_authorized"]
            )
            route = BASE + "/" + doc["review_id"]
            assert call(base, BASE, owner, claim) == (200, doc)
            assert call(base, BASE, owner, {"declared_region": "eu-central"})[0] == 409
            assert not call(
                base, BASE, owner, {"declared_region": "eu-central"}, "two"
            )[1]["policy_matches"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
        with service(
            db, dict(env, SVD_F51_ALLOWED_REGIONS="eu-central"), "--f51-review"
        ) as base:
            read = call(base, route, owner)[1]
            assert not read["current_policy"] and not read["policy_matches"]
            assert not call(base, BASE, owner, claim, "three")[1]["policy_matches"]
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(kid)
            assert call(base, route, owner)[0] == 401
        print(
            "F51 fixed policy match/deny, exact replay, conflict, region change invalidation, owner/tenant isolation, restart and revocation passed. No egress."
        )


if __name__ == "__main__":
    main()
