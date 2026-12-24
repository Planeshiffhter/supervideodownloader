"""Actual local authenticated mirror fixture review, not external failover."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch2.f50_runtime import BASE
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, path, key, body=None):
    content_type = (
        "application/json" if isinstance(body, dict) else "application/octet-stream"
    )
    req = Request(
        base + path,
        data=json.dumps(body).encode() if isinstance(body, dict) else body,
        headers={"X-API-Key": key, "Content-Type": content_type},
    )
    try:
        response = urlopen(req, timeout=3)
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, json.loads(response.read())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f50-") as tmp:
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
        payload = b"synthetic mirror fixture"
        manifest = {
            "candidates": ["first", "second"],
            "expected_sha256": hashlib.sha256(payload).hexdigest(),
            "expected_size": len(payload),
        }
        with service(db, env, "--f50-review") as base:
            assert call(base, BASE, "", manifest)[0] == 401
            code, report = call(base, BASE, owner, manifest)
            assert code == 201 and report["first_matching_fixture"] is None
            route = BASE + "/" + report["review_id"]
            assert call(base, route, other)[0] == call(base, route, foreign)[0] == 404
            assert (
                call(base, route + "/checks/first", owner, b"bad")[1][
                    "first_matching_fixture"
                ]
                is None
            )
            code, report = call(base, route + "/checks/second", owner, payload)
            assert code == 200 and report["first_matching_fixture"] == "second"
            assert (
                not report["live_health_verified"] and not report["release_authorized"]
            )
            assert call(base, route + "/checks/second", owner, payload)[1]["replayed"]
            assert call(base, route + "/checks/second", owner, b"bad")[0] == 409
        with service(db, env, "--f50-review") as base:
            assert call(base, route, owner)[1]["first_matching_fixture"] == "second"
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, route, owner)[0] == 401
        print(
            "F50 local fixture mismatch/match, owner isolation, replay, conflict, restart and revocation passed; no remote traffic."
        )


if __name__ == "__main__":
    main()
