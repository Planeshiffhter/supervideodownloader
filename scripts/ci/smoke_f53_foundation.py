"""Actual F52 private held bytes -> F53 local screening receipt. No release."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch3.f52_runtime import BASE as PORTALS
from core.prod_batch3.f53_runtime import BASE as POLICIES
from core.prod_batch3.repositories import Batch3SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key, body=None, idem="one", version=1, filename="fixture.txt"):
    is_json = isinstance(body, dict)
    headers = {
        "X-API-Key": key,
        "Content-Type": "application/json" if is_json else "application/octet-stream",
        "Idempotency-Key": idem,
        "X-Expected-Version": str(version),
        "X-Filename": filename,
    }
    req = Request(
        base + route,
        data=json.dumps(body).encode() if is_json else body,
        headers=headers,
    )
    try:
        res = urlopen(req, timeout=3)
    except HTTPError as exc:
        res = exc
    with res:
        return res.status, json.loads(res.read())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f53-") as tmp:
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
        fixture = b"harmless local content"
        marked = b"harmless fixture marker"
        cfg = {
            "policy_name": "fixture screening",
            "allowed_containers": ["text"],
            "blocked_hashes": [hashlib.sha256(marked).hexdigest()],
        }
        with service(db, env, "--f52-review", "--f53-review") as base:
            assert call(base, POLICIES, "", cfg)[0] == 401
            _, portal = call(
                base,
                PORTALS,
                owner,
                {
                    "portal_slug": "fixture",
                    "brand_name": "Fixture",
                    "watch_subdir": "inbox",
                    "quota_bytes": 1024,
                },
            )
            portal_route = PORTALS + "/" + portal["portal_id"]
            first = call(base, portal_route + "/upload", owner, fixture)[1][
                "latest_upload"
            ]
            second = call(
                base,
                portal_route + "/upload",
                owner,
                marked,
                version=2,
                filename="second.txt",
            )[1]["latest_upload"]
            code, policy = call(base, POLICIES, owner, cfg)
            assert code == 201
            route = POLICIES + "/" + policy["policy_id"]
            for foreign_key in (other, foreign):
                assert call(base, route, foreign_key)[0] == 404
            source = {"upload_id": first["upload_record_id"], "expected_version": 1}
            # A different actor with their own valid policy still cannot read the source.
            for other_key in (other, foreign):
                other_code, other_policy = call(
                    base, POLICIES, other_key, cfg, idem="other-policy"
                )
                assert other_code == 201
                assert (
                    call(
                        base,
                        POLICIES + "/" + other_policy["policy_id"] + "/held",
                        other_key,
                        source,
                    )[0]
                    == 404
                )
            code, out = call(base, route + "/held", owner, source)
            receipt = out["latest_verdict"]
            assert (
                code == 200
                and receipt["verdict"] == "held_pending_scan"
                and receipt["sha256_hex"] == first["sha256_hex"]
                and receipt["source_upload_id"] == first["upload_record_id"]
                and not receipt["release_authorized"]
            )
            assert call(base, route + "/held", owner, source)[1]["replayed"]
            source2 = {"upload_id": second["upload_record_id"], "expected_version": 2}
            code, out = call(base, route + "/held", owner, source2)
            assert (
                code == 200
                and out["latest_verdict"]["verdict"] == "quarantine"
                and not out["latest_verdict"]["release_authorized"]
            )
            assert (
                call(base, portal_route + "/uploads", owner)[1]["uploads"][0][
                    "scan_verdict"
                ]
                == "held_pending_scan"
            )
            _, tiny = call(
                base,
                PORTALS,
                owner,
                {
                    "portal_slug": "tiny",
                    "brand_name": "Tiny",
                    "watch_subdir": "inbox",
                    "quota_bytes": 1,
                },
                idem="tiny",
            )
            blocked = call(
                base, PORTALS + "/" + tiny["portal_id"] + "/upload", owner, fixture
            )[1]["latest_upload"]
            assert blocked["scan_verdict"] == "blocked_quota"
            assert (
                call(
                    base,
                    route + "/held",
                    owner,
                    {"upload_id": blocked["upload_record_id"], "expected_version": 3},
                )[0]
                == 404
            )
            # Raw caller evidence is separate from a stored held source.
            raw = call(
                base, route + "/scan", owner, b"local fixture", idem="raw", version=3
            )
            assert (
                raw[0] == 200 and raw[1]["latest_verdict"]["source_upload_id"] is None
            )
            assert (
                call(base, route + "/scan", owner, b"different", idem="raw", version=3)[
                    0
                ]
                == 409
            )
        with service(db, env, "--f52-review", "--f53-review") as base:
            assert call(base, route + "/verdicts", owner)[0] == 200
            assert len(call(base, route + "/verdicts", owner)[1]["verdicts"]) == 3
            with closing(
                Batch3SqliteDatabase(
                    db, signing_secret="s" * 32, encryption_key="e" * 32
                )
            ) as store:
                # Isolated fixture corruption; verifies same-source replay rechecks bytes.
                store.conn.execute(
                    "UPDATE svd_b3_f52_held SET payload=? WHERE upload_id=?",
                    (b"changed fixture", first["upload_record_id"]),
                )
                store.conn.commit()
            assert call(base, route + "/held", owner, source)[0] == 409
            assert (
                call(base, portal_route + "/retire", owner, {"expected_version": 3})[0]
                == 200
            )
            assert call(base, route + "/held", owner, source)[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(kid)
            assert call(base, route, owner)[0] == 401
        print(
            "F52 held fixture -> F53 digest-bound receipt, blocklist, retry/conflict, owner isolation, corruption/retirement/revocation passed; no release."
        )


if __name__ == "__main__":
    main()
