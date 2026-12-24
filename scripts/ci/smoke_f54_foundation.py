"""Real local HTTP creation, offset resume, verification and retirement."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch3.f54_runtime import BASE
from core.prod_batch3.repositories import Batch3SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import service


def call(base, route, key="", method="GET", body=None, headers=None):
    req = Request(
        base + route,
        data=body,
        method=method,
        headers={"X-API-Key": key, "Tus-Resumable": "1.0.0", **(headers or {})},
    )
    try:
        res = urlopen(req, timeout=3)
    except HTTPError as exc:
        res = exc
    with res:
        raw = res.read()
        doc = json.loads(raw) if raw else None
        return res.status, res.headers, doc


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f54-") as tmp:
        db = Path(tmp) / "fixture.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            kid, key = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
        first, second = b"first harmless fixture", b"second fixture"
        total = first + second
        expected = hashlib.sha256(total).hexdigest()
        create = {
            "Upload-Length": str(len(total)),
            "X-Object-Label": "fixture.bin",
            "X-Expected-SHA256": expected,
            "Idempotency-Key": "one",
        }
        patch = {"Content-Type": "application/offset+octet-stream"}
        with service(db, env, "--f54-review") as base:
            options = call(base, BASE, method="OPTIONS")
            assert options[0] == 204 and options[1]["Tus-Version"] == "1.0.0"
            assert call(base, BASE, "", method="POST", headers=create)[0] == 401
            assert (
                call(
                    base,
                    BASE,
                    key,
                    method="POST",
                    headers=dict(create, **{"Tus-Resumable": "2.0"}),
                )[0]
                == 412
            )
            status, head, _ = call(base, BASE, key, method="POST", headers=create)
            assert status == 201 and head["Upload-Offset"] == "0"
            route = head["Location"]
            assert (
                call(base, BASE, key, method="POST", headers=create)[1]["Location"]
                == route
            )
            assert call(base, route, other, method="HEAD")[0] == 404
            assert call(base, route, foreign, method="HEAD")[0] == 404
            assert (
                call(
                    base,
                    route,
                    key,
                    method="PATCH",
                    body=first,
                    headers=dict(patch, **{"Upload-Offset": "1"}),
                )[0]
                == 409
            )
            ack = call(
                base,
                route,
                key,
                method="PATCH",
                body=first,
                headers=dict(patch, **{"Upload-Offset": "0"}),
            )
            assert ack[0] == 204 and int(ack[1]["Upload-Offset"]) == len(first)
        with service(db, env, "--f54-review") as base:
            head = call(base, route, key, method="HEAD")
            assert head[0] == 200 and int(head[1]["Upload-Offset"]) == len(first)
            assert call(
                base,
                route,
                key,
                method="PATCH",
                body=first,
                headers=dict(patch, **{"Upload-Offset": "0"}),
            )[1]["Upload-Offset"] == str(len(first))
            assert (
                call(
                    base,
                    route,
                    key,
                    method="PATCH",
                    body=b"other",
                    headers=dict(patch, **{"Upload-Offset": "0"}),
                )[0]
                == 409
            )
            last = call(
                base,
                route,
                key,
                method="PATCH",
                body=second,
                headers=dict(patch, **{"Upload-Offset": str(len(first))}),
            )
            assert last[0] == 204 and last[1]["X-SVD-Upload-Status"] == "verified_held"
            doc = call(base, route + "/integrity", key)[2]
            assert (
                doc["stored_sha256"] == expected
                and doc["expected_digest_matches"]
                and not doc["release_authorized"]
            )
            assert call(base, route + "/presign", key, method="POST")[0] == 503
            with closing(
                Batch3SqliteDatabase(
                    db, signing_secret="s" * 32, encryption_key="e" * 32
                )
            ) as store:
                store.conn.execute(
                    "UPDATE svd_b3_f54_payloads SET payload=? WHERE byte_offset=0",
                    (b"changed fixture",),
                )
                store.conn.commit()
            assert call(base, route + "/integrity", key)[0] == 409
            assert call(base, route, key, method="DELETE")[0] == 204
            assert call(base, route, key, method="HEAD")[0] == 404
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(kid)
            assert call(base, BASE, key)[0] == 401
        with closing(
            Batch3SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b3_f54_payloads"
                ).fetchone()[0]
                == 0
            )
        print(
            "F54 real HTTP TUS subset: creation/HEAD/PATCH, restart, exact replay, digest, corruption, no presign, retirement and isolation passed."
        )


if __name__ == "__main__":
    main()
