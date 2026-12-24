"""Local loopback F19 review and explicit F02 queue composition, no origin calls."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from blake3 import blake3

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch12.f19_review_routes import ONBOARDINGS, IMPORTS, ITEMS
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_runtime import COLLECTION as F02


def upload(base, path, headers, raw):
    req = Request(base + path, headers=headers, data=raw, method="POST")
    with urlopen(req, timeout=3) as response:
        return response.status, response.read()


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    asset = "https://example.com/approved-fixture"
    data = b"explicitly authorized fixture bytes"
    with TemporaryDirectory(prefix="svd-f19-review-") as tmp:
        db = Path(tmp) / "review.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="operator", roles=["operator"]
            )
        headers = {"Content-Type": "application/json", "X-API-Key": key}
        foreign = {"X-API-Key": other}
        flags = ("--f19-review", "--f02-api")
        with service(db, env, *flags) as base:
            assert request(base, ONBOARDINGS)[0] == 401
            code, raw = request(
                base,
                ONBOARDINGS,
                headers=headers | {"Idempotency-Key": "create"},
                body={"workspace_name": "fixture", "template_slug": "starter"},
            )
            assert code == 201
            onb = json.loads(raw)
            import_path = IMPORTS.format(onboarding_id=onb["id"])
            upload_headers = {
                "Content-Type": "application/octet-stream",
                "X-API-Key": key,
                "Idempotency-Key": "import",
            }
            body = (
                "URL,Title\n" + asset + ",Fixture\n" + asset + ",Duplicate\n"
            ).encode()
            code, raw = upload(
                base, import_path + "?format=idm_csv", upload_headers, body
            )
            assert code == 201
            job = json.loads(raw)
            assert (
                job["queue_status"] == "review_required" and job["imported_count"] == 1
            )
            replay_code, replay_raw = upload(
                base, import_path + "?format=idm_csv", upload_headers, body
            )
            assert replay_code == code and json.loads(replay_raw) == job
            items_path = ITEMS.format(job_id=job["id"])
            code, raw = request(base, items_path, headers=headers)
            assert code == 200
            queue = json.loads(raw)
            assert not queue["download_started"]
            assert queue["items"][0]["asset_url"] == asset
            assert request(base, items_path, headers=foreign)[0] == 404
            code, raw = request(base, F02, headers=headers)
            assert code == 200 and json.loads(raw)["items"] == []
        with service(db, env, *flags) as base:
            assert json.loads(request(base, items_path, headers=headers)[1]) == queue
            # Deliberate separate operator action: trusted fixture size and digest.
            code, raw = request(
                base,
                F02,
                headers=headers | {"Idempotency-Key": "approved-queue"},
                body={
                    "source_url": asset,
                    "dataset_name": "fixture",
                    "total_bytes": len(data),
                    "chunk_size_bytes": len(data),
                    "expected_blake3": blake3(data).hexdigest(),
                },
            )
            assert code == 201 and json.loads(raw)["status"] == "queued"
            assert json.loads(request(base, items_path, headers=headers)[1]) == queue
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, items_path, headers=headers)[0] == 401
    print(
        "F19/F02 real loopback smoke passed: local import, deduped review queue, zero automatic jobs, explicit operator queue, isolation and restart/revocation."
    )


if __name__ == "__main__":
    main()
