"""Exercise the mounted F02 queue in an isolated composed process."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from scripts.ci.smoke_f01_runtime import request, service

COLLECTION = "/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher"
LEGACY_COLLECTION = "/api/v2/supervideodownloader/resumable-dataset-fetcher/fetches"


def read_snapshot(stream):
    for _ in range(12):
        line = stream.readline()
        if line.startswith(b"data: "):
            return json.loads(line[6:])
        if not line:
            break
    raise AssertionError("Missing status snapshot")


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f02-smoke-") as fixture:
        db = Path(fixture) / "smoke.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="smoke", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": key,
            "Idempotency-Key": "smoke-fixture",
        }
        body = {
            # Creating the queue entry does not contact this fixture hostname.
            "source_url": "https://models.example.com/reference",
            "dataset_name": "fixture",
            "total_bytes": 3,
            "chunk_size_bytes": 3,
            # BLAKE3-256 of ASCII abc.
            "expected_blake3": "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        }
        with service(db, env, "--f02-api") as base:
            assert request(base, COLLECTION)[0] == 401
            code, payload = request(base, COLLECTION, headers=headers, body=body)
            assert code == 201
            job = json.loads(payload)
            assert job["status"] == "queued"
            assert request(base, LEGACY_COLLECTION, headers=headers, body=body) == (
                code,
                payload,
            )
            detail = COLLECTION + "/" + job["id"]
        with service(db, env, "--f02-api") as base:
            code, payload = request(base, detail, headers=headers)
            assert code == 200 and json.loads(payload) == job
            assert request(base, detail, headers={"X-API-Key": foreign})[0] == 404
            assert (
                request(base, detail + "/events", headers={"X-API-Key": foreign})[0]
                == 404
            )
            events = Request(base + detail + "/events", headers=headers)
            with urlopen(events, timeout=5) as stream:
                assert stream.headers.get_content_type() == "text/event-stream"
                assert read_snapshot(stream) == job
                code, payload = request(
                    base,
                    detail + "/cancel",
                    headers=headers,
                    body={"expected_version": job["version"]},
                )
                assert code == 200 and json.loads(payload)["status"] == "cancelled"
                assert read_snapshot(stream) == json.loads(payload)
            with urlopen(events, timeout=5) as stream:
                assert read_snapshot(stream)["status"] == "cancelled"
        with service(db, env, "--f02-api") as base:
            code, payload = request(base, detail, headers=headers)
            assert code == 200 and json.loads(payload)["status"] == "cancelled"

    print(
        "F02 loopback launcher passed: authorization, queue, status stream, cancellation, restart, isolation."
    )


if __name__ == "__main__":
    main()
