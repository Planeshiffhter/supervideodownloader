"""Run the F01 command-line smoke test on a build containing both stacked PRs."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository

COLLECTION = (
    "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator/transfers"
)


def request(base, path, *, headers=None, body=None):
    req = Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers or {},
    )
    try:
        resource = urlopen(req, timeout=2)
    except HTTPError as error:
        resource = error
    with resource:
        return resource.status, resource.read()


@contextmanager
def service(path, env, feature_flag="--f01-console", *additional_flags):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    command = [
        sys.executable,
        "-m",
        "core.prod_platform",
        "serve",
        "--database",
        str(path),
        "--port",
        str(port),
        feature_flag,
        *additional_flags,
    ]
    with subprocess.Popen(command, env=env) as child:
        try:
            base = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and child.poll() is None:
                try:
                    status, data = request(base, "/healthz")
                    if status == 200 and json.loads(data) == {"status": "ok"}:
                        break
                except (OSError, URLError):
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError("Composed serve command never became ready")
            yield base
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def main():
    # Fixtures are isolated from operator credentials and production databases.
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f01-smoke-") as fixture:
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
        with service(db, env) as base:
            status, html = request(base, "/workspace/batch-9")
            assert status == 200 and b"createF01Button" in html
            assert request(base, COLLECTION)[0] == 401
            status, payload = request(
                base,
                COLLECTION,
                headers=headers,
                body={"target_url": "https://example.com/reference", "total_bytes": 16},
            )
            assert status == 201
            transfer_id = json.loads(payload)["id"]
        with service(db, env) as base:
            status, payload = request(base, COLLECTION, headers=headers)
            assert status == 200
            assert [
                (item["id"], item["status"]) for item in json.loads(payload)["items"]
            ] == [(transfer_id, "queued")]
            status, payload = request(base, COLLECTION, headers={"X-API-Key": foreign})
            assert status == 200 and json.loads(payload)["items"] == []
            detail = COLLECTION.removesuffix("/transfers") + "/" + transfer_id
            status, data = request(
                base, detail + "/cancel", headers=headers, body={"expected_version": 1}
            )
            assert status == 200 and json.loads(data)["status"] == "cancelled"
        with service(db, env) as base:
            status, data = request(base, detail + "/events", headers=headers)
            assert status == 200
            snapshot = json.loads(data.decode().splitlines()[1].removeprefix("data: "))
            assert (snapshot["status"], snapshot["version"]) == ("cancelled", 2)
    print(
        "F01 loopback launcher passed: console, authorization, queue, cancellation, restart, isolation."
    )


if __name__ == "__main__":
    main()
