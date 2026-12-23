"""Compose F02/F08/F13/F11: real persisted source events and read-only usage."""

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from blake3 import blake3

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9.f02_resumable_blake3 import (
    CLOUDEVENT_TYPE as F02_TYPE,
    ResumableBlake3FetcherService,
)
from core.prod_batch9.f02_scan import scan_verified
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch10.f08_malware_quarantine import (
    CLOUD_EVENT_TYPE as F08_TYPE,
    MalwareQuarantineScannerService,
)
from core.prod_batch10.repositories import Batch10SqliteDatabase
from core.prod_batch11.f11_usage_routes import USAGE_PATH
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import Batch11SqliteDatabase


def main():
    if os.name != "posix":
        raise RuntimeError("Private artifact smoke requires POSIX.")
    with TemporaryDirectory(prefix="svd-lifecycle-") as fixture:
        directory = Path(fixture)
        db = directory / "queue.db"
        output = directory / "private"
        output.mkdir(mode=0o700)
        secret = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
        env = dict(
            os.environ,
            SVD_SIGNING_SECRET=secret["signing_secret"],
            SVD_ENCRYPTION_KEY=secret["encryption_key"],
        )
        f02 = ResumableBlake3FetcherService(Batch9SqliteDatabase(db, **secret))
        f08 = MalwareQuarantineScannerService(Batch10SqliteDatabase(db, **secret))
        b11 = Batch11SqliteDatabase(db)
        bridge = CloudEventsWorkflowBridgeService(
            b11, signing_secret=secret["signing_secret"]
        )
        scope = {"tenant_id": "fixture", "actor_id": "operator"}
        data = b"authorized artifact"
        _, job = f02.create_fetch(
            **scope,
            source_url="https://models.example.com/fixture",
            dataset_name="fixture",
            total_bytes=len(data),
            chunk_size_bytes=len(data),
            expected_blake3=blake3(data).hexdigest(),
        )
        job = f02.checkpoint_chunk(
            **scope, fetch_id=job["id"], chunk_index=0, byte_offset=0, chunk_bytes=data
        )
        path = output / (job["id"] + ".part")
        path.write_bytes(data)
        path.chmod(0o600)
        with path.open("rb") as artifact:
            job = f02.verify_artifact(
                **scope,
                fetch_id=job["id"],
                expected_version=job["version"],
                artifact=artifact,
            )
        _, policy = f08.create_scanner(**scope, scanner_name="fixture")
        assert (
            scan_verified(
                f02,
                f08,
                tenant_id="fixture",
                fetch_id=job["id"],
                expected_version=job["version"],
                scanner_id=policy["id"],
                policy_version=policy["version"],
                output_dir=output,
            )["release_status"]
            == "held"
        )
        receiver = directory / "receipt-spool"
        receiver.mkdir(mode=0o700)
        for event_type in (F02_TYPE, F08_TYPE):
            configured = bridge.create_bridge(
                "fixture",
                "operator",
                workflow_name="fixture",
                trigger_event_type=event_type,
                target_endpoint="https://hooks.example.com/unused",
                steps_dag=[{"id": "observe", "depends_on": []}],
            )
            command = [
                sys.executable,
                "-m",
                "core.prod_batch11.f13_lifecycle_poll",
                "--database",
                str(db),
                "--tenant",
                "fixture",
                "--bridge",
                configured["id"],
                "--expected-version",
                "1",
            ]
            result = subprocess.run(
                command, env=env, capture_output=True, text=True, check=True
            )
            assert json.loads(result.stdout)["queued"] == 1
            repeated = subprocess.run(
                command, env=env, capture_output=True, text=True, check=True
            )
            assert json.loads(repeated.stdout) == {"queued": 0, "ignored": 0}
            run = bridge.list_runs("fixture", configured["id"])[0]
            deliver = [
                sys.executable,
                "-m",
                "core.prod_batch11.f13_local_delivery",
                "--database",
                str(db),
                "--tenant",
                "fixture",
                "--bridge",
                configured["id"],
                "--run",
                run["id"],
                "--expected-version",
                "1",
                "--receiver",
                str(receiver),
            ]
            pending = subprocess.run(
                deliver, env=env, capture_output=True, text=True, check=True
            )
            assert json.loads(pending.stdout)["status"] == "local_pending"
            notice = receiver / (run["id"] + ".notice.json")
            message = json.loads(notice.read_bytes())
            assert (
                message["release_status"] == "held"
                and message["event_type"] == event_type
            )
            assert set(message) == {
                "run_id",
                "source_event_id",
                "event_type",
                "lifecycle_action",
                "release_status",
            }
            # The fixture receiver durably acknowledges the opaque event, not the artifact.
            receipt = receiver / (run["id"] + ".receipt.json")
            temp = receiver / "receipt.tmp"
            with temp.open("w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump({"run_id": run["id"], "accepted": True}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, receipt)
            fd = os.open(receiver, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            ack = subprocess.run(
                deliver, env=env, capture_output=True, text=True, check=True
            )
            assert json.loads(ack.stdout) == {
                "run_id": run["id"],
                "status": "local_acknowledged",
                "attempt_count": 1,
            }
            replay = subprocess.run(
                deliver, env=env, capture_output=True, text=True, check=True
            )
            assert replay.stdout == ack.stdout

        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with subprocess.Popen(
            [
                sys.executable,
                "-m",
                "core.prod_platform",
                "serve",
                "--f11-usage",
                "--database",
                str(db),
                "--port",
                str(port),
            ],
            env=env,
        ) as child:
            try:
                now = datetime.now(UTC).date()
                url = (
                    f"http://127.0.0.1:{port}"
                    + USAGE_PATH
                    + "?"
                    + urlencode(
                        {
                            "start_date": now.isoformat(),
                            "end_date": (now + timedelta(days=1)).isoformat(),
                        }
                    )
                )

                def get(credential):
                    with urlopen(
                        Request(url, headers={"X-API-Key": credential}), timeout=2
                    ) as response:
                        return json.load(response)

                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and child.poll() is None:
                    try:
                        result = get(key)
                        break
                    except URLError:
                        time.sleep(0.05)
                else:
                    raise AssertionError("Usage service did not start")
                assert result == get(key) and not result["billing_authoritative"]
                assert (
                    sum(
                        x["runs"]
                        for x in result["workflow_runs"]
                        if x["run_status"] == "local_acknowledged"
                    )
                    == 2
                )
                assert {(x["feature_id"], x["operation"]) for x in result["usage"]} >= {
                    ("R13-F02", "checkpoint_chunk"),
                    ("R13-F08", "scan_artifact"),
                }
                assert (
                    get(foreign)["usage"] == [] and get(foreign)["workflow_runs"] == []
                )
                with b11.connect() as conn:
                    assert (
                        conn.execute(
                            "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation IN ('dispatch_event','ingest_span')"
                        ).fetchone()[0]
                        == 0
                    )
            finally:
                child.terminate()
                child.wait(timeout=5)
        assert path.read_bytes() == data
    print(
        "Lifecycle smoke passed: source verification, local held receipt, restart/replay, authenticated read-only usage and isolation."
    )


if __name__ == "__main__":
    main()
