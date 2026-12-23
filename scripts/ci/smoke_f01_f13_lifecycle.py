"""Real local F01 worker to durable F13 held notice; no external contact."""

import hashlib
import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.prod_batch9 import f01_worker
from core.prod_batch9.f01_multi_stream_quic import (
    EVENT_TYPE,
    MultiStreamQuicAcceleratorService,
)
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import Batch11SqliteDatabase


def main():
    data = b"authorized held lifecycle fixture"
    url = "https://example.com/fixture"
    digest = hashlib.sha256(data).hexdigest()
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f01-f13-") as tmp:
        root = Path(tmp)
        db = root / "queue.db"
        held, receiver = root / "held", root / "receiver"
        held.mkdir(mode=0o700)
        receiver.mkdir(mode=0o700)
        transfer = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                db,
                signing_secret=env["SVD_SIGNING_SECRET"],
                encryption_key=env["SVD_ENCRYPTION_KEY"],
            )
        )
        bridge = CloudEventsWorkflowBridgeService(
            Batch11SqliteDatabase(db), signing_secret=env["SVD_SIGNING_SECRET"]
        )
        config = bridge.create_bridge(
            "fixture",
            "operator",
            workflow_name="observe",
            trigger_event_type=EVENT_TYPE,
            target_endpoint="https://example.com/unused",
            steps_dag=[{"id": "observe", "depends_on": []}],
        )
        _, simulated = transfer.create_transfer(
            tenant_id="fixture",
            actor_id="operator",
            target_url=url,
            total_bytes=len(data),
        )
        for status in ("fallback_h2", "verified", "completed"):
            simulated = transfer.transition_transfer(
                tenant_id="fixture",
                actor_id="operator",
                transfer_id=simulated["id"],
                expected_version=simulated["version"],
                target_status=status,
            )
        _, job = transfer.create_transfer(
            tenant_id="fixture",
            actor_id="operator",
            target_url=url,
            total_bytes=len(data),
        )

        def run(module, *args):
            return json.loads(
                subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        module,
                        "--database",
                        str(db),
                        "--tenant",
                        "fixture",
                        "--bridge",
                        config["id"],
                        "--expected-version",
                        "1",
                        *args,
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )

        poll = "core.prod_batch11.f13_lifecycle_poll"
        assert run(poll) == {"queued": 0, "ignored": 5}

        def fixture_transport(approved, destination, **options):
            assert approved == url and options["expected_sha256"] == digest
            destination.write_bytes(data)
            destination.chmod(0o600)
            return "HTTP/2"

        args = dict(
            tenant_id="fixture",
            transfer_id=job["id"],
            approved_url=url,
            approved_origin="https://example.com",
            expected_sha256=digest,
            output_dir=held,
        )
        with patch.object(f01_worker, "fetch_verified_asset", fixture_transport):
            result = f01_worker.run_one(transfer, **args)
            assert (
                f01_worker.run_one(transfer, **args, resume_publication=True) == result
            )
        assert result["release_status"] == "held"
        assert run(poll)["queued"] == 1
        assert run(poll) == {"queued": 0, "ignored": 0}
        records = bridge.list_runs("fixture", config["id"])
        assert len(records) == 1 and bridge.list_runs("other") == []
        rid = records[0]["id"]
        deliver = "core.prod_batch11.f13_local_delivery"
        delivery_args = ("--run", rid, "--receiver", str(receiver))
        assert run(deliver, *delivery_args)["status"] == "local_pending"
        notice = (receiver / (rid + ".notice.json")).read_bytes()
        payload = json.loads(notice)
        assert (
            payload["event_type"] == EVENT_TYPE
            and payload["lifecycle_action"] == "artifact_verified_held"
        )
        assert payload["release_status"] == "held"
        assert all(value.encode() not in notice for value in (url, digest, job["id"]))
        receipt = receiver / (rid + ".receipt.json")
        with receipt.open("w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"run_id": rid, "accepted": True}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        acknowledged = run(deliver, *delivery_args)
        assert acknowledged == {
            "run_id": rid,
            "status": "local_acknowledged",
            "attempt_count": 1,
        }
        assert run(deliver, *delivery_args) == acknowledged
        assert (held / result["artifact"]).read_bytes() == data
        with closing(transfer.db.connect()) as conn:
            assert (
                conn.execute(
                    "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation='dispatch_event'"
                ).fetchone()[0]
                == 0
            )
    print(
        "F01/F13 lifecycle smoke passed: legacy states ignored, explicit verified held notice, receipt/replay, isolation and no dispatch charge."
    )


if __name__ == "__main__":
    main()
