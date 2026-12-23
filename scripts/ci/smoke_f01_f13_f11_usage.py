"""Prove F01 held receipts advance through F13 and appear in mounted F11 usage."""

import hashlib
import json
import os
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9 import f01_worker
from core.prod_batch9.f01_multi_stream_quic import (
    EVENT_TYPE,
    MultiStreamQuicAcceleratorService,
)
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch11.f11_usage_routes import USAGE_PATH
from core.prod_batch11.f13_local_delivery import deliver_local
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import Batch11SqliteDatabase
from scripts.ci.smoke_f01_runtime import COLLECTION, request, service


def main():
    data = b"authorized local workflow usage fixture"
    url = "https://example.com/fixture"
    digest = hashlib.sha256(data).hexdigest()
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    today = datetime.now(UTC).date()
    usage = (
        USAGE_PATH
        + "?"
        + urlencode(
            {
                "start_date": today.isoformat(),
                "end_date": (today + timedelta(days=1)).isoformat(),
            }
        )
    )
    with TemporaryDirectory(prefix="svd-f01-f13-f11-") as tmp:
        root = Path(tmp)
        db = root / "usage.db"
        held, receiver = root / "held", root / "receiver"
        held.mkdir(mode=0o700)
        receiver.mkdir(mode=0o700)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="tenant", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="foreign", actor_id="viewer", roles=["viewer"]
            )
        headers = {"X-API-Key": key, "Content-Type": "application/json"}
        other = {"X-API-Key": foreign}
        flags = ("--f01-console", "--f11-usage")
        with service(db, env, *flags) as base:
            code, raw = request(
                base,
                COLLECTION,
                headers=headers | {"Idempotency-Key": "receipt"},
                body={"target_url": url, "total_bytes": len(data)},
            )
            assert code == 201
            job = json.loads(raw)
            db11 = Batch11SqliteDatabase(db)
            bridge = CloudEventsWorkflowBridgeService(
                db11, signing_secret=env["SVD_SIGNING_SECRET"]
            )
            config = bridge.create_bridge(
                "tenant",
                "operator",
                workflow_name="observe",
                trigger_event_type=EVENT_TYPE,
                target_endpoint="https://example.com/unused",
                steps_dag=[{"id": "observe", "depends_on": []}],
            )
            assert bridge.poll_lifecycle(
                "tenant", config["id"], expected_version=1
            ) == {"queued": 0, "ignored": 1}

            def report(status=None):
                code, raw = request(base, usage, headers=headers)
                assert code == 200
                result = json.loads(raw)
                assert not result["billing_authoritative"]
                expected = (
                    []
                    if status is None
                    else [{"event_type": EVENT_TYPE, "run_status": status, "runs": 1}]
                )
                assert result["workflow_runs"] == expected
                assert all(v.encode() not in raw for v in (url, digest, job["id"]))
                assert (
                    json.loads(request(base, usage, headers=other)[1])["workflow_runs"]
                    == []
                )
                return result

            report()
            worker = MultiStreamQuicAcceleratorService(
                Batch9SqliteDatabase(
                    db,
                    signing_secret=env["SVD_SIGNING_SECRET"],
                    encryption_key=env["SVD_ENCRYPTION_KEY"],
                )
            )

            def transport(approved, destination, **options):
                assert approved == url and options["expected_sha256"] == digest
                destination.write_bytes(data)
                destination.chmod(0o600)
                return "HTTP/2"

            with patch.object(f01_worker, "fetch_verified_asset", transport):
                result = f01_worker.run_one(
                    worker,
                    tenant_id="tenant",
                    transfer_id=job["id"],
                    approved_url=url,
                    approved_origin="https://example.com",
                    expected_sha256=digest,
                    output_dir=held,
                )
            assert result["release_status"] == "held"
            report()
            assert (
                bridge.poll_lifecycle("tenant", config["id"], expected_version=1)[
                    "queued"
                ]
                == 1
            )
            report("queued")
            rid = bridge.list_runs("tenant", config["id"])[0]["id"]
            args = dict(
                signing_secret=env["SVD_SIGNING_SECRET"],
                tenant="tenant",
                bridge_id=config["id"],
                run_id=rid,
                expected_version=1,
                receiver=receiver,
            )
            assert deliver_local(db11, **args)["status"] == "local_pending"
            report("local_pending")
            with (receiver / (rid + ".receipt.json")).open("w") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump({"run_id": rid, "accepted": True}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            assert deliver_local(db11, **args)["status"] == "local_acknowledged"
            final = report("local_acknowledged")
            assert report("local_acknowledged") == final
            assert any(
                r["operation"] == "verified_held_artifact" and r["units"] == len(data)
                for r in final["usage"]
            )
            assert (held / result["artifact"]).read_bytes() == data
            with closing(db11.connect()) as conn:
                assert (
                    conn.execute(
                        "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation IN ('dispatch_event','ingest_span')"
                    ).fetchone()[0]
                    == 0
                )
        with service(db, env, *flags) as base:
            assert json.loads(request(base, usage, headers=headers)[1]) == final
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, usage, headers=headers)[0] == 401
    print(
        "F01/F13/F11 real listener smoke passed: queued, pending, acknowledged, held artifact, no charge, isolation and restart/revocation."
    )


if __name__ == "__main__":
    main()
