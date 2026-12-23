"""Actual durable local spool receipt, restart, redaction and fail-closed recovery."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch11.f13_local_delivery import deliver_local
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import (
    Batch11SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    sha256_hex,
)

SECRET = "s" * 32
EVENT_TYPE = "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1"


def queued(db, retry_limit=3):
    service = CloudEventsWorkflowBridgeService(db, signing_secret=SECRET)
    bridge = service.create_bridge(
        "tenant",
        "operator",
        workflow_name="fixture",
        trigger_event_type=EVENT_TYPE,
        target_endpoint="https://example.com/unused",
        steps_dag=[{"id": "observe", "depends_on": []}],
        retry_limit=retry_limit,
    )
    source = Batch9SqliteDatabase(
        db.db_path, signing_secret=SECRET, encryption_key="e" * 32
    )
    source.emit_cloudevent(
        event_type=EVENT_TYPE,
        source="/aether/batch9/r13-f02/resumable-blake3-fetcher",
        subject="private-file",
        tenant_id="tenant",
        actor_id="operator",
        data={
            "action": "artifact_verified",
            "filename": "private-file",
            "url": "https://example.com/private",
        },
    )
    assert (
        service.poll_lifecycle("tenant", bridge["id"], expected_version=1)["queued"]
        == 1
    )
    run = service.list_runs("tenant", bridge["id"])[0]
    return bridge, run


def test_local_receiver_receipt_is_durable_and_redacted(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "queue.db")
    bridge, run = queued(db)
    path = tmp_path / "receiver"
    path.mkdir(mode=0o700)

    def invoke(receiver=path):
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "core.prod_batch11.f13_local_delivery",
                "--database",
                str(db.db_path),
                "--tenant",
                "tenant",
                "--bridge",
                bridge["id"],
                "--run",
                run["id"],
                "--expected-version",
                "1",
                "--receiver",
                str(receiver),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            env=dict(
                os.environ, SVD_SIGNING_SECRET=SECRET, SVD_ENCRYPTION_KEY="e" * 32
            ),
        )

    first = invoke()
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout) == {
        "run_id": run["id"],
        "status": "local_pending",
        "attempt_count": 1,
    }
    notice = path / (run["id"] + ".notice.json")
    message = notice.read_bytes()
    data = json.loads(message)
    inode = notice.stat().st_ino
    assert set(data) == {
        "run_id",
        "source_event_id",
        "event_type",
        "lifecycle_action",
        "release_status",
    }
    assert data["release_status"] == "held"
    assert "private-file" not in message.decode()
    # Receiver durably records its idempotency key, then delays the acknowledgement.
    with closing(sqlite3.connect(tmp_path / "receiver.db")) as conn, conn:
        conn.execute("CREATE TABLE receipts(id TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO receipts VALUES (?)", (data["run_id"],))
    pending = invoke()
    assert json.loads(pending.stdout) == json.loads(first.stdout)
    assert notice.stat().st_ino == inode and notice.read_bytes() == message
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    assert invoke(other).returncode == 1
    assert list(other.iterdir()) == []
    receipt = path / (run["id"] + ".receipt.json")
    temp = path / "receipt.tmp"
    temp.write_text(json.dumps({"run_id": data["run_id"], "accepted": True}))
    temp.chmod(0o600)
    os.replace(temp, receipt)
    second = invoke()
    assert second.returncode == 0, second.stderr
    assert json.loads(second.stdout) == {
        "run_id": run["id"],
        "status": "local_acknowledged",
        "attempt_count": 1,
    }
    assert json.loads(invoke().stdout) == json.loads(second.stdout)
    assert notice.stat().st_ino == inode
    with closing(sqlite3.connect(tmp_path / "receiver.db")) as conn:
        assert conn.execute("SELECT count(*) FROM receipts").fetchone()[0] == 1
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation='dispatch_event'"
            ).fetchone()[0]
            == 0
        )


def test_local_delivery_rejects_foreign_tampered_and_paused_runs(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "queue.db")
    bridge, run = queued(db)
    path = tmp_path / "receiver"
    path.mkdir(mode=0o700)
    options = dict(
        signing_secret=SECRET,
        tenant="tenant",
        bridge_id=bridge["id"],
        run_id=run["id"],
        expected_version=1,
        receiver=path,
    )
    with pytest.raises(ResourceNotFoundError):
        deliver_local(db, **(options | {"tenant": "other"}))
    path.chmod(0o755)
    with pytest.raises(DomainValidationError, match="private"):
        deliver_local(db, **options)
    path.chmod(0o700)
    with closing(db.connect()) as conn, conn:
        original = conn.execute(
            "SELECT data_json FROM svd_b11_cloudevents_outbox WHERE id=?",
            (run["event_id"],),
        ).fetchone()[0]
        conn.execute(
            "UPDATE svd_b11_cloudevents_outbox SET data_json='{}' WHERE id=?",
            (run["event_id"],),
        )
    with pytest.raises(DomainValidationError, match="Invalid queued envelope"):
        deliver_local(db, **options)
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "UPDATE svd_b11_cloudevents_outbox SET data_json=? WHERE id=?",
            (original, run["event_id"]),
        )
        conn.execute(
            "UPDATE supervideodownloader_cloudevents_outbox_f13 SET status='paused' WHERE id=?",
            (bridge["id"],),
        )
    with pytest.raises(DomainValidationError, match="no longer active"):
        deliver_local(db, **options)
    with closing(db.connect()) as conn:
        assert conn.execute(
            "SELECT run_status,attempt_count FROM svd_b11_f13_workflow_runs"
        ).fetchone()[:] == ("queued", 0)
    assert list(path.iterdir()) == []


def test_expired_final_claim_is_unknown_not_confirmed(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "queue.db")
    bridge, run = queued(db, retry_limit=0)
    path = tmp_path / "receiver"
    path.mkdir(mode=0o700)
    with closing(db.connect()) as conn, conn:
        row = conn.execute(
            "SELECT output_json FROM svd_b11_f13_workflow_runs WHERE id=?", (run["id"],)
        ).fetchone()
        output = json.loads(row[0])
        output["local_delivery"] = {
            "receiver_id": sha256_hex(str(path.resolve()).encode()),
            "lease_until": 0,
        }
        conn.execute(
            "UPDATE svd_b11_f13_workflow_runs SET run_status='local_delivering',attempt_count=1,output_json=? WHERE id=?",
            (json.dumps(output), run["id"]),
        )
    args = dict(
        signing_secret=SECRET,
        tenant="tenant",
        bridge_id=bridge["id"],
        run_id=run["id"],
        expected_version=1,
        receiver=path,
    )
    with pytest.raises(DomainValidationError, match="recovery requires expiry"):
        deliver_local(db, **args)
    assert deliver_local(db, **args, recover=True)["status"] == "local_delivery_unknown"
    assert list(path.iterdir()) == []


def test_concurrent_publish_and_untrusted_receipt_do_not_duplicate(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "queue.db")
    bridge, run = queued(db)
    path = tmp_path / "receiver"
    path.mkdir(mode=0o700)
    options = dict(
        signing_secret=SECRET,
        tenant="tenant",
        bridge_id=bridge["id"],
        run_id=run["id"],
        expected_version=1,
        receiver=path,
    )

    def attempt():
        try:
            return deliver_local(db, **options)["status"]
        except DomainValidationError:
            return "claimed"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert "local_pending" in results
    notice = path / (run["id"] + ".notice.json")
    assert list(path.iterdir()) == [notice]
    original = notice.read_bytes()
    secret_file = tmp_path / "unrelated"
    secret_file.write_text("not a receipt")
    receipt = path / (run["id"] + ".receipt.json")
    receipt.symlink_to(secret_file)
    assert deliver_local(db, **options)["status"] == "local_pending"
    assert (
        notice.read_bytes() == original and secret_file.read_text() == "not a receipt"
    )
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT attempt_count FROM svd_b11_f13_workflow_runs"
            ).fetchone()[0]
            == 1
        )


def test_expired_final_claim_can_recover_existing_receipt_without_republishing(
    tmp_path,
):
    db = Batch11SqliteDatabase(tmp_path / "queue.db")
    bridge, run = queued(db, retry_limit=0)
    path = tmp_path / "receiver"
    path.mkdir(mode=0o700)
    args = dict(
        signing_secret=SECRET,
        tenant="tenant",
        bridge_id=bridge["id"],
        run_id=run["id"],
        expected_version=1,
        receiver=path,
    )
    assert deliver_local(db, **args)["status"] == "local_pending"
    notice = path / (run["id"] + ".notice.json")
    inode = notice.stat().st_ino
    receipt = path / (run["id"] + ".receipt.json")
    receipt.write_text(json.dumps({"run_id": run["id"], "accepted": True}))
    receipt.chmod(0o600)
    # Simulate the interrupted final publication after the durable receiver did its work.
    with closing(db.connect()) as conn, conn:
        output = json.loads(
            conn.execute(
                "SELECT output_json FROM svd_b11_f13_workflow_runs"
            ).fetchone()[0]
        )
        output["local_delivery"]["lease_until"] = 0
        output["local_delivery"]["receipt_only"] = False
        conn.execute(
            "UPDATE svd_b11_f13_workflow_runs SET run_status='local_delivering',output_json=?",
            (json.dumps(output),),
        )
    assert deliver_local(db, **args, recover=True) == {
        "run_id": run["id"],
        "status": "local_acknowledged",
        "attempt_count": 1,
    }
    assert notice.stat().st_ino == inode
