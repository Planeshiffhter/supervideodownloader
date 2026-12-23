"""Physical defense: private retention of verified quarantined fixture bytes only."""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from io import BytesIO

import pytest

from core.prod_batch10.f08_local_retention import retain
from core.prod_batch10.f08_malware_quarantine import MalwareQuarantineScannerService
from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

DATA = b"harmless fixture blocked by configured test hash"
NAME = "f01_tx_" + "a" * 16
DIGEST = hashlib.sha256(DATA).hexdigest()


@pytest.fixture
def state(tmp_path):
    db = Batch10SqliteDatabase(
        tmp_path / "state.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    service = MalwareQuarantineScannerService(db)
    _, scanner = service.create_scanner(
        tenant_id="owner",
        actor_id="operator",
        scanner_name="fixture",
        blocked_hashes=[DIGEST],
    )
    receipt = service.scan_stream(
        tenant_id="owner",
        actor_id="operator",
        scanner_id=scanner["id"],
        artifact_name=NAME,
        artifact=BytesIO(DATA),
        size_bytes=len(DATA),
        expected_sha256=DIGEST,
        expected_policy_version=scanner["version"],
        idempotency_key="fixture",
    )
    assert receipt["verdict"] == "quarantined"
    source = tmp_path / "source"
    dest = tmp_path / "retention"
    source.mkdir(mode=0o700)
    dest.mkdir(mode=0o700)
    file = source / (NAME + ".bin")
    file.write_bytes(DATA)
    file.chmod(0o600)
    return (
        db,
        service,
        scanner,
        dict(
            tenant="owner",
            record_id=receipt["record_id"],
            source_dir=source,
            quarantine_dir=dest,
        ),
        file,
    )


def test_local_retention_cli_and_retry_after_outbox_failure(state):
    db, _, _, args, source = state
    dest = args["quarantine_dir"] / (args["record_id"] + ".held")
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER fail_retention_event BEFORE INSERT ON svd_b10_cloudevents_outbox
                     BEGIN SELECT RAISE(ABORT,'fixture failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="fixture failure"):
        retain(db, **args)
    assert dest.read_bytes() == DATA and source.read_bytes() == DATA
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute("SELECT state FROM svd_b10_f08_retained_objects").fetchone()[0]
            == "pending"
        )
        conn.execute("DROP TRIGGER fail_retention_event")
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    cmd = [
        sys.executable,
        "-m",
        "core.prod_batch10.f08_local_retention",
        "--database",
        str(db.db_path),
        "--tenant",
        args["tenant"],
        "--record",
        args["record_id"],
        "--source-dir",
        str(args["source_dir"]),
        "--quarantine-dir",
        str(args["quarantine_dir"]),
    ]
    first = json.loads(
        subprocess.run(cmd, env=env, capture_output=True, text=True, check=True).stdout
    )
    second = json.loads(
        subprocess.run(cmd, env=env, capture_output=True, text=True, check=True).stdout
    )
    assert (
        first
        == second
        == {
            "record_id": args["record_id"],
            "state": "stored",
            "retained_bytes": len(DATA),
            "release_status": "held",
        }
    )
    assert dest.stat().st_mode & 0o077 == 0
    assert source.read_bytes() == DATA and dest.read_bytes() == DATA
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_f08_retained_objects WHERE state='stored'"
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_cloudevents_outbox WHERE subject=?",
                ("retention/" + args["record_id"],),
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation='scan_artifact'"
            ).fetchone()[0]
            == 1
        )
    dest.write_bytes(b"x" * len(DATA))
    with pytest.raises(DomainValidationError, match="does not match"):
        retain(db, **args)


def test_bad_source_destination_and_foreign_rejected(state, tmp_path):
    db, service, scanner, args, source = state
    with pytest.raises(ResourceNotFoundError):
        retain(db, **(args | {"tenant": "foreign"}))
    with pytest.raises(DomainValidationError, match="separate"):
        retain(db, **(args | {"quarantine_dir": args["source_dir"]}))
    source.write_bytes(b"x" * len(DATA))
    with pytest.raises(DomainValidationError, match="does not match"):
        retain(db, **args)
    assert list(args["quarantine_dir"].iterdir()) == []
    source.write_bytes(DATA)
    source.chmod(0o644)
    with pytest.raises(DomainValidationError, match="private regular"):
        retain(db, **args)
    source.chmod(0o600)
    alias = source.parent / "alias"
    os.link(source, alias)
    with pytest.raises(DomainValidationError, match="private regular"):
        retain(db, **args)
    alias.unlink()
    alias.symlink_to(source)
    source.rename(tmp_path / "actual")
    source.symlink_to(tmp_path / "actual")
    with pytest.raises(OSError):
        retain(db, **args)
    source.unlink()
    (tmp_path / "actual").rename(source)
    foreign = args["quarantine_dir"] / (args["record_id"] + ".held")
    foreign.write_bytes(b"unrelated")
    with pytest.raises(FileExistsError):
        retain(db, **args)
    assert foreign.read_bytes() == b"unrelated"
    foreign.unlink()
    row = service.scan_artifact(
        tenant_id="owner",
        actor_id="operator",
        scanner_id=scanner["id"],
        artifact_name=NAME,
        artifact_bytes=DATA,
    )
    with pytest.raises(DomainValidationError, match="verified transfer"):
        retain(db, **(args | {"record_id": row["record_id"]}))
    clean = service.scan_stream(
        tenant_id="owner",
        actor_id="operator",
        scanner_id=scanner["id"],
        artifact_name=NAME,
        artifact=BytesIO(b"clean fixture"),
        size_bytes=13,
        expected_sha256=hashlib.sha256(b"clean fixture").hexdigest(),
        expected_policy_version=scanner["version"],
        idempotency_key="clean",
    )
    with pytest.raises(DomainValidationError, match="quarantined verdict"):
        retain(db, **(args | {"record_id": clean["record_id"]}))
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_f08_retained_objects"
            ).fetchone()[0]
            == 0
        )
