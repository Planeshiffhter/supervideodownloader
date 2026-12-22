"""Real private local object copy, restart, restore and integrity checks."""

import base64
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

from core.prod_batch12.f17_local_backup import restore_local, store_local
from core.prod_batch12.f17_storage_partitioning_backup import (
    StoragePartitionBackupService,
)
from core.prod_batch12.repositories import (
    Batch12SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

SECRET = "s" * 32
DATA = b"authorized tenant partition fixture"


def fixture(tmp_path):
    db = Batch12SqliteDatabase(tmp_path / "backup.db")
    svc = StoragePartitionBackupService(db, signing_secret=SECRET)
    cat = svc.create_catalog(
        "tenant",
        "operator",
        table_name="fixture",
        backup_endpoint="https://example.com/unused",
    )
    snap = svc.create_backup_snapshot(
        "tenant",
        "operator",
        cat["id"],
        partition_key="fixture",
        payload_bytes_b64=base64.b64encode(DATA).decode(),
    )
    source_dir = tmp_path / "source"
    source_dir.mkdir(mode=0o700)
    source = source_dir / "dump.bin"
    source.write_bytes(DATA)
    source.chmod(0o600)
    objects = tmp_path / "objects"
    objects.mkdir(mode=0o700)
    restored = tmp_path / "restore"
    restored.mkdir(mode=0o700)
    return db, svc, cat, snap, source, objects, restored


def test_local_backup_and_restore_cli_preserve_real_bytes(tmp_path):
    db, svc, cat, snap, source, objects, restored = fixture(tmp_path)

    def invoke(action, location, tenant="tenant", check=True):
        args = [
            sys.executable,
            "-m",
            "core.prod_batch12.f17_local_backup",
            action,
            "--database",
            str(db.db_path),
            "--tenant",
            tenant,
            "--snapshot",
            snap["id"],
            "--object-dir",
            str(objects),
            "--source" if action == "store" else "--restore-dir",
            str(location),
        ]
        return subprocess.run(
            args,
            env=dict(
                os.environ, SVD_SIGNING_SECRET=SECRET, SVD_ENCRYPTION_KEY="e" * 32
            ),
            capture_output=True,
            text=True,
            check=check,
        )

    assert invoke("drill", restored, check=False).returncode == 1
    assert json.loads(invoke("store", source).stdout)["stored"]
    name = snap["id"] + ".bin"
    object_file = objects / name
    inode = object_file.stat().st_ino
    assert object_file.read_bytes() == DATA
    assert json.loads(invoke("store", source).stdout)["stored"]
    assert object_file.stat().st_ino == inode
    assert invoke("drill", restored, tenant="other", check=False).returncode == 1
    assert json.loads(invoke("drill", restored).stdout)["local_restore_verified"]
    restore_file = restored / name
    restored_inode = restore_file.stat().st_ino
    assert restore_file.read_bytes() == DATA and restored_inode != inode
    assert json.loads(invoke("drill", restored).stdout)["local_restore_verified"]
    assert restore_file.stat().st_ino == restored_inode
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT storage_state,restore_state FROM svd_b12_f17_local_objects"
        ).fetchone()
        assert tuple(row) == ("stored", "verified")
        events = conn.execute(
            "SELECT data_json FROM svd_b12_cloudevents_outbox WHERE subject=?",
            (snap["id"],),
        ).fetchall()
        actions = [json.loads(x[0])["action"] for x in events]
        assert (
            actions.count("local_backup_stored") == 1
            and actions.count("local_restore_verified") == 1
        )
    with pytest.raises(DomainValidationError, match="retention workflow"):
        svc.delete_catalog("tenant", "operator", cat["id"], expected_version=1)
    object_file.write_bytes(b"x" * len(DATA))
    assert invoke("drill", restored, check=False).returncode == 1
    assert restore_file.read_bytes() == DATA and source.read_bytes() == DATA


def test_pending_copy_recovery_and_conflicting_destinations(tmp_path):
    db, svc, cat, snap, source, objects, restored = fixture(tmp_path)
    args = dict(
        signing_secret=SECRET,
        tenant="tenant",
        snapshot_id=snap["id"],
        source=source,
        object_dir=objects,
    )
    with pytest.raises(ResourceNotFoundError):
        store_local(db, **(args | {"tenant": "other"}))
    preexisting = objects / (snap["id"] + ".bin")
    preexisting.write_bytes(DATA)
    preexisting.chmod(0o600)
    with pytest.raises(DomainValidationError, match="Unclaimed object"):
        store_local(db, **args)
    preexisting.unlink()
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER fail_receipt BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        store_local(db, **args)
    assert preexisting.read_bytes() == DATA
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute(
                "SELECT storage_state FROM svd_b12_f17_local_objects"
            ).fetchone()[0]
            == "pending"
        )
        conn.execute("DROP TRIGGER fail_receipt")
    with pytest.raises(DomainValidationError, match="retention workflow"):
        svc.delete_catalog("tenant", "operator", cat["id"], expected_version=1)
    assert store_local(db, **args)["stored"]
    with pytest.raises(DomainValidationError, match="independent"):
        restore_local(
            db,
            signing_secret=SECRET,
            tenant="tenant",
            snapshot_id=snap["id"],
            object_dir=objects,
            restore_dir=objects,
        )
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    with pytest.raises(DomainValidationError, match="another object directory"):
        store_local(db, **(args | {"object_dir": other}))
