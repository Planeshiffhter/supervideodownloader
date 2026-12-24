"""Foundation Batch 12 transactional helpers and local backup identity schema."""

from contextlib import closing
import sqlite3

import pytest

from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
)
from core.prod_platform.migrations import apply_all_migrations


def test_batch12_shared_helpers_join_caller_transaction(tmp_path):
    db = Batch12SqliteDatabase(tmp_path / "b12.db")
    repo = Batch12SharedRepository(db, signing_secret="s" * 32)
    key = dict(tenant_id="tenant", scope="fixture", idempotency_key="once", payload={})

    def write(conn):
        repo.save_idempotency(
            **key, response={"ok": True}, status_code=201, connection=conn
        )
        repo.record_usage(
            tenant_id="tenant",
            actor_id="operator",
            feature_code="fixture",
            operation="test",
            units=1,
            connection=conn,
        )
        repo.emit_cloudevent(
            tenant_id="tenant",
            event_type="com.example.fixture",
            source="/fixture",
            subject="test",
            data={},
            connection=conn,
        )
        assert repo.check_idempotency(**key, connection=conn).response == {"ok": True}

    with pytest.raises(RuntimeError, match="fixture rollback"):
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            write(conn)
            assert repo.check_idempotency(**key) is None
            raise RuntimeError("fixture rollback")
    assert repo.check_idempotency(**key) is None
    assert repo.list_usage(tenant_id="tenant") == []
    assert repo.list_cloudevents(tenant_id="tenant") == []
    with closing(db.connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        write(conn)
    assert repo.check_idempotency(**key).response == {"ok": True}
    assert len(repo.list_usage(tenant_id="tenant")) == 1
    assert len(repo.list_cloudevents(tenant_id="tenant")) == 1


def test_local_backup_receipts_are_additive_and_tenant_bound(tmp_path):
    path = tmp_path / "upgrade.db"
    apply_all_migrations(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE IF EXISTS svd_b12_f17_local_objects")
        conn.execute("""INSERT INTO supervideodownloader_storage_partition_catalog_f17
            (id,tenant_id,actor_id,table_name,shard_count,range_granularity,retention_days,backup_endpoint,status,version,audit_checksum,created_at,updated_at)
            VALUES('catalog','tenant','actor','fixture',8,'daily',30,'https://example.com','active',1,'fixture','fixture','fixture')""")
        conn.execute("""INSERT INTO svd_b12_f17_backup_snapshots
            (id,catalog_id,tenant_id,partition_key,shard_index,size_bytes,payload_sha256,snapshot_hmac,restore_verified,created_at)
            VALUES('snapshot','catalog','tenant','fixture',0,3,'fixture','fixture',0,'fixture')""")
    for _ in range(2):
        assert apply_all_migrations(path)["migration_count"] == 17
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        assert conn.execute(
            "SELECT id FROM svd_b12_f17_backup_snapshots"
        ).fetchall() == [("snapshot",)]
        assert conn.execute("SELECT * FROM svd_b12_f17_local_objects").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO svd_b12_f17_local_objects(snapshot_id,tenant_id,object_directory_id,storage_state) VALUES('snapshot','other','fixture','pending')"
            )
        conn.execute(
            "INSERT INTO svd_b12_f17_local_objects(snapshot_id,tenant_id,object_directory_id,storage_state) VALUES('snapshot','tenant','fixture','pending')"
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM svd_b12_f17_backup_snapshots WHERE id='snapshot'")
