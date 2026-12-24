"""Shared Batch 1 write transactions and additive schema upgrade."""

import sqlite3
from contextlib import closing

import pytest

from core.prod_batch1.repositories import Batch1SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


def test_batch1_repo_transaction_rolls_back_and_isolated_reads(tmp_path):
    path = tmp_path / "batch1.db"
    with closing(Batch1SqliteDatabase(path, signing_secret="s" * 32)) as db:
        key = dict(
            tenant_id="tenant",
            feature_id="fixture",
            idempotency_key="once",
            request_payload={},
        )

        def writes():
            db.append_usage_ledger(
                tenant_id="tenant",
                feature_id="fixture",
                resource_id="run",
                actor_id="worker",
            )
            db.emit_cloudevent(
                tenant_id="tenant", event_type="fixture", subject="run", data={}
            )
            db.save_idempotency(**key, response_status=201, response_body={"ok": True})
            assert db.check_idempotency(**key).body == {"ok": True}

        with pytest.raises(RuntimeError, match="fixture rollback"):
            with db.transaction():
                writes()
                with closing(sqlite3.connect(path)) as observer:
                    assert (
                        observer.execute(
                            "SELECT count(*) FROM svd_b1_usage_ledger"
                        ).fetchone()[0]
                        == 0
                    )
                raise RuntimeError("fixture rollback")
        assert db.check_idempotency(**key) is None
        assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 0
        assert db.list_cloudevents(tenant_id="tenant") == []
        with db.transaction():
            writes()
        assert db.check_idempotency(**key).body == {"ok": True}
        assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 1
        assert len(db.list_cloudevents(tenant_id="tenant")) == 1
        # Existing unscoped callers retain their commit behavior.
        db.append_usage_ledger(
            tenant_id="tenant", feature_id="old", resource_id="run", actor_id="worker"
        )
        with closing(sqlite3.connect(path)) as observer:
            assert (
                observer.execute("SELECT count(*) FROM svd_b1_usage_ledger").fetchone()[
                    0
                ]
                == 2
            )


def test_multipart_size_upgrade_preserves_legacy_rows(tmp_path):
    path = tmp_path / "upgrade.db"
    apply_all_migrations(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        # Recreate the pre-upgrade schema shape without mutating the catalog.
        conn.execute("DROP TABLE IF EXISTS svd_b1_multipart_sizes")
        conn.execute("""INSERT INTO svd_b1_s3_multiparts
           (upload_id,tenant_id,provider,bucket,object_key,chunk_size_bytes,total_parts,
            completed_parts_json,status,created_at,updated_at)
           VALUES ('legacy','tenant','s3','fixture','asset',5242880,2,'{}','in_progress','fixture','fixture')""")
    for _ in range(2):
        assert apply_all_migrations(path)["migration_count"] == 17
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        assert conn.execute(
            "SELECT upload_id FROM svd_b1_s3_multiparts"
        ).fetchall() == [("legacy",)]
        assert conn.execute("SELECT * FROM svd_b1_multipart_sizes").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO svd_b1_multipart_sizes VALUES ('other','legacy',123)"
            )
        conn.execute(
            "INSERT INTO svd_b1_multipart_sizes VALUES ('tenant','legacy',123)"
        )
        assert (
            conn.execute("SELECT total_bytes FROM svd_b1_multipart_sizes").fetchone()[0]
            == 123
        )
