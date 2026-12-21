"""Verify that storage helpers respect a caller-owned production transaction."""

from contextlib import closing

import pytest

from core.prod_batch9.repositories import Batch9SqliteDatabase


def test_batch9_helpers_do_not_commit_a_callers_transaction(tmp_path):
    db = Batch9SqliteDatabase(
        tmp_path / "batch9.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    key = {
        "tenant_id": "tenant",
        "scope": "fixture",
        "idempotency_key": "single-request",
        "request_payload": {"item": "fixture"},
    }

    def write(connection):
        db.save_idempotency(
            **key,
            response_payload={"status": "accepted"},
            status_code=201,
            connection=connection,
        )
        assert db.check_idempotency(**key, connection=connection) is not None
        db.record_usage(
            tenant_id="tenant",
            actor_id="operator",
            feature_id="fixture",
            resource_id="fixture",
            operation="test",
            connection=connection,
        )
        db.emit_cloudevent(
            event_type="com.example.fixture",
            source="/fixture",
            subject="fixture",
            tenant_id="tenant",
            actor_id="operator",
            data={},
            connection=connection,
        )

    with pytest.raises(RuntimeError, match="rollback fixture"):
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            write(conn)
            raise RuntimeError("rollback fixture")

    assert db.check_idempotency(**key) is None
    tables = ("svd_b9_usage_ledger", "svd_b9_cloudevents_outbox")
    with closing(db.connect()) as conn, conn:
        for table in tables:
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        conn.execute("BEGIN IMMEDIATE")
        write(conn)
    assert db.check_idempotency(**key) == (201, {"status": "accepted"})
    with closing(db.connect()) as conn:
        for table in tables:
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1
