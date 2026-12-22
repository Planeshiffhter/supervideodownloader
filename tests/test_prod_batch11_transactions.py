"""Batch 11 metering and outbox writes must honor the caller's transaction."""

from contextlib import closing

import pytest

from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
)


def test_batch11_caller_owns_commit_and_rollback(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "batch11.db")
    repo = Batch11SharedRepository(db, signing_secret="s" * 32)
    key = dict(tenant_id="tenant", scope="fixture", idempotency_key="once", payload={})

    def write(connection):
        repo.save_idempotency(
            **key, response={"accepted": True}, status_code=201, connection=connection
        )
        repo.record_usage(
            tenant_id="tenant",
            actor_id="worker",
            feature_code="fixture",
            operation="test",
            units=1,
            connection=connection,
        )
        repo.emit_cloudevent(
            tenant_id="tenant",
            event_type="com.example.fixture",
            source="/fixture",
            subject="test",
            data={},
            connection=connection,
        )
        assert repo.check_idempotency(**key, connection=connection) is not None

    with pytest.raises(RuntimeError, match="rollback fixture"):
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            write(conn)
            assert repo.check_idempotency(**key) is None
            raise RuntimeError("rollback fixture")

    usage_sql = "SELECT count(*) FROM svd_b11_usage_ledger"
    event_sql = "SELECT count(*) FROM svd_b11_cloudevents_outbox"
    assert repo.check_idempotency(**key) is None
    with closing(db.connect()) as conn, conn:
        assert [conn.execute(sql).fetchone()[0] for sql in (usage_sql, event_sql)] == [
            0,
            0,
        ]
        conn.execute("BEGIN IMMEDIATE")
        write(conn)
    assert repo.check_idempotency(**key).response == {"accepted": True}
    with closing(db.connect()) as conn:
        assert [conn.execute(sql).fetchone()[0] for sql in (usage_sql, event_sql)] == [
            1,
            1,
        ]
