"""Batch 10 outbox and usage writes participate in caller-owned transactions."""

from contextlib import closing

import pytest

from core.prod_batch10.repositories import Batch10SqliteDatabase


def test_batch10_preserves_transaction_boundaries_after_reopen(tmp_path):
    database = tmp_path / "batch10.db"

    def open_database():
        return Batch10SqliteDatabase(
            database, signing_secret="s" * 32, encryption_key="e" * 32
        )

    db = open_database()

    def write(connection):
        db.record_usage(
            tenant_id="tenant",
            actor_id="worker",
            feature_id="fixture",
            resource_id="record",
            operation="test",
            connection=connection,
        )
        db.emit_cloudevent(
            tenant_id="tenant",
            actor_id="worker",
            event_type="com.example.fixture",
            source="/fixture",
            subject="record",
            data={},
            connection=connection,
        )

    usage = "SELECT count(*) FROM svd_b10_usage_ledger"
    outbox = "SELECT count(*) FROM svd_b10_cloudevents_outbox"

    def counts(connection):
        return tuple(connection.execute(sql).fetchone()[0] for sql in (usage, outbox))

    with pytest.raises(RuntimeError, match="rollback fixture"):
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            write(conn)
            assert counts(conn) == (1, 1)
            with closing(db.connect()) as observer:
                assert counts(observer) == (0, 0)
            raise RuntimeError("rollback fixture")

    db = open_database()
    with closing(db.connect()) as conn, conn:
        assert counts(conn) == (0, 0)
        conn.execute("BEGIN IMMEDIATE")
        write(conn)
    with closing(open_database().connect()) as observer:
        assert counts(observer) == (1, 1)


def test_batch10_idempotency_participates_in_transaction(tmp_path):
    db = Batch10SqliteDatabase(
        tmp_path / "receipt.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    args = dict(
        tenant_id="tenant",
        scope="fixture",
        idempotency_key="fixture",
        request_payload={"id": "fixture"},
    )
    with pytest.raises(RuntimeError):
        with closing(db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            db.save_idempotency(
                **args,
                status_code=201,
                response_payload={"id": "result"},
                connection=conn,
            )
            assert db.check_idempotency(**args, connection=conn) == (
                201,
                {"id": "result"},
            )
            assert db.check_idempotency(**args) is None
            raise RuntimeError("rollback fixture")
    assert db.check_idempotency(**args) is None
    db.save_idempotency(**args, status_code=201, response_payload={"id": "result"})
    assert db.check_idempotency(**args) == (201, {"id": "result"})
