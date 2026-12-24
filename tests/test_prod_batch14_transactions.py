"""Shared transaction rollback checks for Batch 14."""

from contextlib import closing
import pytest

from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_batch14_caller_rollback_covers_receipt_usage_and_outbox(tmp_path):
    db = Batch14SqliteDatabase(tmp_path / "fixture.db", signing_secret="s" * 32)

    def persist(conn):
        db.save_idempotency(
            tenant_id="a",
            feature_code="R13-F26",
            idempotency_key="fixture",
            request_payload={"a": 1},
            status_code=201,
            response_payload={"ok": True},
            connection=conn,
        )
        db.append_usage_ledger(
            tenant_id="a",
            actor_id="admin",
            feature_code="R13-F26",
            operation="fixture",
            resource_id="fixture",
            connection=conn,
        )
        db.emit_cloudevent(
            tenant_id="a",
            actor_id="admin",
            feature_code="R13-F26",
            event_type="fixture",
            subject="fixture",
            data={"ok": True},
            connection=conn,
        )

    def counts():
        with closing(db.connect()) as conn:
            return [
                conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in (
                    "svd_batch14_idempotency",
                    "svd_batch14_usage_ledger",
                    "svd_batch14_cloudevents",
                )
            ]

    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            persist(conn)
            raise RuntimeError("rollback fixture")
    assert counts() == [0, 0, 0]
    with db.transaction() as conn:
        persist(conn)
    assert counts() == [1, 1, 1]
