import pytest

from core.prod_batch2.repositories import Batch2SqliteDatabase


def test_batch2_ledger_outbox_replay_transaction(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "batch2.sqlite", signing_secret="fixture", encryption_key="fixture"
    )
    try:

        def writes():
            db.append_usage_ledger(
                tenant_id="tenant",
                feature_id="test",
                resource_id="resource",
                actor_id="actor",
                units_consumed=0,
            )
            db.emit_cloudevent(
                tenant_id="tenant",
                event_type="fixture",
                subject="resource",
                data={"fixture": True},
            )
            db.save_idempotency(
                tenant_id="tenant",
                feature_id="test",
                idempotency_key="fixture",
                request_payload={"x": 1},
                response_status=201,
                response_body={"ok": True},
            )

        with pytest.raises(RuntimeError):
            with db.transaction():
                writes()
                raise RuntimeError("rollback")
        assert (
            db.sum_usage_ledger(tenant_id="tenant", feature_id="test")["entries"] == 0
        )
        assert not db.list_cloudevents(tenant_id="tenant")
        assert (
            db.check_idempotency(
                tenant_id="tenant",
                feature_id="test",
                idempotency_key="fixture",
                request_payload={"x": 1},
            )
            is None
        )
        with db.transaction():
            writes()
        assert (
            db.sum_usage_ledger(tenant_id="tenant", feature_id="test")["entries"] == 1
        )
        assert len(db.list_cloudevents(tenant_id="tenant")) == 1
        assert db.check_idempotency(
            tenant_id="tenant",
            feature_id="test",
            idempotency_key="fixture",
            request_payload={"x": 1},
        ).body == {"ok": True}
    finally:
        db.close()
