import pytest
from core.prod_batch3.repositories import Batch3SqliteDatabase


def test_rollback_usage_and_receipt(tmp_path):
    db = Batch3SqliteDatabase(
        tmp_path / "batch3.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    try:
        with pytest.raises(RuntimeError):
            with db.transaction():
                db.append_usage_ledger(
                    tenant_id="a",
                    actor_id="owner",
                    feature_id="fixture",
                    resource_id="local",
                    units_consumed=1,
                )
                db.save_idempotency(
                    tenant_id="a",
                    feature_id="fixture",
                    idempotency_key="one",
                    request_payload={"a": 1},
                    response_status=201,
                    response_body={"ok": True},
                )
                raise RuntimeError("fixture failure")
        assert (
            db.conn.execute("SELECT COUNT(*) FROM svd_b3_usage_ledger").fetchone()[0]
            == 0
        )
        assert (
            db.check_idempotency(
                tenant_id="a",
                feature_id="fixture",
                idempotency_key="one",
                request_payload={"a": 1},
            )
            is None
        )
        with db.transaction():
            db.append_usage_ledger(
                tenant_id="a",
                actor_id="owner",
                feature_id="fixture",
                resource_id="local",
                units_consumed=1,
            )
        assert (
            db.conn.execute("SELECT COUNT(*) FROM svd_b3_usage_ledger").fetchone()[0]
            == 1
        )
    finally:
        db.close()
