"""Offline local preference queue and alert draft regressions."""

import pytest

from core.prod_batch15.f34_offline_pwa_push import OfflinePwaPushService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

OPS = [{"op": "set_density", "value": "compact"}]


@pytest.fixture
def state(tmp_path):
    db = Batch15SqliteDatabase(tmp_path / "pwa.db", signing_secret="s" * 32)
    return db, OfflinePwaPushService(db)


def register(svc, **kwargs):
    return svc.register_device(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "device_id": "fixture",
                "push_endpoint_url": "https://example.invalid/push",
                "idempotency_key": "register",
            }
            | kwargs
        )
    )


def sync(svc, doc, **kwargs):
    return svc.sync_mutations(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "cursor_id": doc["cursor_id"],
                "client_seq": 0,
                "operations": OPS,
                "expected_version": 1,
            }
            | kwargs
        )
    )


def test_registration_atomic_and_private_endpoint(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        register(svc)
    assert svc.list_cursors("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, doc = register(svc)
    assert doc["push_endpoint_url"] is None and not doc["push_subscription_verified"]
    assert register(svc)[1] == doc


def test_actor_bound_and_deleted_replay(state):
    _, svc = state
    _, doc = register(svc)
    with pytest.raises(DomainValidationError):
        register(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        sync(svc, doc, actor_id="bob")
    svc.delete_cursor(
        tenant_id="a", actor_id="alice", cursor_id=doc["cursor_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        register(svc)


@pytest.mark.parametrize(
    "data",
    [
        {"client_seq": 9},
        {"client_seq": True},
        {"operations": []},
        {"operations": [{"op": "unknown", "value": "x"}]},
        {"operations": [{"op": "set_density", "value": "invalid"}]},
    ],
)
def test_invalid_sync(state, data):
    _, svc = state
    _, doc = register(svc)
    with pytest.raises(DomainValidationError):
        sync(svc, doc, **data)


def test_sync_rolls_back(state, monkeypatch):
    db, svc = state
    _, doc = register(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        sync(svc, doc)
    assert svc.get_cursor("a", doc["cursor_id"]) == doc


def test_local_alert_not_dispatched(state):
    _, svc = state
    _, doc = register(svc)
    alert = svc.dispatch_push_alert(
        tenant_id="a",
        actor_id="alice",
        cursor_id=doc["cursor_id"],
        title="Fixture",
        body="Local draft",
    )
    assert alert["status"] == "local_draft" and not alert["push_delivered"]
    with pytest.raises(ResourceNotFoundError):
        svc.dispatch_push_alert(
            tenant_id="a",
            actor_id="bob",
            cursor_id=doc["cursor_id"],
            title="Fixture",
            body="Local draft",
        )


def test_contiguous_replay_and_superseded_receipt(state):
    _, svc = state
    _, doc = register(svc)
    first = sync(svc, doc, idempotency_key="batch")
    assert first["last_seq"] == 1 and first["preferences"]["density"] == "compact"
    assert sync(svc, doc, idempotency_key="batch") == first
    second = sync(
        svc,
        doc,
        client_seq=1,
        expected_version=2,
        operations=[{"op": "set_sort", "value": "name"}],
        idempotency_key="next",
    )
    assert second["last_seq"] == 2 and second["preferences"] == {
        "density": "compact",
        "sort": "name",
    }
    from core.prod_batch15.repositories import OptimisticLockError

    with pytest.raises(OptimisticLockError):
        sync(svc, doc, idempotency_key="batch")


def test_alert_receipt_and_no_endpoint_storage(state):
    db, svc = state
    _, doc = register(svc)
    args = {
        "tenant_id": "a",
        "actor_id": "alice",
        "cursor_id": doc["cursor_id"],
        "title": "Fixture",
        "body": "Local draft",
        "idempotency_key": "draft",
    }
    first = svc.dispatch_push_alert(**args)
    assert svc.dispatch_push_alert(**args) == first
    with db.use_connection() as conn:
        assert (
            conn.execute(
                "SELECT push_endpoint_url FROM supervideodownloader_mobile_sync_cursors_f34"
            ).fetchone()[0]
            == ""
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM supervideodownloader_pwa_push_alerts_f34"
            ).fetchone()[0]
            == 1
        )


def test_legacy_cursor_is_not_synced_or_externally_reachable(state):
    db, svc = state
    _, doc = register(svc)
    with db.use_connection() as conn:
        conn.execute("DELETE FROM svd_b15_f34_local_preferences")
        conn.execute(
            "UPDATE supervideodownloader_mobile_sync_cursors_f34 SET push_endpoint_url='https://example.invalid/legacy',status='synced'"
        )
    legacy = svc.get_cursor("a", doc["cursor_id"])
    assert (
        legacy["status"] == "legacy_unverified" and legacy["push_endpoint_url"] is None
    )
    with pytest.raises(DomainValidationError):
        sync(svc, doc)


def test_alert_and_delete_rollback(state, monkeypatch):
    db, svc = state
    _, doc = register(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.dispatch_push_alert(
            tenant_id="a",
            actor_id="alice",
            cursor_id=doc["cursor_id"],
            title="Fixture",
            body="Local draft",
        )
    with pytest.raises(RuntimeError):
        svc.delete_cursor(
            tenant_id="a",
            actor_id="alice",
            cursor_id=doc["cursor_id"],
            expected_version=1,
        )
    assert svc.get_cursor("a", doc["cursor_id"]) == doc
