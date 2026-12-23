"""Local topology and conflict-resolution regressions."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from core.prod_batch16.f36_geo_replication import GeoReplicationService
from core.prod_batch16.repositories import Batch16SqliteDatabase, DomainValidationError


@pytest.fixture
def svc(tmp_path):
    return GeoReplicationService(
        Batch16SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)
    )


def create(svc, **kw):
    args = dict(
        tenant_id="a",
        actor_id="owner",
        home_region="us-east-1",
        replica_regions=["eu-west-1"],
        idempotency_key="create",
    )
    return svc.create_topology(**(args | kw))[1]


def event(svc, top, **kw):
    args = dict(
        tenant_id="a",
        actor_id="owner",
        topology_id=top["topology_id"],
        source_region="us-east-1",
        entity_key="fixture",
        hlc_ts=1,
        payload={"value": 1},
    )
    return svc.replicate_event(**(args | kw))


@pytest.mark.parametrize(
    "kw",
    [
        {"replica_regions": ["us-east-1"]},
        {"replica_regions": ["https://example.invalid"]},
        {"rpo_seconds": True},
    ],
)
def test_invalid_metadata(svc, kw):
    with pytest.raises(DomainValidationError):
        create(svc, **kw)


def test_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_topologies("a") == []


def test_actor_replay(svc):
    create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="other")


def test_event_replay_and_conflict(svc):
    top = create(svc)
    first = event(svc, top)
    assert event(svc, top) == first
    with pytest.raises(DomainValidationError):
        event(svc, top, payload={"value": 2})
    with svc.db.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM supervideodownloader_replication_events_f36"
            ).fetchone()[0]
            == 1
        )


def test_home_priority(svc):
    top = create(svc, conflict_strategy="home_wins")
    event(svc, top, hlc_ts=10)
    with pytest.raises(DomainValidationError):
        event(svc, top, source_region="eu-west-1", hlc_ts=20)


def test_event_rollback(svc, monkeypatch):
    top = create(svc)

    def fail(**kw):
        raise RuntimeError("ledger failure")

    monkeypatch.setattr(svc.db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError):
        event(svc, top)
    assert svc.get_topology("a", top["topology_id"])["replication_events"] == []


def test_concurrent_replay(svc):
    top = create(svc)
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: event(svc, top), range(2)))
    assert results[0] == results[1]


def test_tie_break_and_isolation(svc):
    from core.prod_batch16.repositories import ResourceNotFoundError

    top = create(svc)
    ident = top["topology_id"]
    event(svc, top, source_region="eu-west-1")
    event(svc, top, source_region="us-east-1")
    with pytest.raises(DomainValidationError):
        event(svc, top, source_region="eu-west-1", hlc_ts=0)
    for tenant, actor in [("b", "owner"), ("a", "other")]:
        with pytest.raises(ResourceNotFoundError):
            svc.routing_review(tenant_id=tenant, actor_id=actor, topology_id=ident)
    review = svc.routing_review(tenant_id="a", actor_id="owner", topology_id=ident)
    assert review["local_events"] == 2 and not review["routing_authoritative"]
    assert all(
        "payload_json" not in row
        for row in svc.get_topology("a", ident)["replication_events"]
    )
    with pytest.raises(DomainValidationError):
        svc.delete_topology(
            tenant_id="a", actor_id="owner", topology_id=ident, expected_version=1
        )


def test_legacy_and_invalid_events(svc):
    top = create(svc)
    for kw in [
        {"hlc_ts": True},
        {"payload": {"invalid": float("nan")}},
        {"source_region": "unknown-region"},
    ]:
        with pytest.raises(DomainValidationError):
            event(svc, top, **kw)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_region_topology_f36 SET status='active'"
        )
    assert (
        svc.routing_review(
            tenant_id="a", actor_id="owner", topology_id=top["topology_id"]
        )["preferred_home_region"]
        is None
    )
    with pytest.raises(DomainValidationError):
        event(svc, top)
