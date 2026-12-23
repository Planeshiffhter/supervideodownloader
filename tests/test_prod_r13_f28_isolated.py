"""Isolated 1-feature-per-PR regression tests for R13-F28."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f28_r42_lightrag_graph import LightRagGraphService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f28_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f28.db", signing_secret="s" * 32)
    svc = LightRagGraphService(db)
    assert svc is not None
    assert svc.list_entities("tenant-alpha") == []
    assert svc.list_entities("tenant-beta") == []


def test_entity_create_is_atomic(tmp_path, monkeypatch):
    import pytest

    db = Batch14SqliteDatabase(tmp_path / "graph.db", signing_secret="s" * 32)
    svc = LightRagGraphService(db)
    args = dict(
        tenant_id="a",
        actor_id="admin",
        entity_key="one",
        entity_type="note",
        idempotency_key="one",
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.create_entity(**args)
    assert svc.list_entities("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.create_entity(**args)
    assert svc.create_entity(**args) == result


def test_graph_rejects_invalid_weight_and_hops(tmp_path):
    import pytest
    from core.prod_batch14.repositories import DomainValidationError

    svc = LightRagGraphService(
        Batch14SqliteDatabase(tmp_path / "limits.db", signing_secret="s" * 32)
    )
    actor = dict(tenant_id="a", actor_id="admin")
    _, a = svc.create_entity(**actor, entity_key="a", entity_type="note")
    _, b = svc.create_entity(**actor, entity_key="b", entity_type="note")
    with pytest.raises(DomainValidationError):
        svc.link_entities(
            **actor,
            source_entity_id=a["entity_id"],
            target_entity_id=b["entity_id"],
            relation_type="links",
            weight=float("inf"),
        )
    with pytest.raises(DomainValidationError):
        svc.query_multi_hop(tenant_id="a", seed_entity_id=a["entity_id"], max_hops=True)


def test_graph_cycle_replay_and_tenant_scope(tmp_path):
    import pytest
    from core.prod_batch14.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    svc = LightRagGraphService(
        Batch14SqliteDatabase(tmp_path / "walk.db", signing_secret="s" * 32)
    )
    actor = dict(tenant_id="a", actor_id="admin")
    ids = [
        svc.create_entity(**actor, entity_key=name, entity_type="note")[1]["entity_id"]
        for name in ("a", "b", "c")
    ]
    a, b, c = ids

    def link(x, y):
        return svc.link_entities(
            **actor,
            source_entity_id=x,
            target_entity_id=y,
            relation_type="parent",
            is_hierarchical=True,
        )

    receipt = link(a, b)
    assert link(a, b) == receipt
    link(b, c)
    with pytest.raises(DomainValidationError):
        link(c, a)
    assert [
        node["entity_id"]
        for node in svc.query_multi_hop(tenant_id="a", seed_entity_id=a)["nodes"]
    ] == ids
    assert (
        len(svc.query_multi_hop(tenant_id="a", seed_entity_id=a, max_hops=1)["nodes"])
        == 2
    )
    with pytest.raises(ResourceNotFoundError):
        svc.query_multi_hop(tenant_id="b", seed_entity_id=a)
    foreign = svc.create_entity(
        tenant_id="b", actor_id="admin", entity_key="foreign", entity_type="note"
    )[1]["entity_id"]
    with pytest.raises(ResourceNotFoundError):
        link(a, foreign)


def test_graph_walk_bounds_nodes(tmp_path):
    db = Batch14SqliteDatabase(
        tmp_path / "bounded.db", signing_secret="s" * 32, rate_limit_capacity=1000
    )
    svc = LightRagGraphService(db)
    actor = dict(tenant_id="a", actor_id="admin")
    seed = svc.create_entity(**actor, entity_key="seed", entity_type="note")[1][
        "entity_id"
    ]
    for i in range(130):
        node = svc.create_entity(**actor, entity_key=f"n{i}", entity_type="note")[1][
            "entity_id"
        ]
        svc.link_entities(
            **actor,
            source_entity_id=seed,
            target_entity_id=node,
            relation_type="related",
        )
    result = svc.query_multi_hop(tenant_id="a", seed_entity_id=seed)
    assert len(result["nodes"]) == 128 and result["truncated"]
