"""Isolated 1-feature-per-PR regression tests for R13-F22."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f22_r11_crdt_coediting import CrdtCoEditingService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f22_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f22.db", signing_secret="s" * 32)
    svc = CrdtCoEditingService(db)
    assert svc is not None
    assert svc.list_docs("tenant-alpha") == []
    assert svc.list_docs("tenant-beta") == []


def test_lww_converges_and_actor_cannot_be_overridden(tmp_path):
    import pytest
    from core.prod_batch13.repositories import DomainValidationError

    db = Batch13SqliteDatabase(tmp_path / "collab.db", signing_secret="s" * 32)
    svc = CrdtCoEditingService(db)
    ops = [
        ("alice", {"key": "title", "clock": 2, "value": "A"}),
        ("bob", {"key": "title", "clock": 2, "value": "B"}),
        ("bob", {"key": "title", "clock": 2, "deleted": True, "value": "old"}),
    ]
    docs = []
    for i, sequence in enumerate((ops, list(reversed(ops)))):
        _, doc = svc.create_doc(
            tenant_id="tenant", actor_id="alice", room_slug=f"room-{i}", title="fixture"
        )
        for actor, op in sequence:
            _, doc = svc.merge_delta(
                tenant_id="tenant",
                actor_id=actor,
                doc_id=doc["doc_id"],
                operations=[op],
                expected_version=doc["version"],
            )
        docs.append(doc)
    assert (
        docs[0]["state"] == docs[1]["state"]
        and docs[0]["state_sha256"] == docs[1]["state_sha256"]
    )
    assert docs[0]["state"]["title"] == {
        "clock": 2,
        "actor": "bob",
        "deleted": True,
        "value": None,
    }
    doc = docs[0]
    args = dict(
        tenant_id="tenant",
        actor_id="alice",
        doc_id=doc["doc_id"],
        expected_version=doc["version"],
    )
    _, replay = svc.merge_delta(**args, operations=[ops[0][1]])
    assert replay["version"] == doc["version"]
    for op in (
        {"key": "title", "clock": 3, "value": "x", "actor": "bob"},
        {"key": "title", "clock": True, "value": "x"},
        {"key": "title", "clock": 3, "deleted": "false"},
        {"key": "title", "clock": 3, "value": float("nan")},
    ):
        with pytest.raises(DomainValidationError):
            svc.merge_delta(**args, operations=[op])


def test_atomic_document_and_delta_replay_and_presence_capacity(tmp_path):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor
    import pytest
    from core.prod_batch13.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    db = Batch13SqliteDatabase(tmp_path / "atomic.db", signing_secret="s" * 32)
    svc = CrdtCoEditingService(db)
    create = dict(
        tenant_id="tenant",
        actor_id="alice",
        room_slug="room",
        title="fixture",
        max_concurrent_editors=1,
        idempotency_key="create",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER fail_doc_event BEFORE INSERT ON svd_batch13_cloudevents
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_doc(**create)
    assert svc.list_docs("tenant") == []
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER fail_doc_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        one, two = list(pool.map(lambda _: svc.create_doc(**create), range(2)))
    assert one == two
    doc = one[1]
    merge = dict(
        tenant_id="tenant",
        actor_id="alice",
        doc_id=doc["doc_id"],
        operations=[{"key": "title", "clock": 1, "value": "fixture"}],
        expected_version=1,
        idempotency_key="delta",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER fail_doc_event BEFORE INSERT ON svd_batch13_cloudevents
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.merge_delta(**merge)
    assert svc.get_doc("tenant", doc["doc_id"]) == doc
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER fail_doc_event")
    updated = svc.merge_delta(**merge)
    assert svc.merge_delta(**merge) == updated
    assert updated[1]["version"] == 2

    def beat(actor):
        try:
            return svc.heartbeat_presence(
                tenant_id="tenant",
                actor_id=actor,
                doc_id=doc["doc_id"],
                cursor={"offset": 2},
                lamport_clock=2,
            )
        except DomainValidationError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(beat, ("alice", "bob")))
    assert sum(x is not None for x in outcomes) == 1
    owner = next(x for x in outcomes if x)
    stale = svc.heartbeat_presence(
        tenant_id="tenant",
        actor_id=owner["actor_id"],
        doc_id=doc["doc_id"],
        cursor={"offset": 1},
        lamport_clock=1,
    )
    assert stale["cursor"] == {"offset": 2}
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "UPDATE supervideodownloader_collab_presence_f22 SET last_seen_at='2000-01-01T00:00:00Z'"
        )
    assert svc.get_doc("tenant", doc["doc_id"])["active_editors"] == []
    assert beat("charlie") is not None
    with pytest.raises(ResourceNotFoundError):
        svc.get_doc("foreign", doc["doc_id"])
    svc.delete_doc(
        tenant_id="tenant", actor_id="alice", doc_id=doc["doc_id"], expected_version=2
    )
    with pytest.raises(ResourceNotFoundError):
        svc.create_doc(**create)
