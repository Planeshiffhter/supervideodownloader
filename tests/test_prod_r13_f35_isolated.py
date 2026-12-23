"""F35 deliberate local read-only review regressions."""

import pytest

from core.prod_batch15.f35_autonomous_agent_v2 import AutonomousDomainAgentV2Service
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)
from core.prod_platform.migrations import apply_all_migrations


@pytest.fixture
def state(tmp_path):
    p = tmp_path / "review.db"
    apply_all_migrations(p)
    db = Batch15SqliteDatabase(p, signing_secret="s" * 32)
    return db, AutonomousDomainAgentV2Service(db)


def start(svc, **kwargs):
    return svc.start_run(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "goal": "Review local transfer queue",
                "plan": ["f01_status_summary", "f02_status_summary"],
                "max_steps": 2,
                "max_cost_usd": 1.0,
                "idempotency_key": "start",
            }
            | kwargs
        )
    )


def test_start_atomic_replay(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        start(svc)
    assert svc.list_runs("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, doc = start(svc)
    assert start(svc)[1] == doc


def test_review_not_autonomous(state):
    _, svc = state
    _, doc = start(svc)
    assert doc["status"] == "review_pending" and not doc["autonomous_execution_enabled"]
    with pytest.raises(DomainValidationError):
        svc.complete_run(
            tenant_id="a", actor_id="alice", run_id=doc["run_id"], expected_version=1
        )
    with pytest.raises(DomainValidationError):
        svc.record_step(
            tenant_id="a",
            actor_id="alice",
            run_id=doc["run_id"],
            expected_version=1,
            action_name="f01_status_summary",
            observation="caller said done",
            step_cost_usd=0,
        )


def test_actor_bound_and_deleted_replay(state):
    _, svc = state
    _, doc = start(svc)
    with pytest.raises(DomainValidationError):
        start(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_run(
            tenant_id="a", actor_id="bob", run_id=doc["run_id"], expected_version=1
        )
    svc.delete_run(
        tenant_id="a", actor_id="alice", run_id=doc["run_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        start(svc)


@pytest.mark.parametrize(
    "data",
    [
        {"plan": ["unsupported_hook"]},
        {"max_steps": 1},
        {"goal": "x" * 2049},
        {"max_cost_usd": 0.0000001},
    ],
)
def test_bounded_inputs(state, data):
    _, svc = state
    with pytest.raises(DomainValidationError):
        start(svc, **data)


def seed(db):
    with db.use_connection() as conn:
        for ident, tenant, status in [
            ("one", "a", "queued"),
            ("two", "a", "failed"),
            ("foreign", "b", "completed"),
            ("odd", "a", "unrecognized-private-status"),
        ]:
            conn.execute(
                """INSERT INTO supervideodownloader_core_f01_state_f01
            (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,audit_checksum,created_at,updated_at)
            VALUES (?,?,?,'[]','[]','[]',?,'fixture','fixture','fixture')""",
                (ident, tenant, "https://example.invalid/private-fixture", status),
            )
        conn.execute("""INSERT INTO supervideodownloader_core_f02_state_f02
        (id,tenant_id,source_url,dataset_name,total_bytes,chunk_size_bytes,expected_blake2b_256,status,audit_checksum,created_at,updated_at)
        VALUES ('f2','a','https://example.invalid/private-fixture','fixture',1,1,'fixture','queued','fixture','fixture','fixture')""")


def test_actual_scoped_review_and_idempotent_progress(state):
    db, svc = state
    seed(db)
    _, doc = start(svc)
    args = {"tenant_id": "a", "actor_id": "alice", "run_id": doc["run_id"]}
    first = svc.review_next(**args, expected_version=1, idempotency_key="first")
    assert first["review_steps_completed"] == 1 and first["steps_executed"] == 0
    assert first["traces"][0]["observation"]["counts"] == {
        "queued": 1,
        "failed": 1,
        "other": 1,
    }
    assert svc.review_next(**args, expected_version=1, idempotency_key="first") == first
    second = svc.review_next(**args, expected_version=2, idempotency_key="second")
    assert second["traces"][1]["observation"]["counts"] == {"queued": 1}
    assert "private-fixture" not in str(
        second
    ) and "unrecognized-private-status" not in str(second)
    done = svc.complete_run(**args, expected_version=3)
    assert (
        done["status"] == "review_complete"
        and done["cost_spent_usd"] == 0
        and not done["release_authoritative"]
    )
    with pytest.raises(DomainValidationError):
        svc.review_next(**args, expected_version=4, idempotency_key="third")


def test_review_failure_rolls_back_and_cancel_is_terminal(state, monkeypatch):
    db, svc = state
    _, doc = start(svc)
    args = {"tenant_id": "a", "actor_id": "alice", "run_id": doc["run_id"]}
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.review_next(**args, expected_version=1, idempotency_key="first")
    assert svc.get_run("a", doc["run_id"]) == doc
    monkeypatch.setattr(db, "emit_cloudevent", real)
    cancelled = svc.cancel_run(**args, expected_version=1)
    assert cancelled["status"] == "review_cancelled"
    with pytest.raises(DomainValidationError):
        svc.review_next(**args, expected_version=2)


def test_tampered_and_legacy_review_cannot_continue(state):
    db, svc = state
    _, doc = start(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_autonomous_agent_runs_f35 SET plan_json='[]'"
        )
    with pytest.raises(DomainValidationError):
        svc.review_next(
            tenant_id="a", actor_id="alice", run_id=doc["run_id"], expected_version=1
        )
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_autonomous_agent_runs_f35 SET status='running'"
        )
    assert svc.get_run("a", doc["run_id"])["status"] == "legacy_unverified"
    with pytest.raises(DomainValidationError):
        svc.review_next(
            tenant_id="a", actor_id="alice", run_id=doc["run_id"], expected_version=1
        )


def test_review_integrity_cannot_be_read_by_other_actor(state):
    db, svc = state
    _, doc = start(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_autonomous_agent_runs_f35 SET plan_json='[]'"
        )
    with pytest.raises(ResourceNotFoundError):
        svc.get_owned_run("a", "bob", doc["run_id"])


def test_oversize_snapshot_reports_truncated_without_fake_totals(state):
    db, svc = state
    _, doc = start(svc)
    with db.use_connection() as conn:
        conn.executemany(
            """INSERT INTO supervideodownloader_core_f01_state_f01
        (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,audit_checksum,created_at,updated_at)
        VALUES (?,'a','https://example.invalid/fixture','[]','[]','[]','queued','fixture','fixture','fixture')""",
            ((f"fixture-{i}",) for i in range(10001)),
        )
    review = svc.review_next(
        tenant_id="a", actor_id="alice", run_id=doc["run_id"], expected_version=1
    )
    obs = review["traces"][0]["observation"]
    assert (
        obs["truncated"] and obs["counts"] is None and not obs["release_authoritative"]
    )
