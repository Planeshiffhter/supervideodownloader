"""Tests for Production Batch 11 Feature R13-F13 (CloudEvents & Durable Workflow Bridge)."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from core.prod_batch11.f13_r03_cloudevents_bridge import (
    F13_EVENT_TYPE,
    CloudEventsWorkflowBridgeService,
)
from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    canonical_json,
    verify_hmac_sha256,
)

SIGNING_SECRET = "test-f13-signing-secret-0123456789"
DEFAULT_DAG = [
    {"id": "ingest", "depends_on": []},
    {"id": "transcode", "depends_on": ["ingest"]},
    {"id": "notify", "depends_on": ["transcode"]},
]


@pytest.fixture()
def db(tmp_path: Path) -> Batch11SqliteDatabase:
    return Batch11SqliteDatabase(tmp_path / "f13_test.sqlite3")


@pytest.fixture()
def service(db: Batch11SqliteDatabase) -> CloudEventsWorkflowBridgeService:
    return CloudEventsWorkflowBridgeService(db, signing_secret=SIGNING_SECRET)


@pytest.fixture()
def shared_repo(db: Batch11SqliteDatabase) -> Batch11SharedRepository:
    return Batch11SharedRepository(db, signing_secret=SIGNING_SECRET)


def test_bridge_crud_lifecycle(service: CloudEventsWorkflowBridgeService) -> None:
    created = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="media-pipeline",
        trigger_event_type="com.example.video.uploaded.v1",
        target_endpoint="https://hooks.example.com/workflow",
        steps_dag=DEFAULT_DAG,
        retry_limit=4,
    )
    assert created["id"].startswith("brg_")
    assert created["tenant_id"] == "tenant-a"
    assert created["workflow_name"] == "media-pipeline"
    assert created["trigger_event_type"] == "com.example.video.uploaded.v1"
    assert created["target_endpoint"] == "https://hooks.example.com/workflow"
    assert created["steps_dag"] == DEFAULT_DAG
    assert created["topo_order"] == ["ingest", "transcode", "notify"]
    assert created["retry_limit"] == 4
    assert created["status"] == "active"
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64
    assert created["created_at"].endswith("Z")
    assert created["updated_at"].endswith("Z")

    fetched = service.get_bridge("tenant-a", created["id"])
    assert fetched == created

    listed = service.list_bridges("tenant-a")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    new_dag = [
        {"id": "validate", "depends_on": []},
        {"id": "deliver", "depends_on": ["validate"]},
    ]
    updated = service.update_bridge(
        "tenant-a",
        "actor-2",
        created["id"],
        expected_version=1,
        target_endpoint="https://api.example.org/hook",
        steps_dag=new_dag,
        retry_limit=2,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["target_endpoint"] == "https://api.example.org/hook"
    assert updated["steps_dag"] == new_dag
    assert updated["topo_order"] == ["validate", "deliver"]
    assert updated["retry_limit"] == 2
    assert updated["status"] == "paused"
    assert updated["audit_checksum"] != created["audit_checksum"]

    deleted = service.delete_bridge(
        "tenant-a", "actor-2", created["id"], expected_version=2
    )
    assert deleted["deleted"] is True
    assert deleted["id"] == created["id"]
    with pytest.raises(ResourceNotFoundError):
        service.get_bridge("tenant-a", created["id"])


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.example.com/workflow",
        "https://localhost/internal",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.15/callback",
        "https://172.16.1.10/callback",
        "https://192.168.1.50/callback",
        "https://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_ssrf_url_rejection(
    service: CloudEventsWorkflowBridgeService, bad_url: str
) -> None:
    with pytest.raises(SSRFBlockedError):
        service.create_bridge(
            "tenant-a",
            "actor-1",
            workflow_name="ssrf-test",
            trigger_event_type="com.example.ping.v1",
            target_endpoint=bad_url,
            steps_dag=DEFAULT_DAG,
        )


def test_update_bridge_revalidates_ssrf_and_dag(
    service: CloudEventsWorkflowBridgeService,
) -> None:
    bridge = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="reval-test",
        trigger_event_type="com.example.ping.v1",
        target_endpoint="https://hooks.example.com/ok",
        steps_dag=DEFAULT_DAG,
    )
    with pytest.raises(SSRFBlockedError):
        service.update_bridge(
            "tenant-a",
            "actor-1",
            bridge["id"],
            expected_version=1,
            target_endpoint="https://192.168.0.1/bad",
        )
    with pytest.raises(DomainValidationError):
        service.update_bridge(
            "tenant-a",
            "actor-1",
            bridge["id"],
            expected_version=1,
            steps_dag=[
                {"id": "a", "depends_on": ["b"]},
                {"id": "b", "depends_on": ["a"]},
            ],
        )


def test_dag_cycle_and_retry_limit_validation(
    service: CloudEventsWorkflowBridgeService,
) -> None:
    with pytest.raises(DomainValidationError):
        service.create_bridge(
            "tenant-a",
            "actor-1",
            workflow_name="cycle-test",
            trigger_event_type="com.example.ping.v1",
            target_endpoint="https://hooks.example.com/ok",
            steps_dag=[
                {"id": "a", "depends_on": ["c"]},
                {"id": "b", "depends_on": ["a"]},
                {"id": "c", "depends_on": ["b"]},
            ],
        )
    with pytest.raises(DomainValidationError):
        service.create_bridge(
            "tenant-a",
            "actor-1",
            workflow_name="self-cycle",
            trigger_event_type="com.example.ping.v1",
            target_endpoint="https://hooks.example.com/ok",
            steps_dag=[{"id": "a", "depends_on": ["a"]}],
        )
    with pytest.raises(DomainValidationError):
        service.create_bridge(
            "tenant-a",
            "actor-1",
            workflow_name="bad-retry",
            trigger_event_type="com.example.ping.v1",
            target_endpoint="https://hooks.example.com/ok",
            steps_dag=DEFAULT_DAG,
            retry_limit=11,
        )


def test_dispatch_topological_order_and_hmac_verification(
    service: CloudEventsWorkflowBridgeService,
    shared_repo: Batch11SharedRepository,
) -> None:
    diamond_dag = [
        {"id": "extract", "depends_on": []},
        {"id": "audio", "depends_on": ["extract"]},
        {"id": "video", "depends_on": ["extract"]},
        {"id": "merge", "depends_on": ["audio", "video"]},
    ]
    bridge = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="diamond-flow",
        trigger_event_type="com.example.job.ready.v1",
        target_endpoint="https://hooks.example.com/diamond",
        steps_dag=diamond_dag,
    )
    run = service.dispatch_event(
        "tenant-a",
        "actor-1",
        bridge["id"],
        event_type="com.example.job.ready.v1",
        payload={"asset_id": "vid_123"},
    )
    assert run["id"].startswith("run_")
    assert run["bridge_id"] == bridge["id"]
    assert run["tenant_id"] == "tenant-a"
    assert run["event_id"].startswith("evt_")
    assert run["event_type"] == "com.example.job.ready.v1"
    assert run["run_status"] == "completed"
    assert run["execution_order"] == ["extract", "audio", "video", "merge"]
    assert run["created_at"].endswith("Z")

    events = shared_repo.list_cloudevents(
        tenant_id="tenant-a", event_type=F13_EVENT_TYPE
    )
    dispatched = next(e for e in events if e["id"] == run["event_id"])
    assert dispatched["specversion"] == "1.0"
    assert dispatched["signature_hmac"] == run["envelope_hmac"]
    sig_input = (
        f"1.0|{dispatched['id']}|tenant-a|{dispatched['type']}|"
        f"{dispatched['source']}|{dispatched['subject']}|{dispatched['time']}|"
        f"{canonical_json(dispatched['data'])}"
    )
    assert verify_hmac_sha256(SIGNING_SECRET, sig_input, run["envelope_hmac"])

    runs = service.list_runs("tenant-a", bridge_id=bridge["id"])
    assert len(runs) == 1
    assert runs[0]["id"] == run["id"]


def test_dispatch_rejects_mismatched_event_type_and_inactive_bridge(
    service: CloudEventsWorkflowBridgeService,
) -> None:
    bridge = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="guard-test",
        trigger_event_type="com.example.expected.v1",
        target_endpoint="https://hooks.example.com/guard",
        steps_dag=DEFAULT_DAG,
    )
    with pytest.raises(DomainValidationError):
        service.dispatch_event(
            "tenant-a",
            "actor-1",
            bridge["id"],
            event_type="com.example.wrong.v1",
            payload={"k": "v"},
        )
    service.update_bridge(
        "tenant-a",
        "actor-1",
        bridge["id"],
        expected_version=1,
        status="paused",
    )
    with pytest.raises(DomainValidationError):
        service.dispatch_event(
            "tenant-a",
            "actor-1",
            bridge["id"],
            event_type="com.example.expected.v1",
            payload={"k": "v"},
        )


def test_idempotency_replay_and_payload_mismatch(
    service: CloudEventsWorkflowBridgeService,
) -> None:
    first = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="idem-bridge",
        trigger_event_type="com.example.idem.v1",
        target_endpoint="https://hooks.example.com/idem",
        steps_dag=DEFAULT_DAG,
        idempotency_key="create-key-1",
    )
    replayed = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="idem-bridge",
        trigger_event_type="com.example.idem.v1",
        target_endpoint="https://hooks.example.com/idem",
        steps_dag=DEFAULT_DAG,
        idempotency_key="create-key-1",
    )
    assert replayed == first

    with pytest.raises(DomainValidationError):
        service.create_bridge(
            "tenant-a",
            "actor-1",
            workflow_name="different-name",
            trigger_event_type="com.example.idem.v1",
            target_endpoint="https://hooks.example.com/idem",
            steps_dag=DEFAULT_DAG,
            idempotency_key="create-key-1",
        )

    run1 = service.dispatch_event(
        "tenant-a",
        "actor-1",
        first["id"],
        event_type="com.example.idem.v1",
        payload={"seq": 1},
        idempotency_key="dispatch-key-1",
    )
    run2 = service.dispatch_event(
        "tenant-a",
        "actor-1",
        first["id"],
        event_type="com.example.idem.v1",
        payload={"seq": 1},
        idempotency_key="dispatch-key-1",
    )
    assert run2 == run1
    with pytest.raises(DomainValidationError):
        service.dispatch_event(
            "tenant-a",
            "actor-1",
            first["id"],
            event_type="com.example.idem.v1",
            payload={"seq": 2},
            idempotency_key="dispatch-key-1",
        )


def test_optimistic_locking_conflict(
    service: CloudEventsWorkflowBridgeService,
) -> None:
    bridge = service.create_bridge(
        "tenant-a",
        "actor-1",
        workflow_name="lock-bridge",
        trigger_event_type="com.example.lock.v1",
        target_endpoint="https://hooks.example.com/lock",
        steps_dag=DEFAULT_DAG,
    )
    service.update_bridge(
        "tenant-a",
        "actor-1",
        bridge["id"],
        expected_version=1,
        retry_limit=5,
    )
    with pytest.raises(OptimisticLockError) as exc_info:
        service.update_bridge(
            "tenant-a",
            "actor-1",
            bridge["id"],
            expected_version=1,
            retry_limit=6,
        )
    assert exc_info.value.current_version == 2

    with pytest.raises(OptimisticLockError):
        service.delete_bridge("tenant-a", "actor-1", bridge["id"], expected_version=1)


def test_cross_tenant_isolation_and_cascading_delete(
    service: CloudEventsWorkflowBridgeService,
    shared_repo: Batch11SharedRepository,
) -> None:
    bridge = service.create_bridge(
        "tenant-a",
        "actor-a",
        workflow_name="isolated-bridge",
        trigger_event_type="com.example.iso.v1",
        target_endpoint="https://hooks.example.com/iso",
        steps_dag=DEFAULT_DAG,
    )
    service.dispatch_event(
        "tenant-a",
        "actor-a",
        bridge["id"],
        event_type="com.example.iso.v1",
        payload={"ok": True},
    )
    assert service.list_bridges("tenant-b") == []
    assert service.list_runs("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_bridge("tenant-b", bridge["id"])
    with pytest.raises(ResourceNotFoundError):
        service.dispatch_event(
            "tenant-b",
            "actor-b",
            bridge["id"],
            event_type="com.example.iso.v1",
            payload={"ok": False},
        )
    with pytest.raises(ResourceNotFoundError):
        service.delete_bridge("tenant-b", "actor-b", bridge["id"], expected_version=1)

    service.delete_bridge("tenant-a", "actor-a", bridge["id"], expected_version=1)
    assert service.list_runs("tenant-a", bridge_id=bridge["id"]) == []

    usage = shared_repo.list_usage(tenant_id="tenant-a", feature_code="R13-F13")
    operations = {u["operation"] for u in usage}
    assert {"create_bridge", "dispatch_event", "delete_bridge"}.issubset(operations)


def test_rate_limiter_and_circuit_breaker(db: Batch11SqliteDatabase) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=1.0, refill_per_second=0.1, clock=lambda: now[0]
    )
    rl_service = CloudEventsWorkflowBridgeService(
        db, signing_secret=SIGNING_SECRET, rate_limiter=limiter
    )
    assert rl_service.list_bridges("tenant-rl") == []
    with pytest.raises(RateLimitExceededError):
        rl_service.list_bridges("tenant-rl")

    cb_now = [200.0]
    breaker = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=lambda: cb_now[0],
    )
    cb_service = CloudEventsWorkflowBridgeService(
        db, signing_secret=SIGNING_SECRET, circuit_breaker=breaker
    )
    for _ in range(4):
        assert cb_service.record_upstream_failure("tenant-cb") is False
    assert cb_service.record_upstream_failure("tenant-cb") is True

    with pytest.raises(CircuitOpenError):
        cb_service.list_bridges("tenant-cb")

    cb_now[0] += 31.0
    assert cb_service.list_bridges("tenant-cb") == []


def test_dispatch_rolls_back_outbox_and_run_when_metering_fails(
    service, db, shared_repo
):
    tenant = "tenant-rollback"
    bridge = service.create_bridge(
        tenant,
        "operator",
        workflow_name="media-pipeline",
        trigger_event_type="com.example.video.uploaded.v1",
        target_endpoint="https://hooks.example.com/workflow",
        steps_dag=DEFAULT_DAG,
    )
    with db.connect() as connection:
        connection.execute("""
            CREATE TRIGGER fail_dispatch_metering BEFORE INSERT ON svd_b11_usage_ledger
            WHEN NEW.operation = 'dispatch_event'
            BEGIN SELECT RAISE(ABORT, 'forced metering failure'); END
        """)
    before = len(shared_repo.list_cloudevents(tenant_id=tenant))
    options = {
        "event_type": "com.example.video.uploaded.v1",
        "payload": {"asset_id": "fixture"},
        "idempotency_key": "attempt-once",
    }
    with pytest.raises(sqlite3.IntegrityError, match="forced metering failure"):
        service.dispatch_event(tenant, "operator", bridge["id"], **options)
    assert service.list_runs(tenant, bridge["id"]) == []
    assert len(shared_repo.list_cloudevents(tenant_id=tenant)) == before
    with db.connect() as connection:
        connection.execute("DROP TRIGGER fail_dispatch_metering")
    first = service.dispatch_event(tenant, "operator", bridge["id"], **options)
    repeat = service.dispatch_event(tenant, "operator", bridge["id"], **options)
    assert repeat == first
    assert len(service.list_runs(tenant, bridge["id"])) == 1
    assert len(shared_repo.list_cloudevents(tenant_id=tenant)) == before + 1


def test_concurrent_same_key_has_one_durable_dispatch(service, db):
    tenant = "tenant-concurrent"
    event = "com.example.video.uploaded.v1"
    bridge = service.create_bridge(
        tenant,
        "operator",
        workflow_name="media-pipeline",
        trigger_event_type=event,
        target_endpoint="https://hooks.example.com/workflow",
        steps_dag=DEFAULT_DAG,
    )

    def enqueue(_):
        return service.dispatch_event(
            tenant,
            "operator",
            bridge["id"],
            event_type=event,
            payload={"asset_id": "fixture"},
            idempotency_key="once",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(enqueue, range(2))
    assert first == second
    assert len(service.list_runs(tenant, bridge["id"])) == 1
    with db.connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE tenant_id = ? AND operation = 'dispatch_event'",
                (tenant,),
            ).fetchone()[0]
            == 1
        )


def test_lifecycle_poller_durable_order_redaction_and_rollback(service, db):
    from core.prod_batch9.repositories import Batch9SqliteDatabase

    event_type = "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1"
    bridge = service.create_bridge(
        "tenant-a",
        "actor",
        workflow_name="fixture",
        trigger_event_type=event_type,
        target_endpoint="https://hooks.example.com/workflow",
        steps_dag=DEFAULT_DAG,
    )
    source_db = Batch9SqliteDatabase(
        db.db_path, signing_secret=SIGNING_SECRET, encryption_key="fixture"
    )

    def emit(tenant, action):
        return source_db.emit_cloudevent(
            event_type=event_type,
            source="/aether/batch9/r13-f02/resumable-blake3-fetcher",
            subject="fixture",
            tenant_id=tenant,
            actor_id="fixture",
            data={"action": action, "private_metadata": "not forwarded"},
        )

    emit("tenant-a", "create_fetch")
    one = emit("tenant-a", "artifact_verified")
    two = emit("tenant-a", "artifact_identity_backfilled")
    emit("tenant-b", "artifact_verified")
    args = ("tenant-a", bridge["id"])
    with db.connect() as conn:
        conn.execute("""
          CREATE TRIGGER fail_queue BEFORE INSERT ON svd_b11_f13_workflow_runs
          BEGIN SELECT RAISE(ABORT, 'fixture failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError):
        service.poll_lifecycle(*args, expected_version=1)
    assert service.list_runs(*args) == []
    with db.connect() as conn:
        conn.execute("DROP TRIGGER fail_queue")
    assert service.poll_lifecycle(*args, expected_version=1, limit=2) == {
        "queued": 1,
        "ignored": 1,
    }
    # Restart with the same database, not an in-memory cursor.
    restarted = CloudEventsWorkflowBridgeService(db, signing_secret=SIGNING_SECRET)
    assert restarted.poll_lifecycle(*args, expected_version=1) == {
        "queued": 1,
        "ignored": 0,
    }
    assert restarted.poll_lifecycle(*args, expected_version=1) == {
        "queued": 0,
        "ignored": 0,
    }
    with pytest.raises(ResourceNotFoundError):
        restarted.poll_lifecycle("tenant-b", bridge["id"], expected_version=1)
    with db.connect() as conn:
        import json

        rows = conn.execute(
            "SELECT * FROM svd_b11_f13_workflow_runs ORDER BY rowid"
        ).fetchall()
        assert [r["run_status"] for r in rows] == ["queued", "queued"]
        assert all(r["attempt_count"] == 0 for r in rows)
        assert [json.loads(r["output_json"])["source_event_id"] for r in rows] == [
            one["id"],
            two["id"],
        ]
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation='dispatch_event'"
            ).fetchone()[0]
            == 0
        )
        payloads = conn.execute(
            "SELECT data_json FROM svd_b11_cloudevents_outbox WHERE event_type=?",
            (F13_EVENT_TYPE,),
        ).fetchall()
        assert all("not forwarded" not in r["data_json"] for r in payloads)
    corrupt = emit("tenant-a", "artifact_verified")
    with db.connect() as conn:
        conn.execute(
            "UPDATE svd_b9_cloudevents_outbox SET data_json='{}' WHERE event_id=?",
            (corrupt["id"],),
        )
    with pytest.raises(DomainValidationError) as invalid:
        restarted.poll_lifecycle(*args, expected_version=1)
    assert invalid.value.code == "INVALID_SOURCE_EVENT"
    assert len(restarted.list_runs(*args)) == 2
    # Remove only the deliberately corrupted local fixture row; two consumers
    # contending for the next source event must produce a single queue receipt.
    with db.connect() as conn:
        conn.execute(
            "DELETE FROM svd_b9_cloudevents_outbox WHERE event_id=?", (corrupt["id"],)
        )
    emit("tenant-a", "artifact_verified")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda _: restarted.poll_lifecycle(*args, expected_version=1), range(2)
            )
        )
    assert sum(result["queued"] for result in results) == 1
    assert len(restarted.list_runs(*args)) == 3


def test_f01_poller_only_consumes_explicit_held_receipt(service, db):
    from core.prod_batch9.repositories import Batch9SqliteDatabase

    F01_TYPE = "com.aether.r13.multi_stream_http_3_quic_accelerator.v1"

    source = Batch9SqliteDatabase(
        db.db_path, signing_secret=SIGNING_SECRET, encryption_key="fixture"
    )
    bridge = service.create_bridge(
        "tenant-a",
        "actor",
        workflow_name="held",
        trigger_event_type=F01_TYPE,
        target_endpoint="https://example.com/unused",
        steps_dag=DEFAULT_DAG,
    )

    def emit(data, tenant="tenant-a"):
        return source.emit_cloudevent(
            event_type=F01_TYPE,
            source="/supervideodownloader/r13-f01/multi-stream-http-3-quic-accelerator",
            subject="private-artifact",
            tenant_id=tenant,
            actor_id="fixture",
            data=data,
        )

    emit({"status": "completed"})  # Old/simulated completion cannot imply verification.
    emit({"action": "transition_transfer", "status": "completed"})
    good = {
        "action": "artifact_verified_held",
        "status": "completed",
        "release_status": "held",
    }
    emit(good, tenant="tenant-b")
    wanted = emit(good | {"private_metadata": "do-not-export"})
    args = ("tenant-a", bridge["id"])
    assert service.poll_lifecycle(*args, expected_version=1, limit=2) == {
        "queued": 0,
        "ignored": 2,
    }
    restarted = CloudEventsWorkflowBridgeService(db, signing_secret=SIGNING_SECRET)
    assert restarted.poll_lifecycle(*args, expected_version=1) == {
        "queued": 1,
        "ignored": 0,
    }
    assert restarted.poll_lifecycle(*args, expected_version=1) == {
        "queued": 0,
        "ignored": 0,
    }
    run = restarted.list_runs(*args)[0]
    with db.connect() as conn:
        import json

        assert (
            json.loads(
                conn.execute(
                    "SELECT output_json FROM svd_b11_f13_workflow_runs WHERE id=?",
                    (run["id"],),
                ).fetchone()[0]
            )["source_event_id"]
            == wanted["id"]
        )
        envelope = conn.execute(
            "SELECT data_json FROM svd_b11_cloudevents_outbox WHERE id=?",
            (run["event_id"],),
        ).fetchone()[0]
        assert "do-not-export" not in envelope and "private-artifact" not in envelope
    emit(good | {"release_status": "released"})
    with pytest.raises(DomainValidationError, match="Invalid held F01"):
        restarted.poll_lifecycle(*args, expected_version=1)
    assert len(restarted.list_runs(*args)) == 1
