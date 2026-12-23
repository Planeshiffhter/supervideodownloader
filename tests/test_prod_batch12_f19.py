"""Comprehensive pytest suite for Production Batch 12 Feature R13-F19."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch12.f19_onboarding_importer_templates import (
    F19_EVENT_TYPE,
    F19_FEATURE_CODE,
    OnboardingImporterService,
)
from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
)

SIGNING_SECRET = "test-batch12-f19-secret-key-2026"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def env(tmp_path: Path):
    db_path = tmp_path / "batch12_f19.sqlite3"
    db = Batch12SqliteDatabase(db_path)
    clock = FakeClock()
    limiter = TenantTokenBucketLimiter(
        capacity=50.0, refill_per_second=1.0, clock=clock
    )
    breaker = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=clock,
    )
    service = OnboardingImporterService(
        db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=limiter,
        circuit_breaker=breaker,
    )
    shared = Batch12SharedRepository(db, signing_secret=SIGNING_SECRET)
    return db, service, shared, clock


def test_onboarding_crud_and_default_dag(env) -> None:
    _, service, _, _ = env

    created = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Creator Studio",
        template_slug="youtube-archive",
    )
    assert created["id"].startswith("onb_")
    assert created["tenant_id"] == "tenant-a"
    assert created["workspace_name"] == "Creator Studio"
    assert created["template_slug"] == "youtube-archive"
    assert created["stage"] == "created"
    assert created["topo_order"] == [
        "select_template",
        "import_queue",
        "verify_ready",
    ]
    assert created["completed_steps"] == []
    assert created["status"] == "active"
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64

    fetched = service.get_onboarding("tenant-a", created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["audit_checksum"] == created["audit_checksum"]

    listed = service.list_onboardings("tenant-a")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    updated = service.update_onboarding(
        "tenant-a",
        "actor-2",
        created["id"],
        expected_version=1,
        stage="template_selected",
        completed_steps=["select_template"],
    )
    assert updated["stage"] == "template_selected"
    assert updated["completed_steps"] == ["select_template"]
    assert updated["version"] == 2
    assert updated["audit_checksum"] != created["audit_checksum"]

    with pytest.raises(DomainValidationError):
        service.update_onboarding(
            "tenant-a",
            "actor-2",
            created["id"],
            expected_version=2,
            stage="invalid_stage",
        )

    deleted = service.delete_onboarding(
        "tenant-a", "actor-2", created["id"], expected_version=2
    )
    assert deleted == {
        "deleted": True,
        "id": created["id"],
        "tenant_id": "tenant-a",
        "previous_version": 2,
    }
    assert service.list_onboardings("tenant-a") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_onboarding("tenant-a", created["id"])


def test_dag_cycle_and_self_cycle_rejected(env) -> None:
    _, service, _, _ = env

    cyclic_dag = [
        {"id": "step_a", "depends_on": ["step_b"]},
        {"id": "step_b", "depends_on": ["step_a"]},
    ]
    with pytest.raises(DomainValidationError) as exc_info:
        service.create_onboarding(
            "tenant-a",
            "actor-1",
            workspace_name="Bad DAG",
            template_slug="default",
            steps_dag=cyclic_dag,
        )
    assert exc_info.value.code == "DAG_CYCLE_DETECTED"

    self_cycle_dag = [{"id": "loop", "depends_on": ["loop"]}]
    with pytest.raises(DomainValidationError) as exc_self:
        service.create_onboarding(
            "tenant-a",
            "actor-1",
            workspace_name="Self Loop",
            template_slug="default",
            steps_dag=self_cycle_dag,
        )
    assert exc_self.value.code == "DAG_CYCLE_DETECTED"


def test_import_job_ssrf_guards_on_source_and_items(env) -> None:
    _, service, _, _ = env
    onb = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="SSRF Test",
        template_slug="archive",
    )

    bad_urls = [
        "http://example.com/list.csv",
        "https://localhost/list.csv",
        "https://127.0.0.1/list.csv",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/internal.json",
        "https://metadata.google.internal/computeMetadata/v1",
    ]
    for bad in bad_urls:
        with pytest.raises(SSRFBlockedError):
            service.run_import_job(
                "tenant-a",
                "actor-1",
                onb["id"],
                source_format="idm_csv",
                source_url=bad,
                items=[{"url": "https://cdn.example.org/video1.mp4"}],
            )

    with pytest.raises(SSRFBlockedError):
        service.run_import_job(
            "tenant-a",
            "actor-1",
            onb["id"],
            source_format="ytdlp_json",
            source_url="https://imports.example.org/batch.json",
            items=[
                {"url": "https://cdn.example.org/video1.mp4"},
                {"url": "https://192.168.1.10/secret.mp4"},
            ],
        )

    with pytest.raises(DomainValidationError):
        service.run_import_job(
            "tenant-a",
            "actor-1",
            onb["id"],
            source_format="unsupported_fmt",
            source_url="https://imports.example.org/batch.json",
            items=[{"url": "https://cdn.example.org/video1.mp4"}],
        )


def test_run_import_job_advances_stage_hmac_and_cascading_delete(env) -> None:
    _, service, _, _ = env
    onb = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Media Pipeline",
        template_slug="bulk-import",
    )
    assert onb["stage"] == "created"

    job = service.run_import_job(
        "tenant-a",
        "actor-1",
        onb["id"],
        source_format="ytdlp_json",
        source_url="https://imports.example.org/queue.json",
        items=[
            {"url": "https://cdn.example.org/a.mp4", "title": "A"},
            {"url": "https://cdn.example.org/b.mp4", "title": "B"},
        ],
    )
    assert job["id"].startswith("imp_")
    assert job["onboarding_id"] == onb["id"]
    assert job["tenant_id"] == "tenant-a"
    assert job["source_format"] == "ytdlp_json"
    assert job["source_url"] == "https://imports.example.org/queue.json"
    assert job["imported_count"] == 2
    assert job["job_status"] == "completed"
    assert len(job["attestation_hmac"]) == 64

    refreshed = service.get_onboarding("tenant-a", onb["id"])
    assert refreshed["stage"] == "imported"
    assert refreshed["version"] == 2

    jobs = service.list_import_jobs("tenant-a", onb["id"])
    assert len(jobs) == 1
    assert jobs[0]["id"] == job["id"]

    # Cascading delete removes child import jobs
    service.delete_onboarding(
        "tenant-a", "actor-1", onb["id"], expected_version=refreshed["version"]
    )
    assert service.list_import_jobs("tenant-a", onb["id"]) == []
    assert service.list_import_jobs("tenant-a") == []


def test_idempotency_replay_and_payload_mismatch(env) -> None:
    _, service, _, _ = env

    first = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Idem WS",
        template_slug="starter",
        idempotency_key="idem-onb-1",
    )
    replay = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Idem WS",
        template_slug="starter",
        idempotency_key="idem-onb-1",
    )
    assert replay == first

    with pytest.raises(DomainValidationError) as exc_info:
        service.create_onboarding(
            "tenant-a",
            "actor-1",
            workspace_name="Different WS",
            template_slug="starter",
            idempotency_key="idem-onb-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"

    job1 = service.run_import_job(
        "tenant-a",
        "actor-1",
        first["id"],
        source_format="aria2_txt",
        source_url="https://imports.example.org/aria.txt",
        items=[{"url": "https://cdn.example.org/v1.mp4"}],
        idempotency_key="idem-job-1",
    )
    job_replay = service.run_import_job(
        "tenant-a",
        "actor-1",
        first["id"],
        source_format="aria2_txt",
        source_url="https://imports.example.org/aria.txt",
        items=[{"url": "https://cdn.example.org/v1.mp4"}],
        idempotency_key="idem-job-1",
    )
    assert job_replay == job1

    with pytest.raises(DomainValidationError) as exc_job:
        service.run_import_job(
            "tenant-a",
            "actor-1",
            first["id"],
            source_format="idm_csv",
            source_url="https://imports.example.org/aria.txt",
            items=[{"url": "https://cdn.example.org/v1.mp4"}],
            idempotency_key="idem-job-1",
        )
    assert exc_job.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_optimistic_locking_and_cross_tenant_isolation(env) -> None:
    _, service, _, _ = env
    onb = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Isolated WS",
        template_slug="team",
    )

    service.update_onboarding(
        "tenant-a",
        "actor-1",
        onb["id"],
        expected_version=1,
        stage="template_selected",
    )

    with pytest.raises(OptimisticLockError) as exc_upd:
        service.update_onboarding(
            "tenant-a",
            "actor-1",
            onb["id"],
            expected_version=1,
            stage="completed",
        )
    assert exc_upd.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_del:
        service.delete_onboarding("tenant-a", "actor-1", onb["id"], expected_version=1)
    assert exc_del.value.current_version == 2

    # Tenant B cannot see, update, import into, or delete Tenant A's onboarding
    assert service.list_onboardings("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_onboarding("tenant-b", onb["id"])
    with pytest.raises(ResourceNotFoundError):
        service.update_onboarding(
            "tenant-b",
            "actor-b",
            onb["id"],
            expected_version=2,
            stage="completed",
        )
    with pytest.raises(ResourceNotFoundError):
        service.run_import_job(
            "tenant-b",
            "actor-b",
            onb["id"],
            source_format="browser_bookmarks",
            source_url="https://imports.example.org/bookmarks.html",
            items=[{"url": "https://cdn.example.org/x.mp4"}],
        )
    with pytest.raises(ResourceNotFoundError):
        service.delete_onboarding("tenant-b", "actor-b", onb["id"], expected_version=2)


def test_rate_limiter_circuit_breaker_ledger_and_cloudevents(
    env, tmp_path: Path
) -> None:
    _, service, shared, clock = env

    onb = service.create_onboarding(
        "tenant-a",
        "actor-1",
        workspace_name="Observability WS",
        template_slug="starter",
    )
    service.run_import_job(
        "tenant-a",
        "actor-1",
        onb["id"],
        source_format="browser_bookmarks",
        source_url="https://imports.example.org/bm.html",
        items=[{"url": "https://cdn.example.org/one.mp4"}],
    )

    usage = shared.list_usage(tenant_id="tenant-a", feature_code=F19_FEATURE_CODE)
    assert len(usage) == 2
    ops = {entry["operation"] for entry in usage}
    assert ops == {"create_onboarding", "run_import_job"}

    events = shared.list_cloudevents(tenant_id="tenant-a", event_type=F19_EVENT_TYPE)
    assert len(events) == 2
    assert all(e["specversion"] == "1.0" for e in events)
    assert all(e["type"] == F19_EVENT_TYPE for e in events)
    assert all(len(e["signature_hmac"]) == 64 for e in events)

    # Circuit breaker: 5 failures within 30s opens for 30s
    for i in range(4):
        assert service.record_upstream_failure("tenant-cb") is False
        clock.advance(1.0)
    assert service.record_upstream_failure("tenant-cb") is True

    with pytest.raises(CircuitOpenError):
        service.list_onboardings("tenant-cb")

    # After 30s cooldown, circuit closes
    clock.advance(31.0)
    assert service.list_onboardings("tenant-cb") == []

    # Rate limiter test with tight bucket
    rl_db = Batch12SqliteDatabase(tmp_path / "rl.sqlite3")
    rl_service = OnboardingImporterService(
        rl_db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=TenantTokenBucketLimiter(
            capacity=1.0, refill_per_second=0.1, clock=FakeClock()
        ),
    )
    rl_service.list_onboardings("tenant-rl")
    with pytest.raises(RateLimitExceededError):
        rl_service.list_onboardings("tenant-rl")


def test_import_persists_review_items_and_steps_cannot_be_fabricated(env):
    db, svc, _, _ = env
    onb = svc.create_onboarding(
        "tenant-a", "actor", workspace_name="Fixture", template_slug="starter"
    )
    with pytest.raises(DomainValidationError, match="persisted review queue"):
        svc.update_onboarding(
            "tenant-a",
            "actor",
            onb["id"],
            expected_version=1,
            stage="completed",
            completed_steps=["select_template", "import_queue", "verify_ready"],
        )
    with pytest.raises(DomainValidationError, match="dependency graph"):
        svc.update_onboarding(
            "tenant-a",
            "actor",
            onb["id"],
            expected_version=1,
            completed_steps=["verify_ready"],
        )
    result = svc.import_local_export(
        "tenant-a",
        "actor",
        onb["id"],
        source_format="idm_csv",
        raw=b"URL,Title\nhttps://example.com/a,A\nhttps://example.com/a,Duplicate\nhttps://example.com/b,B\n",
        idempotency_key="local",
    )
    assert result["queue_status"] == "review_required"
    assert result["imported_count"] == 2
    assert svc.list_import_items("tenant-a", result["id"]) == [
        {
            "item_index": 0,
            "asset_url": "https://example.com/a",
            "title": "A",
            "review_status": "review_required",
        },
        {
            "item_index": 1,
            "asset_url": "https://example.com/b",
            "title": "B",
            "review_status": "review_required",
        },
    ]
    reopened = OnboardingImporterService(
        Batch12SqliteDatabase(db.db_path), signing_secret=SIGNING_SECRET
    )
    assert reopened.list_import_jobs("tenant-a")[0]["persisted_items_count"] == 2
    with pytest.raises(ResourceNotFoundError):
        reopened.list_import_items("tenant-b", result["id"])
    assert (
        reopened.import_local_export(
            "tenant-a",
            "actor",
            onb["id"],
            source_format="idm_csv",
            raw=b"URL,Title\nhttps://example.com/a,A\nhttps://example.com/b,B\n",
            idempotency_key="local",
        )
        == result
    )


def test_import_job_outbox_failure_rolls_back_queue_and_stage(env):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor

    db, svc, _, _ = env
    onb = svc.create_onboarding(
        "tenant-a", "actor", workspace_name="Fixture", template_slug="starter"
    )

    def run():
        return svc.run_import_job(
            "tenant-a",
            "actor",
            onb["id"],
            source_format="aria2_txt",
            source_url="https://example.com/list",
            items=[{"url": "https://example.com/asset"}],
            idempotency_key="once",
        )

    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_import BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        run()
    assert svc.list_import_jobs("tenant-a") == []
    assert svc.get_onboarding("tenant-a", onb["id"])["stage"] == "created"
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b12_f19_import_items").fetchone()[0]
            == 0
        )
        conn.execute("DROP TRIGGER stop_import")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: run(), range(2)))
    assert results[0] == results[1]
    assert len(svc.list_import_items("tenant-a", results[0]["id"])) == 1


def test_import_queue_attestation_rejects_changed_item(env):
    from contextlib import closing

    db, svc, _, _ = env
    onb = svc.create_onboarding(
        "tenant-a", "actor", workspace_name="Fixture", template_slug="starter"
    )
    job = svc.run_import_job(
        "tenant-a",
        "actor",
        onb["id"],
        source_format="aria2_txt",
        source_url="https://example.com/list",
        items=[{"url": "https://example.com/a"}],
        idempotency_key="once",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "UPDATE svd_b12_f19_import_items SET asset_url='https://example.com/changed' WHERE job_id=?",
            (job["id"],),
        )
    with pytest.raises(DomainValidationError, match="attestation"):
        svc.list_import_items("tenant-a", job["id"])
    with pytest.raises(DomainValidationError, match="attestation"):
        svc.run_import_job(
            "tenant-a",
            "actor",
            onb["id"],
            source_format="aria2_txt",
            source_url="https://example.com/list",
            items=[{"url": "https://example.com/a"}],
            idempotency_key="once",
        )


def test_replay_must_match_actor_and_existing_onboarding(env):
    _, svc, _, _ = env
    fields = dict(
        workspace_name="Fixture", template_slug="starter", idempotency_key="actor-bound"
    )
    row = svc.create_onboarding("tenant-a", "actor-1", **fields)
    with pytest.raises(DomainValidationError, match="different request payload"):
        svc.create_onboarding("tenant-a", "actor-2", **fields)
    svc.delete_onboarding(
        "tenant-a", "actor-1", row["id"], expected_version=row["version"]
    )
    with pytest.raises(ResourceNotFoundError):
        svc.create_onboarding("tenant-a", "actor-1", **fields)
