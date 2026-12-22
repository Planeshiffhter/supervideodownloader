"""Comprehensive pytest suite for Feature R13-F07 (Automated Post-Download Media Hooks)."""

from __future__ import annotations
import sqlite3

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.prod_batch10.f07_post_download_hooks import (
    EVENT_SOURCE,
    EVENT_TYPE,
    PostDownloadHooksService,
)
from core.prod_batch10.repositories import (
    AdaptiveTenantRateLimiter,
    Batch10SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
    SSRFBlockedError,
    canonical_json,
    hmac_sha256_hex,
)

SIGNING_SECRET = "test-signing-secret-r13-f07"
ENCRYPTION_KEY = "test-encryption-key-r13-f07"


@pytest.fixture
def db(tmp_path: Path) -> Batch10SqliteDatabase:
    return Batch10SqliteDatabase(
        tmp_path / "batch10_f07.sqlite3",
        signing_secret=SIGNING_SECRET,
        encryption_key=ENCRYPTION_KEY,
    )


@pytest.fixture
def service(db: Batch10SqliteDatabase) -> PostDownloadHooksService:
    return PostDownloadHooksService(db)


def test_crud_lifecycle_and_cloudevents(
    service: PostDownloadHooksService, db: Batch10SqliteDatabase
) -> None:
    status_code, created = service.create_hook(
        tenant_id="tenant-a",
        actor_id="user-1",
        hook_name="Transcode Complete Webhook",
        webhook_url="https://hooks.example.com/media/done",
        trigger_events=["download.completed", "transcode.ready", "download.completed"],
        max_retries=4,
        idempotency_key="idem-create-1",
    )
    assert status_code == 201
    assert "id" in created
    assert created["id"].startswith("hook_")
    assert created["version"] == 1
    assert created["status"] == "active"
    assert created["trigger_events"] == ["download.completed", "transcode.ready"]
    assert created["max_retries"] == 4

    # Idempotent replay returns same record
    replay_status, replay_created = service.create_hook(
        tenant_id="tenant-a",
        actor_id="user-1",
        hook_name="Transcode Complete Webhook",
        webhook_url="https://hooks.example.com/media/done",
        trigger_events=["download.completed", "transcode.ready", "download.completed"],
        max_retries=4,
        idempotency_key="idem-create-1",
    )
    assert replay_status == 201
    assert replay_created["id"] == created["id"]

    # List & Get
    hooks = service.list_hooks(tenant_id="tenant-a")
    assert len(hooks) == 1
    assert hooks[0]["id"] == created["id"]

    fetched = service.get_hook(tenant_id="tenant-a", hook_id=created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["deliveries"] == []

    # Update
    updated = service.update_hook(
        tenant_id="tenant-a",
        actor_id="user-2",
        hook_id=created["id"],
        expected_version=1,
        max_retries=6,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["max_retries"] == 6
    assert updated["status"] == "paused"

    # Verify CloudEvents & usage ledger entries
    with db.connect() as conn:
        events = conn.execute(
            "SELECT * FROM svd_b10_cloudevents_outbox WHERE tenant_id = ? AND event_type = ?",
            ("tenant-a", EVENT_TYPE),
        ).fetchall()
        ledger = conn.execute(
            "SELECT * FROM svd_b10_usage_ledger WHERE tenant_id = ? AND feature_id = 'R13-F07'",
            ("tenant-a",),
        ).fetchall()
    assert len(events) == 2
    assert len(ledger) == 2


def test_validation_and_ssrf_blocks(service: PostDownloadHooksService) -> None:
    bad_urls = [
        "http://hooks.example.com/insecure",
        "https://localhost/internal",
        "https://127.0.0.1/callback",
        "https://10.0.0.5/private",
        "https://192.168.1.10/private",
        "https://169.254.169.254/latest/meta-data",
    ]
    for url in bad_urls:
        with pytest.raises(SSRFBlockedError):
            service.create_hook(
                tenant_id="tenant-a",
                actor_id="user-1",
                hook_name="Bad Hook",
                webhook_url=url,
                trigger_events=["download.completed"],
            )

    with pytest.raises(DomainValidationError):
        service.create_hook(
            tenant_id="tenant-a",
            actor_id="user-1",
            hook_name="   ",
            webhook_url="https://hooks.example.com/ok",
            trigger_events=["download.completed"],
        )

    with pytest.raises(DomainValidationError):
        service.create_hook(
            tenant_id="tenant-a",
            actor_id="user-1",
            hook_name="No Events",
            webhook_url="https://hooks.example.com/ok",
            trigger_events=[],
        )

    for bad_retry in (-1, 11):
        with pytest.raises(DomainValidationError):
            service.create_hook(
                tenant_id="tenant-a",
                actor_id="user-1",
                hook_name="Bad Retries",
                webhook_url="https://hooks.example.com/ok",
                trigger_events=["download.completed"],
                max_retries=bad_retry,
            )


def test_dispatch_delivery_idempotency_backoff_and_hmac(
    service: PostDownloadHooksService, db: Batch10SqliteDatabase
) -> None:
    _, hook = service.create_hook(
        tenant_id="tenant-a",
        actor_id="user-1",
        hook_name="Media Pipeline",
        webhook_url="https://hooks.example.com/pipeline",
        trigger_events=["download.completed"],
        max_retries=3,
    )
    payload = {"asset_id": "asset-42", "bytes": 4096}
    first = service.dispatch_delivery(
        tenant_id="tenant-a",
        actor_id="worker-1",
        hook_id=hook["id"],
        delivery_key="dlv-key-1",
        event_name="download.completed",
        payload=payload,
        simulate_transient_failures=2,
    )
    assert first["status"] == "delivered"
    assert first["deduplicated"] is False
    assert first["attempt_count"] == 3
    assert first["backoff_ms"] == 500

    # Verify HMAC signature matches CloudEvents 1.0 signing input
    envelope_data = {
        "hook_id": hook["id"],
        "delivery_id": first["delivery_id"],
        "delivery_key": "dlv-key-1",
        "event_name": "download.completed",
        "payload": payload,
    }
    expected_sig_input = (
        f"1.0|{EVENT_TYPE}|{EVENT_SOURCE}|{hook['id']}|"
        f"tenant-a|dlv-key-1|{canonical_json(envelope_data)}"
    )
    expected_sig = hmac_sha256_hex(SIGNING_SECRET, expected_sig_input)
    assert first["signature_hmac"] == expected_sig

    # Repeated dispatch with same delivery_key deduplicates without new row or event
    second = service.dispatch_delivery(
        tenant_id="tenant-a",
        actor_id="worker-1",
        hook_id=hook["id"],
        delivery_key="dlv-key-1",
        event_name="download.completed",
        payload=payload,
        simulate_transient_failures=0,
    )
    assert second["deduplicated"] is True
    assert second["delivery_id"] == first["delivery_id"]

    with db.connect() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b10_f07_hook_deliveries WHERE hook_id = ?",
            (hook["id"],),
        ).fetchone()["cnt"]
    assert count == 1


def test_delivery_failure_exceeding_max_retries_opens_circuit(tmp_path: Path) -> None:
    breaker = SlidingWindowCircuitBreaker(failure_threshold=2, window_seconds=30.0)
    db = Batch10SqliteDatabase(
        tmp_path / "cb_f07.sqlite3",
        signing_secret=SIGNING_SECRET,
        encryption_key=ENCRYPTION_KEY,
        circuit_breaker=breaker,
    )
    service = PostDownloadHooksService(db)
    _, hook = service.create_hook(
        tenant_id="tenant-cb",
        actor_id="user-1",
        hook_name="Flaky Hook",
        webhook_url="https://hooks.example.com/flaky",
        trigger_events=["download.completed"],
        max_retries=2,
    )

    d1 = service.dispatch_delivery(
        tenant_id="tenant-cb",
        actor_id="worker-1",
        hook_id=hook["id"],
        delivery_key="fail-1",
        event_name="download.completed",
        payload={"seq": 1},
        simulate_transient_failures=3,
    )
    assert d1["status"] == "failed"
    assert d1["attempt_count"] == 3
    assert d1["backoff_ms"] == 1000
    assert not breaker.is_open("tenant-cb")

    d2 = service.dispatch_delivery(
        tenant_id="tenant-cb",
        actor_id="worker-1",
        hook_id=hook["id"],
        delivery_key="fail-2",
        event_name="download.completed",
        payload={"seq": 2},
        simulate_transient_failures=5,
    )
    assert d2["status"] == "failed"
    assert breaker.is_open("tenant-cb")

    with pytest.raises(CircuitOpenError):
        service.dispatch_delivery(
            tenant_id="tenant-cb",
            actor_id="worker-1",
            hook_id=hook["id"],
            delivery_key="fail-3",
            event_name="download.completed",
            payload={"seq": 3},
        )


def test_optimistic_lock_cross_tenant_isolation_and_cascading_delete(
    service: PostDownloadHooksService, db: Batch10SqliteDatabase
) -> None:
    _, hook = service.create_hook(
        tenant_id="tenant-a",
        actor_id="user-1",
        hook_name="Tenant A Hook",
        webhook_url="https://hooks.example.com/a",
        trigger_events=["download.completed"],
    )
    service.dispatch_delivery(
        tenant_id="tenant-a",
        actor_id="worker-1",
        hook_id=hook["id"],
        delivery_key="k1",
        event_name="download.completed",
        payload={"ok": True},
    )

    # Stale expected_version triggers OptimisticLockError
    with pytest.raises(OptimisticLockError) as exc_info:
        service.update_hook(
            tenant_id="tenant-a",
            actor_id="user-1",
            hook_id=hook["id"],
            expected_version=99,
            status="disabled",
        )
    assert exc_info.value.current_version == 1

    # Cross-tenant isolation
    assert service.list_hooks(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_hook(tenant_id="tenant-b", hook_id=hook["id"])
    with pytest.raises(ResourceNotFoundError):
        service.update_hook(
            tenant_id="tenant-b",
            actor_id="attacker",
            hook_id=hook["id"],
            expected_version=1,
            status="disabled",
        )
    with pytest.raises(ResourceNotFoundError):
        service.delete_hook(
            tenant_id="tenant-b",
            actor_id="attacker",
            hook_id=hook["id"],
        )

    # Hard cascading delete removes hook and deliveries
    deleted = service.delete_hook(
        tenant_id="tenant-a",
        actor_id="user-1",
        hook_id=hook["id"],
    )
    assert deleted["deleted"] is True
    assert deleted["cascaded_deliveries"] == 1

    with pytest.raises(ResourceNotFoundError):
        service.get_hook(tenant_id="tenant-a", hook_id=hook["id"])

    with db.connect() as conn:
        remaining_deliveries = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b10_f07_hook_deliveries WHERE hook_id = ?",
            (hook["id"],),
        ).fetchone()["cnt"]
    assert remaining_deliveries == 0


def test_rate_limiter_enforcement(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.01)
    db = Batch10SqliteDatabase(
        tmp_path / "rl_f07.sqlite3",
        signing_secret=SIGNING_SECRET,
        encryption_key=ENCRYPTION_KEY,
        rate_limiter=limiter,
    )
    service = PostDownloadHooksService(db)
    service.create_hook(
        tenant_id="tenant-rl",
        actor_id="user-1",
        hook_name="Rate Limited Hook",
        webhook_url="https://hooks.example.com/rl",
        trigger_events=["download.completed"],
    )
    with pytest.raises(RateLimitExceededError):
        service.list_hooks(tenant_id="tenant-rl")


def test_hook_policy_guards_new_deliveries_but_preserves_replay(service, db):
    person = {"tenant_id": "tenant-a", "actor_id": "operator"}
    _, hook = service.create_hook(
        **person,
        hook_name="Media notification",
        webhook_url="https://hooks.example.com/media",
        trigger_events=["download.completed"],
        max_retries=2,
    )
    args = person | {
        "hook_id": hook["id"],
        "delivery_key": "first",
        "event_name": "download.completed",
        "payload": {"asset_id": "asset-1"},
    }
    with pytest.raises(DomainValidationError) as unexpected:
        service.dispatch_delivery(**(args | {"event_name": "download.started"}))
    assert unexpected.value.code == "HOOK_EVENT_NOT_CONFIGURED"
    receipt = service.dispatch_delivery(**args)
    with pytest.raises(DomainValidationError) as conflict:
        service.dispatch_delivery(**(args | {"event_name": "download.started"}))
    assert conflict.value.code == "DELIVERY_KEY_EVENT_CONFLICT"
    service.update_hook(
        **person, hook_id=hook["id"], expected_version=1, status="paused"
    )
    with pytest.raises(DomainValidationError) as paused:
        service.dispatch_delivery(**(args | {"delivery_key": "second"}))
    assert paused.value.code == "HOOK_NOT_ACTIVE"
    replay = service.dispatch_delivery(**args)
    assert replay["deduplicated"] is True
    assert replay["delivery_id"] == receipt["delivery_id"]
    with db.connect() as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b10_f07_hook_deliveries").fetchone()[
                0
            ]
            == 1
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'dispatch_delivery'"
            ).fetchone()[0]
            == 1
        )


def test_parallel_hook_replay_creates_one_delivery(service, db):
    identity = {"tenant_id": "tenant-a", "actor_id": "worker"}
    _, hook = service.create_hook(
        **identity,
        hook_name="Media callback",
        webhook_url="https://hooks.example.com/ready",
        trigger_events=["download.completed"],
        max_retries=1,
    )

    def submit(_):
        return service.dispatch_delivery(
            **identity,
            hook_id=hook["id"],
            delivery_key="same-delivery",
            event_name="download.completed",
            payload={"asset_id": "same-asset"},
        )

    with ThreadPoolExecutor(max_workers=2) as threads:
        first, second = threads.map(submit, range(2))
    assert first["delivery_id"] == second["delivery_id"]
    assert sorted([first["deduplicated"], second["deduplicated"]]) == [False, True]
    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'dispatch_delivery'"
            ).fetchone()[0]
            == 1
        )


def test_delivery_and_metering_roll_back_when_outbox_fails(service, db):
    identity = {"tenant_id": "tenant-a", "actor_id": "worker"}
    _, hook = service.create_hook(
        **identity,
        hook_name="Media callback",
        webhook_url="https://hooks.example.com/ready",
        trigger_events=["download.completed"],
        max_retries=1,
    )
    args = {
        **identity,
        "hook_id": hook["id"],
        "delivery_key": "retry-after-outbox-error",
        "event_name": "download.completed",
        "payload": {"asset_id": "asset-1"},
    }
    deliveries = "SELECT count(*) FROM svd_b10_f07_hook_deliveries"
    usage = "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'dispatch_delivery'"
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_delivery_outbox BEFORE INSERT ON svd_b10_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="forced outbox failure"):
        service.dispatch_delivery(**args)
    with db.connect() as conn:
        assert conn.execute(deliveries).fetchone()[0] == 0
        assert conn.execute(usage).fetchone()[0] == 0
        conn.execute("DROP TRIGGER fail_delivery_outbox")

    first = service.dispatch_delivery(**args)
    second = service.dispatch_delivery(**args)
    assert first["deduplicated"] is False
    assert second["deduplicated"] is True
    assert first["delivery_id"] == second["delivery_id"]
    with db.connect() as conn:
        assert conn.execute(deliveries).fetchone()[0] == 1
        assert conn.execute(usage).fetchone()[0] == 1
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_cloudevents_outbox WHERE subject = ?",
                (first["delivery_id"],),
            ).fetchone()[0]
            == 1
        )
