"""Comprehensive tests for R13-F55 Bandwidth Shaper & Off-Peak Queue."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch3.f55_bandwidth_shaper import (
    EVENT_TYPE,
    FEATURE_ID,
    VALID_PRIORITY_CLASSES,
    BandwidthShaperQueueService,
    compute_htb_allocation,
    is_off_peak_hour,
)
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
)


def _make_service(
    tmp_path: Path,
    *,
    limiter: TenantTokenBucketLimiter | None = None,
) -> tuple[Batch3SqliteDatabase, BandwidthShaperQueueService]:
    db = Batch3SqliteDatabase(
        tmp_path / "f55_test.db",
        signing_secret="test-signing-secret-f55",
    )
    return db, BandwidthShaperQueueService(db, limiter=limiter)


def test_is_off_peak_hour_wrap_around_and_same_day() -> None:
    # Wrap-around window: 22 -> 6
    assert is_off_peak_hour(22, 22, 6) is True
    assert is_off_peak_hour(23, 22, 6) is True
    assert is_off_peak_hour(0, 22, 6) is True
    assert is_off_peak_hour(5, 22, 6) is True
    assert is_off_peak_hour(6, 22, 6) is False
    assert is_off_peak_hour(14, 22, 6) is False
    assert is_off_peak_hour(21, 22, 6) is False

    # Same-day window: 1 -> 5
    assert is_off_peak_hour(0, 1, 5) is False
    assert is_off_peak_hour(1, 1, 5) is True
    assert is_off_peak_hour(4, 1, 5) is True
    assert is_off_peak_hour(5, 1, 5) is False
    assert is_off_peak_hour(23, 1, 5) is False

    # Invalid hours rejected
    with pytest.raises(DomainValidationError):
        is_off_peak_hour(24, 22, 6)
    with pytest.raises(DomainValidationError):
        is_off_peak_hour(12, -1, 6)


def test_compute_htb_allocation_enforces_voip_reserve_and_priority_weights() -> None:
    # WAN=1000 Mbps, VoIP reserve=150 Mbps -> usable=850 Mbps; peak cap=300 Mbps
    assert VALID_PRIORITY_CLASSES == ("critical", "standard", "bulk")

    # Off-peak uses full usable (850 Mbps), never encroaching on VoIP reserve
    crit_off = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="critical",
        in_off_peak=True,
    )
    std_off = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="standard",
        in_off_peak=True,
    )
    bulk_off = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="bulk",
        in_off_peak=True,
    )
    assert crit_off == 850.0
    assert std_off == 595.0
    assert bulk_off == 340.0
    assert crit_off <= 1000.0 - 150.0

    # Peak caps at min(usable, peak_cap_mbps) = 300 Mbps
    crit_peak = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="critical",
        in_off_peak=False,
    )
    std_peak = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="standard",
        in_off_peak=False,
    )
    bulk_peak = compute_htb_allocation(
        wan_capacity_mbps=1000.0,
        voip_reserve_mbps=150.0,
        peak_cap_mbps=300.0,
        priority_class="bulk",
        in_off_peak=False,
    )
    assert crit_peak == 300.0
    assert std_peak == 210.0
    assert bulk_peak == 120.0

    # VoIP reserve >= WAN yields 0.0 usable (0 jitter impact)
    assert (
        compute_htb_allocation(
            wan_capacity_mbps=100.0,
            voip_reserve_mbps=120.0,
            peak_cap_mbps=50.0,
            priority_class="critical",
            in_off_peak=True,
        )
        == 0.0
    )

    with pytest.raises(DomainValidationError):
        compute_htb_allocation(
            wan_capacity_mbps=1000.0,
            voip_reserve_mbps=100.0,
            peak_cap_mbps=200.0,
            priority_class="ultra",
            in_off_peak=False,
        )


def test_create_shaper_validation_and_idempotency(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        # Negative validations
        with pytest.raises(DomainValidationError):
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="Bad WAN",
                wan_capacity_mbps=0.0,
                voip_reserve_mbps=0.0,
                peak_cap_mbps=10.0,
            )
        with pytest.raises(DomainValidationError):
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="VoIP exceeds WAN",
                wan_capacity_mbps=100.0,
                voip_reserve_mbps=100.0,
                peak_cap_mbps=10.0,
            )
        with pytest.raises(DomainValidationError):
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="Peak cap violates VoIP reserve",
                wan_capacity_mbps=100.0,
                voip_reserve_mbps=30.0,
                peak_cap_mbps=75.0,
            )
        with pytest.raises(DomainValidationError):
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="Bad hours",
                wan_capacity_mbps=100.0,
                voip_reserve_mbps=20.0,
                peak_cap_mbps=50.0,
                off_peak_start_hour=25,
            )
        with pytest.raises(DomainValidationError):
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="Negative drift",
                wan_capacity_mbps=100.0,
                voip_reserve_mbps=20.0,
                peak_cap_mbps=50.0,
                max_clock_drift_ms=-1,
            )

        # Idempotent creation
        status1, rec1 = svc.create_shaper(
            "t1",
            "actor1",
            policy_name="Primary Office WAN",
            wan_capacity_mbps=1000.0,
            voip_reserve_mbps=200.0,
            peak_cap_mbps=400.0,
            idempotency_key="idem-create-1",
        )
        assert status1 == 201
        assert rec1["version"] == 1

        status2, rec2 = svc.create_shaper(
            "t1",
            "actor1",
            policy_name="Primary Office WAN",
            wan_capacity_mbps=1000.0,
            voip_reserve_mbps=200.0,
            peak_cap_mbps=400.0,
            idempotency_key="idem-create-1",
        )
        assert status2 == 201
        assert rec2["shaper_id"] == rec1["shaper_id"]
        assert len(svc.list_shapers("t1")) == 1

        # Reusing key with different payload fails with IDEMPOTENCY_CONFLICT
        with pytest.raises(DomainValidationError) as exc_info:
            svc.create_shaper(
                "t1",
                "actor1",
                policy_name="Different Policy",
                wan_capacity_mbps=1000.0,
                voip_reserve_mbps=200.0,
                peak_cap_mbps=400.0,
                idempotency_key="idem-create-1",
            )
        assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

        events = db.list_cloudevents(tenant_id="t1")
        assert len(events) == 1
        assert events[0]["type"] == EVENT_TYPE
    finally:
        db.close()


def test_r38_sla_deadline_promotion_and_ntp_drift_guard(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, shaper = svc.create_shaper(
            "t1",
            "actor1",
            policy_name="Studio WAN",
            wan_capacity_mbps=500.0,
            voip_reserve_mbps=100.0,
            peak_cap_mbps=200.0,
            off_peak_start_hour=22,
            off_peak_end_hour=6,
            max_clock_drift_ms=250,
        )
        shaper_id = shaper["shaper_id"]
        base_epoch = 1_700_000_000

        # NTP clock drift exceeded (> 250ms) rejected
        with pytest.raises(DomainValidationError) as drift_exc:
            svc.enqueue_job(
                "t1",
                "actor1",
                shaper_id,
                job_name="Drifted Upload",
                bytes_remaining=50_000_000,
                priority_class="standard",
                sla_deadline_epoch=base_epoch + 10_000,
                expected_version=1,
                current_utc_hour=14,
                ntp_drift_ms=300,
                now_epoch=base_epoch,
            )
        assert drift_exc.value.code == "NTP_DRIFT_EXCEEDED"

        # Negative drift also rejected
        with pytest.raises(DomainValidationError) as neg_drift_exc:
            svc.enqueue_job(
                "t1",
                "actor1",
                shaper_id,
                job_name="Negative Drifted Upload",
                bytes_remaining=50_000_000,
                priority_class="standard",
                sla_deadline_epoch=base_epoch + 10_000,
                expected_version=1,
                current_utc_hour=14,
                ntp_drift_ms=-251,
                now_epoch=base_epoch,
            )
        assert neg_drift_exc.value.code == "NTP_DRIFT_EXCEEDED"

        # 1) Bulk job with distant SLA during peak -> stays off_peak
        res1 = svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Archive Backup",
            bytes_remaining=100_000_000,
            priority_class="bulk",
            sla_deadline_epoch=base_epoch + 28_800,
            expected_version=1,
            current_utc_hour=14,
            ntp_drift_ms=50,
            now_epoch=base_epoch,
        )
        assert res1["version"] == 2
        assert res1["enqueued_job"]["scheduled_window"] == "off_peak"
        assert res1["enqueued_job"]["allocated_mbps"] == 80.0  # 200 * 0.4

        # 2) Standard job with SLA within 3600s during peak -> auto-promoted to immediate_peak
        res2 = svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Client Proof Delivery",
            bytes_remaining=100_000_000,
            priority_class="standard",
            sla_deadline_epoch=base_epoch + 1800,
            expected_version=2,
            current_utc_hour=14,
            now_epoch=base_epoch,
        )
        assert res2["version"] == 3
        assert res2["enqueued_job"]["scheduled_window"] == "immediate_peak"
        assert res2["enqueued_job"]["allocated_mbps"] == 140.0  # 200 * 0.7

        # 3) Critical job during peak -> immediate_peak even with distant deadline
        res3 = svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Live Broadcast Master",
            bytes_remaining=250_000_000,
            priority_class="critical",
            sla_deadline_epoch=base_epoch + 50_000,
            expected_version=3,
            current_utc_hour=14,
            now_epoch=base_epoch,
        )
        assert res3["version"] == 4
        assert res3["enqueued_job"]["scheduled_window"] == "immediate_peak"
        assert res3["enqueued_job"]["allocated_mbps"] == 200.0  # 200 * 1.0

        # 4) Critical job enqueued during off-peak wrap-around hour (23 UTC) -> off_peak window
        res4 = svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Overnight Critical Sync",
            bytes_remaining=100_000_000,
            priority_class="critical",
            sla_deadline_epoch=base_epoch + 600,
            expected_version=4,
            current_utc_hour=23,
            now_epoch=base_epoch,
        )
        assert res4["version"] == 5
        assert res4["enqueued_job"]["scheduled_window"] == "off_peak"
        assert res4["enqueued_job"]["allocated_mbps"] == 400.0  # (500 - 100) * 1.0
    finally:
        db.close()


def test_dispatch_ordering_by_priority_and_window(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, shaper = svc.create_shaper(
            "t1",
            "actor1",
            policy_name="Dispatch WAN",
            wan_capacity_mbps=1000.0,
            voip_reserve_mbps=200.0,
            peak_cap_mbps=300.0,
            off_peak_start_hour=22,
            off_peak_end_hour=6,
            max_clock_drift_ms=500,
        )
        shaper_id = shaper["shaper_id"]
        now_ep = 1_700_000_000

        # Enqueue bulk (off_peak), standard (immediate_peak via tight SLA), critical (immediate_peak)
        svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Bulk Archive",
            bytes_remaining=500_000,
            priority_class="bulk",
            sla_deadline_epoch=now_ep + 36_000,
            expected_version=1,
            current_utc_hour=15,
            now_epoch=now_ep,
        )
        svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Standard Urgent",
            bytes_remaining=300_000,
            priority_class="standard",
            sla_deadline_epoch=now_ep + 1200,
            expected_version=2,
            current_utc_hour=15,
            now_epoch=now_ep,
        )
        svc.enqueue_job(
            "t1",
            "actor1",
            shaper_id,
            job_name="Critical Master",
            bytes_remaining=200_000,
            priority_class="critical",
            sla_deadline_epoch=now_ep + 7200,
            expected_version=3,
            current_utc_hour=15,
            now_epoch=now_ep,
        )

        # NTP drift rejected on dispatch too
        with pytest.raises(DomainValidationError) as drift_exc:
            svc.dispatch_next_slot(
                "t1",
                "actor1",
                shaper_id,
                current_utc_hour=15,
                expected_version=4,
                ntp_drift_ms=600,
            )
        assert drift_exc.value.code == "NTP_DRIFT_EXCEEDED"

        # Peak dispatch #1 -> Critical Master first
        d1 = svc.dispatch_next_slot(
            "t1",
            "actor1",
            shaper_id,
            current_utc_hour=15,
            expected_version=4,
        )
        assert d1["jobs_dispatched"] == 1
        assert d1["version"] == 5
        assert d1["dispatched_job"]["job_name"] == "Critical Master"
        assert d1["dispatched_job"]["status"] == "dispatched"
        assert d1["dispatched_job"]["allocated_mbps"] == 300.0

        # Peak dispatch #2 -> Standard Urgent second
        d2 = svc.dispatch_next_slot(
            "t1",
            "actor1",
            shaper_id,
            current_utc_hour=15,
            expected_version=5,
        )
        assert d2["jobs_dispatched"] == 2
        assert d2["version"] == 6
        assert d2["dispatched_job"]["job_name"] == "Standard Urgent"
        assert d2["dispatched_job"]["allocated_mbps"] == 210.0

        # Peak dispatch #3 -> Only Bulk Archive (off_peak) remains -> returns None during peak
        d3 = svc.dispatch_next_slot(
            "t1",
            "actor1",
            shaper_id,
            current_utc_hour=15,
            expected_version=6,
        )
        assert d3["dispatched_job"] is None
        assert d3["jobs_dispatched"] == 2
        assert d3["version"] == 6

        # Off-peak dispatch (hour 2 UTC in wrap-around 22->6) -> Bulk Archive dispatched with off-peak HTB
        d4 = svc.dispatch_next_slot(
            "t1",
            "actor1",
            shaper_id,
            current_utc_hour=2,
            expected_version=6,
        )
        assert d4["jobs_dispatched"] == 3
        assert d4["version"] == 7
        assert d4["dispatched_job"]["job_name"] == "Bulk Archive"
        assert d4["dispatched_job"]["allocated_mbps"] == 320.0  # (1000 - 200) * 0.4

        jobs = svc.list_jobs("t1", shaper_id)
        assert len(jobs) == 3
        assert all(j["status"] == "dispatched" for j in jobs)
    finally:
        db.close()


def test_optimistic_lock_cross_tenant_isolation_and_cascading_delete(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)
    try:
        _, shaper = svc.create_shaper(
            "tenant-a",
            "actor-a",
            policy_name="Tenant A Shaper",
            wan_capacity_mbps=500.0,
            voip_reserve_mbps=50.0,
            peak_cap_mbps=200.0,
        )
        shaper_id = shaper["shaper_id"]

        svc.enqueue_job(
            "tenant-a",
            "actor-a",
            shaper_id,
            job_name="Job 1",
            bytes_remaining=1_000_000,
            priority_class="bulk",
            sla_deadline_epoch=1_700_050_000,
            expected_version=1,
            current_utc_hour=14,
            now_epoch=1_700_000_000,
        )

        # Optimistic lock conflict (stale version 1 vs current 2)
        with pytest.raises(OptimisticLockError) as lock_exc:
            svc.enqueue_job(
                "tenant-a",
                "actor-a",
                shaper_id,
                job_name="Stale Job",
                bytes_remaining=1_000_000,
                priority_class="standard",
                sla_deadline_epoch=1_700_050_000,
                expected_version=1,
                current_utc_hour=14,
                now_epoch=1_700_000_000,
            )
        assert lock_exc.value.code == "OPTIMISTIC_LOCK_CONFLICT"
        assert lock_exc.value.current_version == 2

        # Cross-tenant isolation
        assert svc.list_shapers("tenant-b") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_shaper("tenant-b", shaper_id)
        with pytest.raises(ResourceNotFoundError):
            svc.list_jobs("tenant-b", shaper_id)
        with pytest.raises(ResourceNotFoundError):
            svc.delete_shaper("tenant-b", "actor-b", shaper_id, expected_version=2)

        # Delete with stale version fails with 409 OptimisticLockError
        with pytest.raises(OptimisticLockError):
            svc.delete_shaper("tenant-a", "actor-a", shaper_id, expected_version=1)

        # Valid cascading delete removes child jobs but preserves immutable usage ledger
        usage_before = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
        assert usage_before["units_consumed"] == 2

        deleted = svc.delete_shaper(
            "tenant-a", "actor-a", shaper_id, expected_version=2
        )
        assert deleted == {"deleted": True, "shaper_id": shaper_id}

        with pytest.raises(ResourceNotFoundError):
            svc.get_shaper("tenant-a", shaper_id)
        assert svc.list_shapers("tenant-a") == []

        remaining_jobs = db.conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b3_queued_jobs WHERE shaper_id = ?",
            (shaper_id,),
        ).fetchone()
        assert int(remaining_jobs["cnt"]) == 0

        usage_after = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
        assert usage_after["units_consumed"] == 2
    finally:
        db.close()


def test_rate_limit_429(tmp_path: Path) -> None:
    clock_now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=2.0,
        refill_per_second=0.1,
        clock=lambda: clock_now[0],
    )
    db, svc = _make_service(tmp_path, limiter=limiter)
    try:
        svc.create_shaper(
            "t-rl",
            "actor1",
            policy_name="Policy 1",
            wan_capacity_mbps=200.0,
            voip_reserve_mbps=20.0,
            peak_cap_mbps=100.0,
        )
        svc.create_shaper(
            "t-rl",
            "actor1",
            policy_name="Policy 2",
            wan_capacity_mbps=200.0,
            voip_reserve_mbps=20.0,
            peak_cap_mbps=100.0,
        )
        with pytest.raises(RateLimitExceededError) as rl_exc:
            svc.create_shaper(
                "t-rl",
                "actor1",
                policy_name="Policy 3",
                wan_capacity_mbps=200.0,
                voip_reserve_mbps=20.0,
                peak_cap_mbps=100.0,
            )
        assert rl_exc.value.code == "RATE_LIMIT_EXCEEDED"
        assert rl_exc.value.retry_after_seconds >= 1
    finally:
        db.close()
