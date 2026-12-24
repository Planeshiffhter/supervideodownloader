"""Comprehensive positive and negative tests for R13-F50 Adaptive Multi-Mirror Failover."""

from __future__ import annotations

import hmac
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from core.prod_batch2.f50_mirror_failover import (
    EVENT_TYPE,
    FEATURE_ID,
    MirrorFailoverService,
    compute_ewma,
    sign_mirror_manifest,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
)

VALID_MIRRORS = [
    "https://cdn-us.example.com/assets/release-v1.mp4",
    "https://cdn-eu.example.com/assets/release-v1.mp4",
    "https://cdn-ap.example.com/assets/release-v1.mp4",
]
VALID_ASSET_KEY = "releases/2026/release-v1.mp4"
VALID_ETAG = '"sha256:9f86d081884c7d659a2feaa0c55ad015"'


def _make_db(tmp_path: Path) -> Batch2SqliteDatabase:
    return Batch2SqliteDatabase(
        tmp_path / "f50_test.sqlite3",
        signing_secret="test-signing-secret-f50-key",
    )


def test_compute_ewma_and_validation() -> None:
    # Cold start initializes directly to the first sample
    assert compute_ewma(0.0, 120.0) == pytest.approx(120.0)
    # Steady state: 0.3 * 200.0 + 0.7 * 100.0 = 130.0
    assert compute_ewma(100.0, 200.0, alpha=0.3) == pytest.approx(130.0)
    assert compute_ewma(80.0, 40.0, alpha=0.5) == pytest.approx(60.0)

    with pytest.raises(DomainValidationError) as neg_exc:
        compute_ewma(50.0, -1.0)
    assert neg_exc.value.code == "INVALID_LATENCY"

    with pytest.raises(DomainValidationError) as alpha_exc:
        compute_ewma(50.0, 60.0, alpha=0.0)
    assert alpha_exc.value.code == "INVALID_EWMA_ALPHA"


def test_sign_mirror_manifest_verification(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        status, rec = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        assert status == 201
        assert rec["tenant_id"] == "tenant-alpha"
        assert rec["asset_key"] == VALID_ASSET_KEY
        assert rec["expected_etag"] == VALID_ETAG
        assert rec["mirrors"] == VALID_MIRRORS
        assert rec["active_mirror_url"] == VALID_MIRRORS[0]
        assert rec["ewma_latency_ms"] == 0.0
        assert rec["failover_count"] == 0
        assert rec["status"] == "unverified"
        assert rec["version"] == 1

        expected_sig = sign_mirror_manifest(
            db.signing_secret,
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        assert hmac.compare_digest(rec["manifest_signature_hex"], expected_sig)

        tampered_sig = sign_mirror_manifest(
            db.signing_secret,
            asset_key=VALID_ASSET_KEY,
            expected_etag='"tampered-etag"',
            mirrors=VALID_MIRRORS,
        )
        assert not hmac.compare_digest(rec["manifest_signature_hex"], tampered_sig)

        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        assert len(events) == 1
        assert events[0]["data"]["action"] == "created"

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["units_consumed"] == 1
    finally:
        db.close()


def test_verify_mirror_manifest_valid_and_detects_db_tampering(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        _, rec = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = rec["pool_id"]

        verified = svc.verify_mirror_manifest("tenant-alpha", pool_id)
        assert verified == {
            "pool_id": pool_id,
            "verified": True,
            "manifest_signature_hex": rec["manifest_signature_hex"],
            "active_mirror_url": VALID_MIRRORS[0],
        }

        # Cross-tenant verification must fail with ResourceNotFoundError
        with pytest.raises(ResourceNotFoundError):
            svc.verify_mirror_manifest("tenant-beta", pool_id)

        # Directly tamper expected_etag in SQLite without updating signature
        db.conn.execute(
            "UPDATE svd_b2_mirror_pools SET expected_etag = ? WHERE pool_id = ?",
            ('"tampered-etag-v9"', pool_id),
        )
        db.conn.commit()

        with pytest.raises(DomainValidationError) as tamper_exc:
            svc.verify_mirror_manifest("tenant-alpha", pool_id)
        assert tamper_exc.value.code == "MANIFEST_TAMPERED"

        # Restore expected_etag and tamper mirrors_json instead
        db.conn.execute(
            """
            UPDATE svd_b2_mirror_pools
            SET expected_etag = ?, mirrors_json = ?
            WHERE pool_id = ?
            """,
            (
                VALID_ETAG,
                '["https://evil.example.com/a.mp4","https://cdn-eu.example.com/assets/release-v1.mp4"]',
                pool_id,
            ),
        )
        db.conn.commit()

        with pytest.raises(DomainValidationError) as mirror_tamper_exc:
            svc.verify_mirror_manifest("tenant-alpha", pool_id)
        assert mirror_tamper_exc.value.code == "MANIFEST_TAMPERED"
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_mirror",
    [
        "http://cdn.example.com/insecure.mp4",
        "https://127.0.0.1/internal/video.mp4",
        "https://localhost/video.mp4",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.15/private.mp4",
        "https://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_create_pool_blocks_ssrf_mirrors(tmp_path: Path, bad_mirror: str) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        with pytest.raises(SSRFBlockedError):
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key=VALID_ASSET_KEY,
                expected_etag=VALID_ETAG,
                mirrors=[VALID_MIRRORS[0], bad_mirror],
            )
    finally:
        db.close()


def test_create_pool_rejects_fewer_than_two_unique_mirrors_and_bad_inputs(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        with pytest.raises(DomainValidationError) as single_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key=VALID_ASSET_KEY,
                expected_etag=VALID_ETAG,
                mirrors=[VALID_MIRRORS[0]],
            )
        assert single_exc.value.code == "INSUFFICIENT_MIRRORS"

        with pytest.raises(DomainValidationError) as dup_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key=VALID_ASSET_KEY,
                expected_etag=VALID_ETAG,
                mirrors=[VALID_MIRRORS[0], VALID_MIRRORS[0]],
            )
        assert dup_exc.value.code == "INSUFFICIENT_MIRRORS"

        with pytest.raises(DomainValidationError) as path_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key="../secret/file.mp4",
                expected_etag=VALID_ETAG,
                mirrors=VALID_MIRRORS,
            )
        assert path_exc.value.code == "INVALID_ASSET_KEY"

        with pytest.raises(DomainValidationError) as slash_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key="/leading/slash.mp4",
                expected_etag=VALID_ETAG,
                mirrors=VALID_MIRRORS,
            )
        assert slash_exc.value.code == "INVALID_ASSET_KEY"

        with pytest.raises(DomainValidationError) as etag_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key=VALID_ASSET_KEY,
                expected_etag="   ",
                mirrors=VALID_MIRRORS,
            )
        assert etag_exc.value.code == "INVALID_ETAG"
    finally:
        db.close()


def test_healthy_probe_updates_ewma_and_stale_etag_triggers_auto_failover(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        _, created = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = created["pool_id"]

        # First healthy probe initializes EWMA to 100.0 ms
        rec1 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=100.0,
            observed_etag=VALID_ETAG,
            expected_version=1,
        )
        assert rec1["active_mirror_url"] == VALID_MIRRORS[0]
        assert rec1["ewma_latency_ms"] == pytest.approx(100.0)
        assert rec1["anomaly_score"] == pytest.approx(1.0)
        assert rec1["failover_count"] == 0
        assert rec1["status"] == "healthy"
        assert rec1["version"] == 2

        # Second healthy probe updates EWMA: 0.3 * 200 + 0.7 * 100 = 130.0, anomaly = 200/100 = 2.0
        rec2 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=200.0,
            observed_etag=VALID_ETAG,
            expected_version=2,
        )
        assert rec2["active_mirror_url"] == VALID_MIRRORS[0]
        assert rec2["ewma_latency_ms"] == pytest.approx(130.0)
        assert rec2["anomaly_score"] == pytest.approx(2.0)
        assert rec2["status"] == "healthy"
        assert rec2["version"] == 3

        # Stale ETag triggers immediate failover to VALID_MIRRORS[1]
        rec3 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=150.0,
            observed_etag='"stale-etag-v0"',
            expected_version=3,
        )
        assert rec3["active_mirror_url"] == VALID_MIRRORS[1]
        assert rec3["failover_count"] == 1
        assert rec3["last_swap_ms"] >= 0
        assert not rec3["live_health_verified"]
        assert rec3["status"] == "degraded"
        assert rec3["version"] == 4
        assert rec3["mirrors"] == VALID_MIRRORS

        # Negative latency is rejected
        with pytest.raises(DomainValidationError) as lat_exc:
            svc.record_probe_or_failover(
                "tenant-alpha",
                "actor-1",
                pool_id,
                observed_latency_ms=-5.0,
                observed_etag=VALID_ETAG,
                expected_version=4,
            )
        assert lat_exc.value.code == "INVALID_LATENCY"
    finally:
        db.close()


def test_list_probes_persists_history_and_enforces_tenant_isolation(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        _, created = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = created["pool_id"]
        assert svc.list_probes("tenant-alpha", pool_id) == []

        svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=42.5,
            observed_etag=VALID_ETAG,
            expected_version=1,
        )
        svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=88.0,
            observed_etag='"stale-etag-v0"',
            expected_version=2,
        )
        svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=310.0,
            observed_etag=VALID_ETAG,
            expected_version=3,
            upstream_failed=True,
        )

        probes = svc.list_probes("tenant-alpha", pool_id)
        assert len(probes) == 3

        assert probes[0]["probe_id"].startswith("prb_")
        assert probes[0]["mirror_url"] == VALID_MIRRORS[0]
        assert probes[0]["http_status"] == 200
        assert probes[0]["observed_latency_ms"] == pytest.approx(42.5)
        assert probes[0]["observed_etag"] == VALID_ETAG
        assert probes[0]["stale_etag"] is False
        assert probes[0]["healthy"] is True

        assert probes[1]["mirror_url"] == VALID_MIRRORS[0]
        assert probes[1]["http_status"] == 200
        assert probes[1]["stale_etag"] is True
        assert probes[1]["healthy"] is False

        assert probes[2]["mirror_url"] == VALID_MIRRORS[1]
        assert probes[2]["http_status"] == 503
        assert probes[2]["stale_etag"] is False
        assert probes[2]["healthy"] is False

        with pytest.raises(ResourceNotFoundError):
            svc.list_probes("tenant-beta", pool_id)
    finally:
        db.close()


async def test_probe_active_mirror_http_stale_etag_and_503_auto_failover(
    tmp_path: Path,
) -> None:
    expected_etag = "sha256:live-release-v2"

    async def handle_mirror_stale(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=200, headers={"ETag": '"stale-etag-v1"'})

    async def handle_mirror_503(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=503)

    async def handle_mirror_healthy(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=200, headers={"ETag": f'"{expected_etag}"'})

    app = web.Application()
    app.router.add_head("/mirror1", handle_mirror_stale)
    app.router.add_head("/mirror2", handle_mirror_503)
    app.router.add_head("/mirror3", handle_mirror_healthy)

    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        async with TestServer(app) as server, aiohttp.ClientSession() as session:
            m1 = str(server.make_url("/mirror1"))
            m2 = str(server.make_url("/mirror2"))
            m3 = str(server.make_url("/mirror3"))

            status, created = svc.create_pool(
                "tenant-alpha",
                "actor-http",
                asset_key=VALID_ASSET_KEY,
                expected_etag=expected_etag,
                mirrors=[m1, m2, m3],
                allow_loopback_for_test=True,
            )
            assert status == 201
            pool_id = created["pool_id"]
            assert created["active_mirror_url"] == m1

            verified = svc.verify_mirror_manifest("tenant-alpha", pool_id)
            assert verified["verified"] is True

            # Without allow_loopback_for_test=True, probing loopback is blocked by SSRF guard
            with pytest.raises(SSRFBlockedError):
                await svc.probe_active_mirror_http(
                    "tenant-alpha",
                    "actor-http",
                    pool_id,
                    expected_version=1,
                    session=session,
                    allow_loopback_for_test=False,
                )

            # Probe 1: mirror1 returns 200 with stale ETag -> auto-failover to mirror2
            after_stale = await svc.probe_active_mirror_http(
                "tenant-alpha",
                "actor-http",
                pool_id,
                expected_version=1,
                session=session,
                allow_loopback_for_test=True,
            )
            assert after_stale["active_mirror_url"] == m2
            assert after_stale["failover_count"] == 1
            assert after_stale["status"] == "degraded"
            assert after_stale["version"] == 2

            # Probe 2: mirror2 returns HTTP 503 -> auto-failover to mirror3
            after_503 = await svc.probe_active_mirror_http(
                "tenant-alpha",
                "actor-http",
                pool_id,
                expected_version=2,
                session=session,
                allow_loopback_for_test=True,
            )
            assert after_503["active_mirror_url"] == m3
            assert after_503["failover_count"] == 2
            assert after_503["status"] == "degraded"
            assert after_503["version"] == 3

            # Probe 3: mirror3 returns 200 with matching quoted ETag -> stays healthy on mirror3
            after_healthy = await svc.probe_active_mirror_http(
                "tenant-alpha",
                "actor-http",
                pool_id,
                expected_version=3,
                session=session,
                allow_loopback_for_test=True,
            )
            assert after_healthy["active_mirror_url"] == m3
            assert after_healthy["failover_count"] == 2
            assert after_healthy["status"] == "healthy"
            assert after_healthy["version"] == 4

            probes = svc.list_probes("tenant-alpha", pool_id)
            assert len(probes) == 3

            assert probes[0]["mirror_url"] == m1
            assert probes[0]["http_status"] == 200
            assert probes[0]["observed_etag"] == "stale-etag-v1"
            assert probes[0]["stale_etag"] is True
            assert probes[0]["healthy"] is False
            assert probes[0]["observed_latency_ms"] >= 0.0

            assert probes[1]["mirror_url"] == m2
            assert probes[1]["http_status"] == 503
            assert probes[1]["observed_etag"] == ""
            assert probes[1]["healthy"] is False

            assert probes[2]["mirror_url"] == m3
            assert probes[2]["http_status"] == 200
            assert probes[2]["observed_etag"] == expected_etag
            assert probes[2]["stale_etag"] is False
            assert probes[2]["healthy"] is True
    finally:
        db.close()


def test_circuit_breaker_degradation_triggers_failover_rotation(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        breaker = TenantSlidingCircuitBreaker(
            failure_threshold=2,
            window_seconds=30.0,
            cooldown_seconds=30.0,
        )
        svc = MirrorFailoverService(db, breaker=breaker)
        _, created = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = created["pool_id"]

        # Failure 1: upstream_failed swaps mirror 0 -> 1, breaker not yet open
        rec1 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=300.0,
            observed_etag=VALID_ETAG,
            expected_version=1,
            upstream_failed=True,
        )
        assert rec1["active_mirror_url"] == VALID_MIRRORS[1]
        assert rec1["failover_count"] == 1
        assert rec1["status"] == "degraded"
        assert breaker.is_degraded("tenant-alpha") is False

        # Failure 2: upstream_failed swaps mirror 1 -> 2 and trips circuit breaker
        rec2 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=350.0,
            observed_etag=VALID_ETAG,
            expected_version=2,
            upstream_failed=True,
        )
        assert rec2["active_mirror_url"] == VALID_MIRRORS[2]
        assert rec2["failover_count"] == 2
        assert rec2["status"] == "degraded"
        assert breaker.is_degraded("tenant-alpha") is True

        # Probe 3: even with matching ETag and upstream_failed=False, degraded breaker swaps 2 -> 0
        rec3 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-1",
            pool_id,
            observed_latency_ms=90.0,
            observed_etag=VALID_ETAG,
            expected_version=3,
            upstream_failed=False,
        )
        assert rec3["active_mirror_url"] == VALID_MIRRORS[0]
        assert rec3["failover_count"] == 3
        assert rec3["last_swap_ms"] >= 0
        assert not rec3["live_health_verified"]
        assert rec3["status"] == "degraded"

        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        assert len(events) == 4
        assert events[0]["data"]["action"] == "mirror_failover"
        assert events[0]["data"]["circuit_degraded"] is True
    finally:
        db.close()


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        status1, rec1 = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
            idempotency_key="idem-f50-001",
        )
        status2, rec2 = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
            idempotency_key="idem-f50-001",
        )
        assert status1 == 201
        assert status2 == 201
        assert rec1 == rec2
        assert len(svc.list_pools("tenant-alpha")) == 1

        with pytest.raises(DomainValidationError) as conflict_exc:
            svc.create_pool(
                "tenant-alpha",
                "actor-1",
                asset_key="releases/2026/different-asset.mp4",
                expected_etag=VALID_ETAG,
                mirrors=VALID_MIRRORS,
                idempotency_key="idem-f50-001",
            )
        assert conflict_exc.value.code == "IDEMPOTENCY_CONFLICT"
    finally:
        db.close()


def test_optimistic_lock_409_and_rate_limit_429(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock_now = 500.0
        limiter = TenantTokenBucketLimiter(
            capacity=2.0,
            refill_per_second=0.1,
            clock=lambda: clock_now,
        )
        svc = MirrorFailoverService(db, limiter=limiter)
        _, created = svc.create_pool(
            "tenant-alpha",
            "actor-1",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = created["pool_id"]

        with pytest.raises(OptimisticLockError) as lock_exc:
            svc.record_probe_or_failover(
                "tenant-alpha",
                "actor-1",
                pool_id,
                observed_latency_ms=45.0,
                observed_etag=VALID_ETAG,
                expected_version=99,
            )
        assert lock_exc.value.code == "VERSION_CONFLICT"
        assert lock_exc.value.current_version == 1

        # Bucket exhausted (1 token for create, 1 for probe attempt) -> next call raises 429
        with pytest.raises(RateLimitExceededError) as rate_exc:
            svc.record_probe_or_failover(
                "tenant-alpha",
                "actor-1",
                pool_id,
                observed_latency_ms=45.0,
                observed_etag=VALID_ETAG,
                expected_version=1,
            )
        assert rate_exc.value.code == "RATE_LIMIT_EXCEEDED"
        assert rate_exc.value.retry_after_seconds > 0
    finally:
        db.close()


def test_cross_tenant_isolation_and_soft_delete_preserves_ledger(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = MirrorFailoverService(db)
        _, rec_a = svc.create_pool(
            "tenant-alpha",
            "actor-a",
            asset_key=VALID_ASSET_KEY,
            expected_etag=VALID_ETAG,
            mirrors=VALID_MIRRORS,
        )
        pool_id = rec_a["pool_id"]

        rec_a2 = svc.record_probe_or_failover(
            "tenant-alpha",
            "actor-a",
            pool_id,
            observed_latency_ms=55.0,
            observed_etag=VALID_ETAG,
            expected_version=1,
        )

        # Tenant beta cannot list, get, probe, or delete tenant alpha's pool
        assert svc.list_pools("tenant-beta") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_pool("tenant-beta", pool_id)
        with pytest.raises(ResourceNotFoundError):
            svc.record_probe_or_failover(
                "tenant-beta",
                "actor-b",
                pool_id,
                observed_latency_ms=55.0,
                observed_etag=VALID_ETAG,
                expected_version=rec_a2["version"],
            )
        with pytest.raises(ResourceNotFoundError):
            svc.delete_pool(
                "tenant-beta",
                "actor-b",
                pool_id,
                expected_version=rec_a2["version"],
            )

        ledger_before = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )
        assert ledger_before["units_consumed"] == 2

        # Wrong version on delete raises OptimisticLockError
        with pytest.raises(OptimisticLockError):
            svc.delete_pool(
                "tenant-alpha",
                "actor-a",
                pool_id,
                expected_version=1,
            )

        deleted_res = svc.delete_pool(
            "tenant-alpha",
            "actor-a",
            pool_id,
            expected_version=rec_a2["version"],
        )
        assert deleted_res == {"deleted": True, "pool_id": pool_id}
        assert svc.list_pools("tenant-alpha") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_pool("tenant-alpha", pool_id)

        # Soft delete preserves immutable usage ledger without refunding
        ledger_after = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )
        assert ledger_after == ledger_before
    finally:
        db.close()
