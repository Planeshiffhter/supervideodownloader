"""Comprehensive test suite for Feature R13-F36 (Active-Active Multi-Region Geo-Replication)."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from infra.multi_region import (
    ADAPTER_APP_KEY,
    API_BASE_PATH,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CORE_PROVIDER_UNAVAILABLE_CODE,
    FALLBACK_MAX_LATENCY_MS,
    FEATURE_ID,
    GLOBAL_P95_TTFB_SLA_MS,
    SQLITE_TABLE,
    VALID_EVENT_KINDS,
    AccessContext,
    ActiveActiveMultiRegionGeoReplicationAdapter,
    AuthorizationError,
    CircuitBreaker,
    CloudEventEmitter,
    FailoverUnavailableError,
    ReBACAuthorizer,
    RegionalShardDirectoryStore,
    ReplicatedWrite,
    ResidencyViolationError,
    RoutingPolicy,
    ShardNotFoundError,
    SpeedMeterTelemetry,
    SSRFValidationError,
    StaleFencingTokenError,
    TenantIsolationError,
    ValidationError,
    VectorClock,
    compute_p95,
    compute_write_hash,
    create_app,
    haversine_km,
    resolve_write_conflict,
    validate_peer_url,
    verify_cloudevent_signature,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.active_active_multi_region_geo_replication.v1.schema.json"
)


def _ctx(
    tenant_id: str = "tenant-alpha",
    subject_id: str = "svc-geo-ops",
    roles: frozenset[str] = frozenset({"admin", "operator"}),
    correlation_id: str = "corr-r13-f36-test",
) -> AccessContext:
    return AccessContext(
        tenant_id=tenant_id,
        subject_id=subject_id,
        roles=roles,
        correlation_id=correlation_id,
    )


def _validate_event_against_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate an emitted CloudEvent against the Draft 2020-12 JSON schema rules."""
    top_props = schema["properties"]
    for req in schema["required"]:
        assert req in event, f"Missing required CloudEvent key: {req}"
    assert set(event.keys()).issubset(set(top_props.keys()))

    assert event["specversion"] == top_props["specversion"]["const"]
    assert event["source"] == top_props["source"]["const"]
    assert event["type"] == top_props["type"]["const"]
    assert event["datacontenttype"] == top_props["datacontenttype"]["const"]
    assert event["eventkind"] in top_props["eventkind"]["enum"]
    assert re.match(top_props["subject"]["pattern"], event["subject"])
    assert re.match(top_props["datadigest"]["pattern"], event["datadigest"])
    assert re.match(top_props["signature"]["pattern"], event["signature"])

    matched_branch = False
    for clause in schema["allOf"]:
        expected_kind = clause["if"]["properties"]["eventkind"]["const"]
        if event["eventkind"] == expected_kind:
            matched_branch = True
            data_schema = clause["then"]["properties"]["data"]
            data = event["data"]
            for req in data_schema["required"]:
                assert req in data, f"Missing data.{req} for {expected_kind}"
            if data_schema.get("additionalProperties") is False:
                assert set(data.keys()).issubset(set(data_schema["properties"].keys()))
    assert matched_branch, f"No schema branch matched eventkind={event['eventkind']}"


def test_import_shim_and_feature_constants() -> None:
    assert "infra.multi_region.active_active_multi_region_geo_replication_adapter" in sys.modules
    assert FEATURE_ID == "R13-F36"
    assert SQLITE_TABLE == "supervideodownloader_regional_shard_directory_f36"
    assert API_BASE_PATH == "/api/v2/supervideodownloader/active-active-multi-region-geo-replication"
    assert CLOUDEVENT_TYPE == "com.aether.r13.active_active_multi_region_geo_replication.v1"
    assert CLOUDEVENT_SOURCE == "urn:aether:supervideodownloader:r13:f36:geo-replication"
    assert GLOBAL_P95_TTFB_SLA_MS == 80.0
    assert FALLBACK_MAX_LATENCY_MS == 500.0


def test_haversine_and_p95_helpers() -> None:
    assert haversine_km(50.1109, 8.6821, 50.1109, 8.6821) == pytest.approx(0.0, abs=1e-6)
    dist = haversine_km(39.0438, -77.4874, 50.1109, 8.6821)
    assert 6000.0 < dist < 7000.0
    assert compute_p95([]) == 0.0
    assert compute_p95([10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 75.0, 78.0, 79.0]) == 79.0


async def test_geo_dns_routing_residency_pinning_and_ttfb_sla(tmp_path: Path) -> None:
    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(db_path=tmp_path / "shards.db")
    try:
        ctx = _ctx()
        adapter.register_shard(
            ctx,
            shard_id="shard-global-01",
            home_region="us-east",
            replica_regions=["eu-central", "ap-south"],
            routing_policy=RoutingPolicy(strict_residency=False, max_ttfb_ms=80.0),
        )
        # Client near Frankfurt should route to eu-central well below 80ms TTFB
        eu_route = adapter.resolve_route(
            ctx,
            shard_id="shard-global-01",
            client_lat=50.11,
            client_lon=8.68,
        )
        assert eu_route["selected_region"] == "eu-central"
        assert eu_route["estimated_ttfb_ms"] < GLOBAL_P95_TTFB_SLA_MS
        assert eu_route["p95_ttfb_ms"] < GLOBAL_P95_TTFB_SLA_MS
        assert eu_route["sla_met"] is True

        # Client in Mumbai routes to ap-south
        ap_route = adapter.resolve_route(
            ctx,
            shard_id="shard-global-01",
            client_region="ap-south",
        )
        assert ap_route["selected_region"] == "ap-south"
        assert ap_route["sla_met"] is True

        # Strict EU data-residency pinning
        with pytest.raises(ResidencyViolationError):
            adapter.register_shard(
                ctx,
                shard_id="shard-eu-bad",
                home_region="eu-central",
                replica_regions=["us-east"],
                routing_policy=RoutingPolicy(residency_zone="EU", strict_residency=True),
            )

        adapter.register_shard(
            ctx,
            shard_id="shard-eu-pinned",
            home_region="eu-central",
            replica_regions=["eu-west"],
            routing_policy=RoutingPolicy(
                residency_zone="EU",
                strict_residency=True,
                allowed_regions=("eu-central", "eu-west"),
            ),
        )
        # Even a US client must remain pinned to EU residency zone
        pinned_route = adapter.resolve_route(
            ctx,
            shard_id="shard-eu-pinned",
            client_region="us-east",
            observed_ttfb_ms=42.0,
        )
        assert pinned_route["selected_region"] in ("eu-central", "eu-west")
        assert pinned_route["residency_pinned"] is True
        assert pinned_route["sla_met"] is True

        # Health-weighted routing penalizes degraded and skips unhealthy region
        adapter.set_region_health(
            ctx,
            region_id="eu-central",
            status="degraded",
            weight=0.5,
            extra_latency_ms=10.0,
        )
        adapter.set_region_health(ctx, region_id="eu-central", status="unhealthy")
        rerouted = adapter.resolve_route(
            ctx,
            shard_id="shard-eu-pinned",
            client_lat=50.11,
            client_lon=8.68,
        )
        assert rerouted["selected_region"] == "eu-west"

        # Invalid region health inputs fail validation
        with pytest.raises(ValidationError):
            adapter.set_region_health(ctx, region_id="eu-central", status="healthy", weight=0.0)
        with pytest.raises(ValidationError):
            adapter.set_region_health(
                ctx,
                region_id="eu-central",
                status="healthy",
                extra_latency_ms=-1.0,
            )

        # SLA breach triggers ttfb_sla_breached CloudEvent
        breach = adapter.resolve_route(
            ctx,
            shard_id="shard-eu-pinned",
            client_lat=50.11,
            client_lon=8.68,
            observed_ttfb_ms=112.5,
        )
        assert breach["sla_met"] is False
        breach_events = [e for e in adapter.emitter.events if e["eventkind"] == "ttfb_sla_breached"]
        assert len(breach_events) == 1
        assert breach_events[0]["data"]["observed_ttfb_ms"] == 112.5

        # Marking all EU regions unhealthy fails closed
        adapter.set_region_health(ctx, region_id="eu-west", status="unhealthy")
        with pytest.raises(ResidencyViolationError):
            adapter.resolve_route(ctx, shard_id="shard-eu-pinned")
    finally:
        await adapter.close()


def test_vector_clock_and_deterministic_conflict_resolution() -> None:
    vc_a = VectorClock({"us-east": 1, "eu-central": 1})
    vc_b = vc_a.increment("us-east")
    vc_c = vc_a.increment("eu-central")

    assert vc_a.compare(vc_a) == "equal"
    assert vc_a.compare(vc_b) == "before"
    assert vc_b.compare(vc_a) == "after"
    assert vc_b.compare(vc_c) == "concurrent"
    assert vc_b.merge(vc_c).to_dict() == {"eu-central": 2, "us-east": 2}

    w0_hash = compute_write_hash(
        key="video:101",
        value={"status": "init"},
        origin_region="us-east",
        timestamp_ms=1700000000000,
        fencing_epoch=1,
    )
    w0 = ReplicatedWrite(
        key="video:101",
        value={"status": "init"},
        origin_region="us-east",
        timestamp_ms=1700000000000,
        fencing_epoch=1,
        vector_clock=vc_a,
        write_hash=w0_hash,
    )
    w1_hash = compute_write_hash(
        key="video:101",
        value={"status": "queued"},
        origin_region="eu-central",
        timestamp_ms=1700000001000,
        fencing_epoch=1,
    )
    w2_hash = compute_write_hash(
        key="video:101",
        value={"status": "downloading"},
        origin_region="us-east",
        timestamp_ms=1700000001000,
        fencing_epoch=1,
    )
    w1 = ReplicatedWrite(
        key="video:101",
        value={"status": "queued"},
        origin_region="eu-central",
        timestamp_ms=1700000001000,
        fencing_epoch=1,
        vector_clock=vc_c,
        write_hash=w1_hash,
    )
    w2 = ReplicatedWrite(
        key="video:101",
        value={"status": "downloading"},
        origin_region="us-east",
        timestamp_ms=1700000001000,
        fencing_epoch=1,
        vector_clock=vc_b,
        write_hash=w2_hash,
    )

    # Causal ordering without conflict
    causal_win, _, causal_conflict, _ = resolve_write_conflict(w0, w2)
    assert causal_conflict is False
    assert causal_win is w2
    stale_win, _, stale_conflict, _ = resolve_write_conflict(w2, w0)
    assert stale_conflict is False
    assert stale_win is w2

    # Concurrent active-active conflict resolved deterministically regardless of order
    winner_ab, loser_ab, conflict_ab, merged_ab = resolve_write_conflict(w1, w2)
    winner_ba, loser_ba, conflict_ba, merged_ba = resolve_write_conflict(w2, w1)
    assert conflict_ab is True
    assert conflict_ba is True
    assert winner_ab.origin_region == "us-east"
    assert winner_ba.origin_region == "us-east"
    assert loser_ab.origin_region == "eu-central"
    assert loser_ba.origin_region == "eu-central"
    assert merged_ab.to_dict() == merged_ba.to_dict() == {"eu-central": 2, "us-east": 2}


async def test_active_active_replication_conflict_and_fencing_failover(tmp_path: Path) -> None:
    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(db_path=tmp_path / "rep.db")
    try:
        ctx = _ctx()
        adapter.register_shard(
            ctx,
            shard_id="shard-rep-01",
            home_region="eu-central",
            replica_regions=["eu-west"],
            routing_policy=RoutingPolicy(residency_zone="EU", strict_residency=True),
        )

        # Write 1 from eu-central
        res1 = await adapter.replicate_delta(
            ctx,
            shard_id="shard-rep-01",
            key="dl:stream-1",
            value={"progress": 40},
            origin_region="eu-central",
            fencing_epoch=1,
            vector_clock={"eu-central": 2, "eu-west": 1},
            timestamp_ms=1700000010000,
        )
        assert res1["degraded"] is False
        assert res1["conflict_resolved"] is False
        assert res1["replicated_regions"] == ["eu-west"]

        # Concurrent write 2 from eu-west with higher timestamp triggers conflict resolution
        res2 = await adapter.replicate_delta(
            ctx,
            shard_id="shard-rep-01",
            key="dl:stream-1",
            value={"progress": 75},
            origin_region="eu-west",
            fencing_epoch=1,
            vector_clock={"eu-central": 1, "eu-west": 2},
            timestamp_ms=1700000020000,
        )
        assert res2["conflict_resolved"] is True
        assert res2["winner"]["origin_region"] == "eu-west"
        assert res2["vector_clock"] == {"eu-central": 2, "eu-west": 2}

        # Automated failover promotes eu-west and bumps lease_epoch to 2
        failover = adapter.failover_region(
            ctx,
            shard_id="shard-rep-01",
            reason="eu_central_outage",
        )
        assert failover["previous_primary"] == "eu-central"
        assert failover["promoted_primary"] == "eu-west"
        assert failover["new_lease_epoch"] == 2

        # Stale primary write with old fencing_epoch=1 is rejected (split-brain fencing)
        with pytest.raises(StaleFencingTokenError):
            await adapter.replicate_delta(
                ctx,
                shard_id="shard-rep-01",
                key="dl:stream-1",
                value={"progress": 50},
                origin_region="eu-central",
                fencing_epoch=1,
            )

        # Write with new fencing_epoch=2 succeeds
        res3 = await adapter.replicate_delta(
            ctx,
            shard_id="shard-rep-01",
            key="dl:stream-1",
            value={"progress": 100},
            origin_region="eu-west",
            fencing_epoch=2,
            tombstone=False,
        )
        assert res3["winner"]["fencing_epoch"] == 2

        # Failover error branches: out-of-residency target, unhealthy target, no eligible replicas
        with pytest.raises(ResidencyViolationError):
            adapter.failover_region(ctx, shard_id="shard-rep-01", target_region="us-east")
        with pytest.raises(FailoverUnavailableError):
            adapter.failover_region(ctx, shard_id="shard-rep-01", target_region="eu-central")
        with pytest.raises(FailoverUnavailableError):
            adapter.failover_region(ctx, shard_id="shard-rep-01")
    finally:
        await adapter.close()


def test_speed_meter_telemetry() -> None:
    meter = SpeedMeterTelemetry()
    observed_ticks: list[int] = []
    meter.subscribe(observed_ticks.append)

    meter.add_speed(500_000)
    meter.add_speed(500_000)
    bps = meter.tick(elapsed_seconds=2.0)
    assert bps == 500_000
    assert meter.current_speed_bps == 500_000
    assert meter.total_bytes == 1_000_000
    assert observed_ticks == [500_000]

    meter.record_ttfb("us-east", 18.0)
    meter.record_ttfb("eu-central", 24.0)
    meter.record_replication_lag(12.5)
    snap = meter.snapshot()
    assert snap["sla_compliant"] is True
    assert snap["global_p95_ttfb_ms"] == 24.0
    assert snap["p95_replication_lag_ms"] == 12.5
    assert meter.p95_ttfb_ms("us-east") == 18.0
    assert meter.p95_ttfb_ms("unknown-region") == 0.0

    with pytest.raises(ValidationError):
        meter.add_speed(-1)
    with pytest.raises(ValidationError):
        meter.tick(0.0)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://eu-central.sync.example.com/replicate",
        "file:///etc/passwd",
        "https://user:secret@eu-central.sync.example.com/replicate",
        "https://localhost/replicate",
        "https://127.0.0.1/replicate",
        "https://10.0.0.12/replicate",
        "https://172.16.0.5/replicate",
        "https://192.168.1.10/replicate",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://replica.internal/sync",
        "https://node.local/sync",
        "https://[::1]/replicate",
        "https://[::ffff:127.0.0.1]/replicate",
        "https://example.com:99999/replicate",
    ],
)
def test_ssrf_validation_blocks_unsafe_peer_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_peer_url(bad_url)


def test_ssrf_validation_accepts_public_https_peer_url() -> None:
    valid = "https://eu-central.sync.supervideodownloader.example/v1/delta"
    assert validate_peer_url(valid) == valid


async def test_rebac_and_tenant_isolation_idor(tmp_path: Path) -> None:
    authorizer = ReBACAuthorizer()
    with pytest.raises(AuthorizationError):
        authorizer.authorize(None, "shard:read")
    with pytest.raises(AuthorizationError):
        authorizer.authorize(AccessContext("", "sub", frozenset({"admin"})), "shard:read")
    with pytest.raises(AuthorizationError):
        authorizer.authorize(AccessContext("t1", "", frozenset({"admin"})), "shard:read")
    with pytest.raises(AuthorizationError):
        authorizer.authorize(AccessContext("t1", "sub", frozenset()), "shard:read")
    with pytest.raises(AuthorizationError):
        authorizer.authorize(_ctx(), "unknown:action")

    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(db_path=tmp_path / "idor.db")
    try:
        admin_a = _ctx(tenant_id="tenant-a", roles=frozenset({"admin"}))
        viewer_a = _ctx(tenant_id="tenant-a", subject_id="viewer-1", roles=frozenset({"viewer"}))
        admin_b = _ctx(tenant_id="tenant-b", subject_id="admin-b", roles=frozenset({"admin"}))

        # Viewer denied on write/failover/health
        with pytest.raises(AuthorizationError):
            adapter.register_shard(viewer_a, shard_id="s1", home_region="us-east")

        adapter.register_shard(
            admin_a,
            shard_id="shared-id-01",
            home_region="us-east",
            replica_regions=["us-west"],
        )
        # Viewer allowed on read/route/telemetry
        assert adapter.get_shard(viewer_a, "shared-id-01").tenant_id == "tenant-a"
        assert adapter.get_telemetry(viewer_a)["shard_count"] == 1

        # Cross-tenant IDOR blocked on every operation
        with pytest.raises(TenantIsolationError):
            adapter.get_shard(admin_b, "shared-id-01")
        with pytest.raises(TenantIsolationError):
            adapter.register_shard(admin_b, shard_id="shared-id-01", home_region="us-east")
        with pytest.raises(TenantIsolationError):
            adapter.resolve_route(admin_b, shard_id="shared-id-01")
        with pytest.raises(TenantIsolationError):
            await adapter.replicate_delta(
                admin_b,
                shard_id="shared-id-01",
                key="k",
                value="v",
                origin_region="us-east",
            )
        with pytest.raises(TenantIsolationError):
            adapter.failover_region(admin_b, shard_id="shared-id-01")

        assert adapter.list_shards(admin_b) == []
        with pytest.raises(ShardNotFoundError):
            adapter.get_shard(admin_a, "nonexistent-shard")
    finally:
        await adapter.close()


def test_sqlite_wal_persistence_and_memory_store(tmp_path: Path) -> None:
    db_file = tmp_path / "persist.db"
    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(db_path=db_file)
    ctx = _ctx(tenant_id="tenant-persist")
    adapter.register_shard(
        ctx,
        shard_id="shard-db-01",
        home_region="ap-northeast",
        replica_regions=["ap-south"],
        routing_policy=RoutingPolicy(residency_zone="APAC", strict_residency=True),
        peer_urls={"ap-south": "https://ap-south.sync.supervideodownloader.example/delta"},
    )
    adapter.store.close()

    # Verify WAL journal mode and schema directly
    conn = sqlite3.connect(str(db_file))
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
        row = conn.execute(
            f"SELECT shard_id, tenant_id, home_region, lease_epoch FROM {SQLITE_TABLE} WHERE tenant_id = ?",
            ("tenant-persist",),
        ).fetchone()
        assert row == ("shard-db-01", "tenant-persist", "ap-northeast", 1)
    finally:
        conn.close()

    # Verify reload from fresh store instance
    reloaded = RegionalShardDirectoryStore(db_file)
    try:
        shard = reloaded.get_shard("tenant-persist", "shard-db-01")
        assert shard is not None
        assert shard.home_region == "ap-northeast"
        assert shard.replica_regions == ["ap-south"]
        assert shard.peer_urls["ap-south"].startswith("https://")
    finally:
        reloaded.close()

    # Verify :memory: store closes cleanly
    mem_store = RegionalShardDirectoryStore(":memory:")
    try:
        assert mem_store.list_shards("tenant-persist") == []
    finally:
        mem_store.close()


async def test_circuit_breaker_and_sub_500ms_degraded_fallback_drill(tmp_path: Path) -> None:
    now = [100.0]
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout_s=10.0, clock=lambda: now[0])
    assert cb.state == "closed"
    assert cb.allow_request() is True
    cb.record_failure()
    assert cb.state == "closed"
    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False
    now[0] = 111.0
    assert cb.state == "half_open"
    assert cb.allow_request() is True
    cb.record_success()
    assert cb.state == "closed"

    call_count = 0

    async def failing_peer_transport(
        peer_url: str,
        region_id: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        nonlocal call_count
        call_count += 1
        await asyncio.sleep(0.01)
        raise RuntimeError(f"Simulated network outage to {region_id}")

    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(
        db_path=tmp_path / "fallback.db",
        peer_transport=failing_peer_transport,
        circuit_failure_threshold=2,
        max_retries=2,
        retry_base_delay_ms=10.0,
        fallback_budget_ms=350.0,
    )
    try:
        ctx = _ctx()
        adapter.register_shard(
            ctx,
            shard_id="shard-fb-01",
            home_region="us-east",
            replica_regions=["us-west"],
            peer_urls={"us-west": "https://us-west.sync.supervideodownloader.example/delta"},
        )

        started = time.monotonic()
        result = await adapter.replicate_delta(
            ctx,
            shard_id="shard-fb-01",
            key="dl:resilience-1",
            value={"chunk": 1},
            origin_region="us-east",
        )
        wall_ms = (time.monotonic() - started) * 1000.0

        assert wall_ms < FALLBACK_MAX_LATENCY_MS
        assert result["degraded"] is True
        assert result["fallback_latency_ms"] < FALLBACK_MAX_LATENCY_MS
        assert result["error"]["code"] == CORE_PROVIDER_UNAVAILABLE_CODE
        assert result["error"]["degraded_mode"] == "local_region_spool"
        assert result["error"]["failed_peers"] == ["us-west"]
        assert len(result["spooled_delta_ids"]) == 1
        assert call_count == 2  # Circuit opened after 2 failures

        # Next call short-circuits immediately without invoking failing transport
        before_calls = call_count
        second = await adapter.replicate_delta(
            ctx,
            shard_id="shard-fb-01",
            key="dl:resilience-2",
            value={"chunk": 2},
            origin_region="us-east",
        )
        assert call_count == before_calls
        assert second["degraded"] is True
        assert second["error"]["code"] == CORE_PROVIDER_UNAVAILABLE_CODE

        telemetry = adapter.get_telemetry(ctx)
        assert telemetry["circuit_breakers"]["us-west"]["state"] == "open"
        assert telemetry["degraded_spool_depth"] == 2
    finally:
        await adapter.close()


async def test_cloudevents_signing_and_json_schema_conformance(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(schema["properties"]["eventkind"]["enum"]) == VALID_EVENT_KINDS

    signing_key = "test-signing-key-r13-f36"

    async def failing_peer(
        peer_url: str,
        region_id: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        raise RuntimeError("peer down")

    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(
        db_path=tmp_path / "events.db",
        signing_key=signing_key,
        peer_transport=failing_peer,
        max_retries=0,
    )
    sink_events: list[dict[str, Any]] = []
    adapter.emitter.add_sink(sink_events.append)

    try:
        ctx = _ctx()
        # 1. shard_registered
        adapter.register_shard(
            ctx,
            shard_id="shard-ev-01",
            home_region="eu-central",
            replica_regions=["eu-west"],
            routing_policy=RoutingPolicy(residency_zone="EU", strict_residency=True),
            peer_urls={"eu-west": "https://eu-west.sync.supervideodownloader.example/delta"},
        )
        # 2. route_resolved + 3. ttfb_sla_breached
        adapter.resolve_route(ctx, shard_id="shard-ev-01", observed_ttfb_ms=92.0)
        # 4. delta_replicated + 5. fallback_triggered
        await adapter.replicate_delta(
            ctx,
            shard_id="shard-ev-01",
            key="item-1",
            value={"v": 1},
            origin_region="eu-central",
            vector_clock={"eu-central": 2, "eu-west": 1},
            timestamp_ms=1700000001000,
        )
        # 6. conflict_resolved
        await adapter.replicate_delta(
            ctx,
            shard_id="shard-ev-01",
            key="item-1",
            value={"v": 2},
            origin_region="eu-west",
            vector_clock={"eu-central": 1, "eu-west": 2},
            timestamp_ms=1700000002000,
        )
        # 7. region_failover
        adapter.failover_region(ctx, shard_id="shard-ev-01")

        emitted_kinds = {e["eventkind"] for e in adapter.emitter.events}
        assert emitted_kinds == VALID_EVENT_KINDS
        assert len(sink_events) == len(adapter.emitter.events)

        for event in adapter.emitter.events:
            _validate_event_against_schema(event, schema)
            assert verify_cloudevent_signature(event, signing_key) is True
            assert verify_cloudevent_signature(event, "wrong-key") is False

        # Tamper detection
        tampered = dict(adapter.emitter.events[0])
        tampered["data"] = {**tampered["data"], "status": "tampered"}
        assert verify_cloudevent_signature(tampered, signing_key) is False
        assert verify_cloudevent_signature({"specversion": "1.0"}, signing_key) is False

        with pytest.raises(ValidationError):
            CloudEventEmitter("")
        with pytest.raises(ValidationError):
            adapter.emitter.emit(
                event_kind="invalid_kind",
                tenant_id="t1",
                shard_id="s1",
                correlation_id="c1",
                data={},
            )
    finally:
        await adapter.close()


async def test_aiohttp_rest_api_endpoints(tmp_path: Path) -> None:
    async def flaky_peer(
        peer_url: str,
        region_id: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        if region_id == "us-west":
            raise RuntimeError("us-west unreachable")
        return {"status": "acked"}

    adapter = ActiveActiveMultiRegionGeoReplicationAdapter(
        db_path=tmp_path / "api.db",
        peer_transport=flaky_peer,
        max_retries=0,
    )
    app = create_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    headers_a = {
        "X-Tenant-Id": "tenant-api-a",
        "X-Subject-Id": "ops-bot",
        "X-Roles": "admin,operator",
        "X-Correlation-Id": "corr-api-1",
    }
    headers_viewer = {
        "X-Tenant-Id": "tenant-api-a",
        "X-Subject-Id": "viewer-bot",
        "X-Roles": "viewer",
    }
    headers_b = {
        "X-Tenant-Id": "tenant-api-b",
        "X-Subject-Id": "ops-b",
        "X-Roles": "admin",
    }

    async with TestClient(TestServer(app)) as client:
        # Health GET and HEAD
        resp_health = await client.get(f"{API_BASE_PATH}/health")
        assert resp_health.status == 200
        health_body = await resp_health.json()
        assert health_body["feature_id"] == FEATURE_ID

        resp_head = await client.head(f"{API_BASE_PATH}/health")
        assert resp_head.status == 200

        # Register shard
        resp_reg = await client.post(
            f"{API_BASE_PATH}/shards",
            headers=headers_a,
            json={
                "shard_id": "api-shard-1",
                "home_region": "us-east",
                "replica_regions": ["us-west"],
                "routing_policy": {"residency_zone": "US", "strict_residency": True},
            },
        )
        assert resp_reg.status == 201
        reg_body = await resp_reg.json()
        assert reg_body["shard"]["shard_id"] == "api-shard-1"

        # List and Get shard
        resp_list = await client.get(f"{API_BASE_PATH}/shards", headers=headers_viewer)
        assert resp_list.status == 200
        assert (await resp_list.json())["count"] == 1

        resp_get = await client.get(f"{API_BASE_PATH}/shards/api-shard-1", headers=headers_viewer)
        assert resp_get.status == 200

        # Cross-tenant IDOR -> 403
        resp_idor = await client.get(f"{API_BASE_PATH}/shards/api-shard-1", headers=headers_b)
        assert resp_idor.status == 403

        # Missing shard -> 404
        resp_404 = await client.get(f"{API_BASE_PATH}/shards/missing-99", headers=headers_a)
        assert resp_404.status == 404

        # Viewer denied on POST /shards -> 403
        resp_denied = await client.post(
            f"{API_BASE_PATH}/shards",
            headers=headers_viewer,
            json={"shard_id": "denied-1", "home_region": "us-east"},
        )
        assert resp_denied.status == 403

        # SSRF blocked on POST /shards -> 400
        resp_ssrf = await client.post(
            f"{API_BASE_PATH}/shards",
            headers=headers_a,
            json={
                "shard_id": "ssrf-shard",
                "home_region": "us-east",
                "replica_regions": ["us-west"],
                "peer_urls": {"us-west": "http://169.254.169.254/latest/meta-data"},
            },
        )
        assert resp_ssrf.status == 400
        assert (await resp_ssrf.json())["error"]["code"] == "SSRF_BLOCKED"

        # Invalid JSON -> 400
        resp_bad_json = await client.post(
            f"{API_BASE_PATH}/route",
            headers={**headers_a, "Content-Type": "application/json"},
            data="{broken",
        )
        assert resp_bad_json.status == 400

        # Resolve route -> 200
        resp_route = await client.post(
            f"{API_BASE_PATH}/route",
            headers=headers_viewer,
            json={"shard_id": "api-shard-1", "client_region": "us-east"},
        )
        assert resp_route.status == 200
        assert (await resp_route.json())["selected_region"] == "us-east"

        # Normal replicate -> 200
        resp_rep = await client.post(
            f"{API_BASE_PATH}/replicate",
            headers=headers_a,
            json={
                "shard_id": "api-shard-1",
                "key": "video:42",
                "value": {"bytes": 1024},
                "origin_region": "us-east",
            },
        )
        assert resp_rep.status == 200
        assert (await resp_rep.json())["degraded"] is False

        # Failover -> 200, then stale fencing epoch -> 409
        resp_fo = await client.post(
            f"{API_BASE_PATH}/failover",
            headers=headers_a,
            json={"shard_id": "api-shard-1", "reason": "drill"},
        )
        assert resp_fo.status == 200
        assert (await resp_fo.json())["new_lease_epoch"] == 2

        resp_stale = await client.post(
            f"{API_BASE_PATH}/replicate",
            headers=headers_a,
            json={
                "shard_id": "api-shard-1",
                "key": "video:42",
                "value": {"bytes": 512},
                "origin_region": "us-east",
                "fencing_epoch": 1,
            },
        )
        assert resp_stale.status == 409
        assert (await resp_stale.json())["error"]["code"] == "STALE_FENCING_TOKEN"

        # Degraded fallback over REST -> 503 with CORE_PROVIDER_UNAVAILABLE
        resp_reg2 = await client.post(
            f"{API_BASE_PATH}/shards",
            headers=headers_a,
            json={
                "shard_id": "api-shard-degraded",
                "home_region": "us-east",
                "replica_regions": ["us-west"],
                "peer_urls": {"us-west": "https://us-west.sync.supervideodownloader.example/delta"},
            },
        )
        assert resp_reg2.status == 201
        resp_deg = await client.post(
            f"{API_BASE_PATH}/replicate",
            headers=headers_a,
            json={
                "shard_id": "api-shard-degraded",
                "key": "video:99",
                "value": {"bytes": 2048},
                "origin_region": "us-east",
            },
        )
        assert resp_deg.status == 503
        deg_body = await resp_deg.json()
        assert deg_body["degraded"] is True
        assert deg_body["error"]["code"] == CORE_PROVIDER_UNAVAILABLE_CODE

        # Telemetry -> 200
        resp_tel = await client.get(f"{API_BASE_PATH}/telemetry", headers=headers_viewer)
        assert resp_tel.status == 200
        tel_body = await resp_tel.json()
        assert tel_body["shard_count"] == 2
        assert tel_body["degraded_spool_depth"] == 1
