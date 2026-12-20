"""Production pytest suite for R13-F60: R07 Transfer Telemetry & Cost BI."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch4.f60_telemetry_bi import (
    EVENT_TYPE,
    FEATURE_ID,
    REDACTED_PII_SENTINEL,
    TransferTelemetryBiService,
    detect_and_scrub_pii,
    sanitize_region_rollup,
)
from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
)


@pytest.fixture
def db(tmp_path: Path) -> Batch4SqliteDatabase:
    database = Batch4SqliteDatabase(
        tmp_path / "batch4_f60.sqlite3",
        signing_secret="test-signing-secret-f60",
    )
    yield database
    database.close()


@pytest.fixture
def service(db: Batch4SqliteDatabase) -> TransferTelemetryBiService:
    return TransferTelemetryBiService(db)


def test_detect_and_scrub_pii_patterns_and_forbidden_keys() -> None:
    attrs = {
        "service": "r07-transfer",
        "email": "alice@example.com",
        "note_with_email": "contact bob.smith@corp.io ASAP",
        "client_addr": "192.168.1.42",
        "ip": "10.0.0.1",
        "user_email": "charlie@domain.org",
        "phone": "+1-555-0100",
        "ssn": "123-45-6789",
        "tax_ref": "id=987-65-4321",
        "authorization": "Basic xyz",
        "header_val": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "region": "us-east-1",
    }
    sanitized, redacted = detect_and_scrub_pii(attrs)

    assert sanitized["service"] == "r07-transfer"
    assert sanitized["region"] == "us-east-1"
    expected_redacted = {
        "email",
        "note_with_email",
        "client_addr",
        "ip",
        "user_email",
        "phone",
        "ssn",
        "tax_ref",
        "authorization",
        "header_val",
    }
    assert set(redacted) == expected_redacted
    for key in expected_redacted:
        assert sanitized[key] == REDACTED_PII_SENTINEL


def test_sanitize_region_rollup_cardinality_cap() -> None:
    existing = {"us-east-1", "eu-west-1"}
    assert (
        sanitize_region_rollup(
            "  US-EAST-1 ", existing_regions=existing, max_cardinality=2
        )
        == "us-east-1"
    )
    assert (
        sanitize_region_rollup(
            "ap-south-1", existing_regions=existing, max_cardinality=2
        )
        == "other_rollup"
    )
    assert (
        sanitize_region_rollup(
            "ap-south-1", existing_regions=existing, max_cardinality=3
        )
        == "ap-south-1"
    )
    with pytest.raises(DomainValidationError):
        sanitize_region_rollup("   ", existing_regions=existing, max_cardinality=3)


def test_create_stream_validation_and_idempotency(
    db: Batch4SqliteDatabase, service: TransferTelemetryBiService
) -> None:
    with pytest.raises(DomainValidationError):
        service.create_stream("tenant-a", "actor-1", project_key="   ")
    with pytest.raises(DomainValidationError):
        service.create_stream(
            "tenant-a", "actor-1", project_key="proj", rate_per_gb_usd=-0.01
        )
    with pytest.raises(DomainValidationError):
        service.create_stream(
            "tenant-a", "actor-1", project_key="proj", max_label_cardinality=0
        )
    with pytest.raises(DomainValidationError):
        service.create_stream(
            "tenant-a", "actor-1", project_key="proj", max_label_cardinality=501
        )
    with pytest.raises(DomainValidationError):
        service.create_stream(
            "tenant-a", "actor-1", project_key="proj", anomaly_threshold_gb=0.0
        )

    status1, stream1 = service.create_stream(
        "tenant-a",
        "actor-1",
        project_key="media-cdn",
        rate_per_gb_usd=0.05,
        max_label_cardinality=10,
        anomaly_threshold_gb=50.0,
        idempotency_key="idem-stream-1",
    )
    assert status1 == 201
    assert stream1["project_key"] == "media-cdn"
    assert stream1["version"] == 1

    # Idempotent replay returns exact same status & body without duplicating rows
    status2, stream2 = service.create_stream(
        "tenant-a",
        "actor-1",
        project_key="media-cdn",
        rate_per_gb_usd=0.05,
        max_label_cardinality=10,
        anomaly_threshold_gb=50.0,
        idempotency_key="idem-stream-1",
    )
    assert status2 == 201
    assert stream2["stream_bi_id"] == stream1["stream_bi_id"]
    assert len(service.list_streams("tenant-a")) == 1

    # Reusing same idempotency key with different payload fails with IDEMPOTENCY_CONFLICT
    with pytest.raises(DomainValidationError) as exc_info:
        service.create_stream(
            "tenant-a",
            "actor-1",
            project_key="different-project",
            rate_per_gb_usd=0.05,
            max_label_cardinality=10,
            anomaly_threshold_gb=50.0,
            idempotency_key="idem-stream-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert len(events) == 1
    assert events[0]["type"] == EVENT_TYPE
    assert events[0]["data"]["action"] == "stream_created"


def test_ingest_span_pii_scrubbing_and_strict_rejection(
    service: TransferTelemetryBiService,
) -> None:
    _, stream = service.create_stream("tenant-a", "actor-1", project_key="otel-pipe")
    sid = stream["stream_bi_id"]

    # Default mode: scrub PII and ingest
    updated = service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="us-east-1",
        bytes_egress=2_000_000_000,
        latency_ms=42.5,
        expected_version=1,
        attributes={
            "email": "leak@example.com",
            "token": "Bearer secret-jwt",
            "protocol": "quic",
        },
        reject_on_pii=False,
    )
    assert updated["version"] == 2
    assert updated["total_spans"] == 1
    assert updated["latest_span"]["attributes"]["email"] == REDACTED_PII_SENTINEL
    assert updated["latest_span"]["attributes"]["token"] == REDACTED_PII_SENTINEL
    assert updated["latest_span"]["attributes"]["protocol"] == "quic"
    assert set(updated["latest_span"]["redacted_pii_keys"]) == {"email", "token"}

    # Strict mode: reject_on_pii=True raises PII_IN_SPAN_REJECTED and does not mutate state
    with pytest.raises(DomainValidationError) as exc_info:
        service.ingest_span(
            "tenant-a",
            "actor-1",
            sid,
            region_rollup="us-east-1",
            bytes_egress=1_000_000_000,
            latency_ms=10.0,
            expected_version=2,
            attributes={"client": "203.0.113.5"},
            reject_on_pii=True,
        )
    assert exc_info.value.code == "PII_IN_SPAN_REJECTED"
    assert service.get_stream("tenant-a", sid)["version"] == 2
    assert len(service.list_spans("tenant-a", sid)) == 1


def test_ingest_span_cardinality_cap_r38_anomaly_and_cost_bi_report(
    service: TransferTelemetryBiService,
) -> None:
    _, stream = service.create_stream(
        "tenant-a",
        "actor-1",
        project_key="global-egress",
        rate_per_gb_usd=0.05,
        max_label_cardinality=2,
        anomaly_threshold_gb=50.0,
    )
    sid = stream["stream_bi_id"]

    # Span 1: us-east-1, 10 GB -> $0.50, no anomaly
    s1 = service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="us-east-1",
        bytes_egress=10_000_000_000,
        latency_ms=20.0,
        expected_version=1,
    )
    assert s1["latest_span"]["region_rollup"] == "us-east-1"
    assert s1["latest_span"]["cost_usd"] == pytest.approx(0.5)
    assert s1["latest_span"]["anomaly_flagged"] is False

    # Span 2: eu-west-1, 60 GB -> $3.00, R38 anomaly flagged (>= 50 GB)
    s2 = service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="eu-west-1",
        bytes_egress=60_000_000_000,
        latency_ms=80.0,
        expected_version=2,
    )
    assert s2["latest_span"]["region_rollup"] == "eu-west-1"
    assert s2["latest_span"]["cost_usd"] == pytest.approx(3.0)
    assert s2["latest_span"]["anomaly_flagged"] is True
    assert s2["anomalies_detected"] == 1

    # Span 3: ap-south-1 exceeds max_label_cardinality=2 -> rolled into other_rollup
    s3 = service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="ap-south-1",
        bytes_egress=20_000_000_000,
        latency_ms=120.0,
        expected_version=3,
    )
    assert s3["latest_span"]["region_rollup"] == "other_rollup"
    assert s3["latest_span"]["cost_usd"] == pytest.approx(1.0)
    assert s3["latest_span"]["anomaly_flagged"] is False

    # Span 4: existing region us-east-1 stays us-east-1, latency avg updates
    s4 = service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="us-east-1",
        bytes_egress=50_000_000_000,
        latency_ms=40.0,
        expected_version=4,
    )
    assert s4["latest_span"]["region_rollup"] == "us-east-1"
    assert s4["latest_span"]["anomaly_flagged"] is True
    assert s4["anomalies_detected"] == 2

    report = service.compute_cost_bi_report("tenant-a", sid)
    assert report["stream_bi_id"] == sid
    assert report["project_key"] == "global-egress"
    assert report["total_egress_bytes"] == 140_000_000_000
    assert report["total_cost_usd"] == pytest.approx(7.0)
    assert report["anomalies_detected"] == 2

    by_region = {item["region_rollup"]: item for item in report["by_region"]}
    assert set(by_region.keys()) == {"us-east-1", "eu-west-1", "other_rollup"}
    assert by_region["us-east-1"]["span_count"] == 2
    assert by_region["us-east-1"]["bytes_egress"] == 60_000_000_000
    assert by_region["us-east-1"]["cost_usd"] == pytest.approx(3.0)
    assert by_region["us-east-1"]["avg_latency_ms"] == pytest.approx(30.0)
    assert by_region["us-east-1"]["anomaly_count"] == 1

    assert by_region["eu-west-1"]["span_count"] == 1
    assert by_region["eu-west-1"]["cost_usd"] == pytest.approx(3.0)
    assert by_region["eu-west-1"]["anomaly_count"] == 1

    assert by_region["other_rollup"]["span_count"] == 1
    assert by_region["other_rollup"]["bytes_egress"] == 20_000_000_000
    assert by_region["other_rollup"]["cost_usd"] == pytest.approx(1.0)
    assert by_region["other_rollup"]["avg_latency_ms"] == pytest.approx(120.0)
    assert by_region["other_rollup"]["anomaly_count"] == 0


def test_optimistic_lock_conflict_and_negative_inputs(
    service: TransferTelemetryBiService,
) -> None:
    _, stream = service.create_stream("tenant-a", "actor-1", project_key="lock-test")
    sid = stream["stream_bi_id"]

    with pytest.raises(DomainValidationError):
        service.ingest_span(
            "tenant-a",
            "actor-1",
            sid,
            region_rollup="us-east-1",
            bytes_egress=-1,
            latency_ms=5.0,
            expected_version=1,
        )
    with pytest.raises(DomainValidationError):
        service.ingest_span(
            "tenant-a",
            "actor-1",
            sid,
            region_rollup="us-east-1",
            bytes_egress=100,
            latency_ms=-0.5,
            expected_version=1,
        )

    service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="us-east-1",
        bytes_egress=1_000_000,
        latency_ms=5.0,
        expected_version=1,
    )

    with pytest.raises(OptimisticLockError) as exc_info:
        service.ingest_span(
            "tenant-a",
            "actor-1",
            sid,
            region_rollup="us-east-1",
            bytes_egress=1_000_000,
            latency_ms=5.0,
            expected_version=1,
        )
    assert exc_info.value.current_version == 2

    with pytest.raises(OptimisticLockError) as del_exc:
        service.delete_stream("tenant-a", "actor-1", sid, expected_version=1)
    assert del_exc.value.current_version == 2


def test_cross_tenant_isolation(service: TransferTelemetryBiService) -> None:
    _, stream = service.create_stream("tenant-a", "actor-a", project_key="isolated")
    sid = stream["stream_bi_id"]

    assert service.list_streams("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_stream("tenant-b", sid)
    with pytest.raises(ResourceNotFoundError):
        service.list_spans("tenant-b", sid)
    with pytest.raises(ResourceNotFoundError):
        service.compute_cost_bi_report("tenant-b", sid)
    with pytest.raises(ResourceNotFoundError):
        service.ingest_span(
            "tenant-b",
            "actor-b",
            sid,
            region_rollup="us-east-1",
            bytes_egress=500,
            latency_ms=1.0,
            expected_version=1,
        )
    with pytest.raises(ResourceNotFoundError):
        service.delete_stream("tenant-b", "actor-b", sid, expected_version=1)


def test_cascading_delete_preserves_usage_ledger(
    db: Batch4SqliteDatabase, service: TransferTelemetryBiService
) -> None:
    _, stream = service.create_stream("tenant-a", "actor-1", project_key="billing-keep")
    sid = stream["stream_bi_id"]

    service.ingest_span(
        "tenant-a",
        "actor-1",
        sid,
        region_rollup="us-west-2",
        bytes_egress=5_000_000_000,
        latency_ms=15.0,
        expected_version=1,
    )
    assert len(service.list_spans("tenant-a", sid)) == 1

    res = service.delete_stream("tenant-a", "actor-1", sid, expected_version=2)
    assert res == {"deleted": True, "stream_bi_id": sid}

    with pytest.raises(ResourceNotFoundError):
        service.get_stream("tenant-a", sid)
    assert service.list_streams("tenant-a") == []

    # Child spans deleted in SQLite
    remaining_spans = db.conn.execute(
        "SELECT COUNT(*) AS c FROM svd_b4_telemetry_spans WHERE stream_bi_id = ?",
        (sid,),
    ).fetchone()
    assert int(remaining_spans["c"]) == 0

    # Usage ledger remains immutable and intact
    usage = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert usage["bytes_transferred"] == 5_000_000_000
    assert usage["units_consumed"] == 2

    # CloudEvent recorded for deletion
    events = db.list_cloudevents(tenant_id="tenant-a")
    actions = [ev["data"]["action"] for ev in events]
    assert "stream_deleted" in actions


def test_rate_limit_exceeded_429(db: Batch4SqliteDatabase) -> None:
    limiter = TenantTokenBucketLimiter(
        capacity=2.0, refill_per_second=0.0, clock=lambda: 100.0
    )
    svc = TransferTelemetryBiService(db, limiter=limiter)

    _, stream = svc.create_stream("tenant-rl", "actor-1", project_key="rl-proj")
    sid = stream["stream_bi_id"]
    svc.ingest_span(
        "tenant-rl",
        "actor-1",
        sid,
        region_rollup="us-east-1",
        bytes_egress=1_000,
        latency_ms=1.0,
        expected_version=1,
    )

    with pytest.raises(RateLimitExceededError) as exc_info:
        svc.ingest_span(
            "tenant-rl",
            "actor-1",
            sid,
            region_rollup="us-east-1",
            bytes_egress=1_000,
            latency_ms=1.0,
            expected_version=2,
        )
    assert exc_info.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_info.value.retry_after_seconds >= 1
