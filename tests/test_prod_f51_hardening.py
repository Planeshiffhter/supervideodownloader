import pytest
from core.prod_batch3.f51_geo_egress import (
    GeoRoutedEgressService,
    optimize_egress_route,
)
from core.prod_batch3.repositories import Batch3SqliteDatabase, DomainValidationError


@pytest.fixture
def db(tmp_path):
    db = Batch3SqliteDatabase(
        tmp_path / "fixture.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    yield db
    db.close()


def create(db, url="https://sidecar.example.test/health"):
    return GeoRoutedEgressService(db).create_binding(
        "a",
        "owner",
        sidecar_url=url,
        target_region="us-east",
        allowed_regions=["us-east"],
    )[1]


def test_creation_not_live(db):
    row = create(db)
    assert row["status"] != "active"
    assert not row["gain_sla_met"]
    assert row["estimated_gain_pct"] == 0


@pytest.mark.parametrize(
    "url",
    [
        "https://user:secret@sidecar.example.test/health",
        "https://sidecar.example.test/health?token=secret",
    ],
)
def test_sensitive_url(db, url):
    with pytest.raises(DomainValidationError):
        create(db, url)


@pytest.mark.parametrize("latency", [float("nan"), float("inf"), True])
def test_invalid_metrics(db, latency):
    row = create(db)
    with pytest.raises(DomainValidationError):
        GeoRoutedEgressService(db).record_egress_telemetry(
            "a",
            "owner",
            row["binding_id"],
            expected_version=1,
            observed_latency_ms=latency,
            observed_throughput_mbps=3,
        )


def test_failure_stays_blocked(db):
    row = create(db)
    failed = GeoRoutedEgressService(db).record_egress_telemetry(
        "a",
        "owner",
        row["binding_id"],
        expected_version=1,
        observed_latency_ms=0,
        observed_throughput_mbps=0,
        sidecar_failed=True,
    )
    assert failed["route_mode"] != "direct_tls_fallback"
    assert not failed["gain_sla_met"]


def test_outbox_rollback(db, monkeypatch):
    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(db)
    assert GeoRoutedEgressService(db).list_bindings("a") == []


async def test_remote_probe_disabled(db):
    row = create(db)
    with pytest.raises(DomainValidationError):
        await GeoRoutedEgressService(db).probe_sidecar_http(
            "a", "owner", row["binding_id"], expected_version=1
        )


def test_no_route_selection_or_switch(db):
    row = create(db)
    svc = GeoRoutedEgressService(db)
    with pytest.raises(DomainValidationError):
        optimize_egress_route(
            allowed_regions=["us-east"],
            candidate_metrics={"us-east": {"latency_ms": 5, "throughput_mbps": 10}},
        )
    with pytest.raises(DomainValidationError):
        svc.record_egress_telemetry(
            "a",
            "owner",
            row["binding_id"],
            expected_version=1,
            observed_latency_ms=1,
            observed_throughput_mbps=2,
            switch_region="us-east",
        )
    assert svc.get_binding("a", row["binding_id"])["version"] == 1


def test_fixed_region_policy_review(db):
    from core.prod_batch3.f51_policy_review import PolicyReview, RegionPolicy
    from core.prod_batch3.repositories import ResourceNotFoundError

    policy = RegionPolicy("us-east", ["us-east", "eu-central"])
    svc = PolicyReview(db, policy)
    status, matched = svc.create(
        "a", "owner", declared_region="us-east", request_key="one"
    )
    assert status == 201 and matched["policy_matches"]
    assert (
        not matched["transport_authorized"]
        and not matched["physical_location_verified"]
    )
    assert svc.create("a", "owner", declared_region="us-east", request_key="one") == (
        200,
        matched,
    )
    assert not svc.create(
        "a", "owner", declared_region="eu-central", request_key="two"
    )[1]["policy_matches"]
    assert not svc.create(
        "a", "owner", declared_region="xx-other", request_key="three"
    )[1]["policy_matches"]
    with pytest.raises(DomainValidationError):
        svc.create("a", "owner", declared_region="eu-central", request_key="one")
    for tenant, actor in [("a", "other"), ("b", "owner")]:
        with pytest.raises(ResourceNotFoundError):
            svc.get(tenant, actor, matched["review_id"])
    changed = PolicyReview(db, RegionPolicy("us-east", ["eu-central"]))
    stale = changed.get("a", "owner", matched["review_id"])
    assert not stale["current_policy"] and not stale["policy_matches"]
    with pytest.raises(DomainValidationError):
        changed.create("a", "owner", declared_region="us-east", request_key="one")
    assert not changed.create(
        "a", "owner", declared_region="us-east", request_key="new"
    )[1]["policy_matches"]


@pytest.mark.parametrize(
    "region,allowed",
    [
        (None, ["us-east"]),
        ("us-east", []),
        ("us-east", ["bad"]),
        ("us-east", ["us-east", "us-east"]),
    ],
)
def test_missing_or_invalid_operator_policy(region, allowed):
    from core.prod_batch3.f51_policy_review import RegionPolicy

    with pytest.raises(DomainValidationError):
        RegionPolicy(region, allowed)


def test_legacy_replay_cannot_resurrect_deleted_binding(db):
    from core.prod_batch3.repositories import ResourceNotFoundError

    svc = GeoRoutedEgressService(db)
    fields = dict(
        sidecar_url="https://sidecar.example.test/health",
        target_region="us-east",
        allowed_regions=["us-east"],
        idempotency_key="one",
    )
    initial = svc.create_binding("a", "owner", **fields)
    assert svc.create_binding("a", "owner", **fields) == initial
    svc.delete_binding("a", "owner", initial[1]["binding_id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        svc.create_binding("a", "owner", **fields)
