"""Comprehensive pytest suite for R13-F79 Open-Weight AI Model Research & Unit Economics Router."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch8.f79_open_weight_router import OpenWeightRouterService
from core.prod_batch8.repositories import (
    AdaptiveTenantRateLimiter,
    Batch8SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
    hmac_sha256_hex,
)


@pytest.fixture()
def router_env(tmp_path: Path) -> tuple[Batch8SqliteDatabase, OpenWeightRouterService]:
    db = Batch8SqliteDatabase(
        tmp_path / "batch8_f79.sqlite3",
        signing_secret="test-signing-secret-f79",
        encryption_key="test-encryption-key-f79",
    )
    return db, OpenWeightRouterService(db)


def test_seed_default_matrix_is_idempotent(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    db, svc = router_env
    first = svc.seed_default_matrix(tenant_id="tenant-a", actor_id="alice")
    second = svc.seed_default_matrix(tenant_id="tenant-a", actor_id="alice")

    assert len(first) == 7
    assert len(second) == 7
    assert {m["model_name"] for m in first} == {
        "Qwen3.5-4B",
        "SigLIP-2 Base",
        "SigLIP-2 SO400M",
        "Whisper-tiny",
        "Moonshine-tiny",
        "Toto 2.0 22M",
        "Qwen3-Embedding-0.6B",
    }
    assert all(m["commercial_allowed"] is True for m in first)
    assert all(m["quarantine_reason"] is None for m in first)
    assert [m["model_id"] for m in first] == [m["model_id"] for m in second]

    all_models = svc.list_models(tenant_id="tenant-a")
    assert len(all_models) == 7

    with db.connect() as conn:
        usage_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b8_usage_ledger WHERE tenant_id = ? AND feature_id = 'R13-F79'",
            ("tenant-a",),
        ).fetchone()[0]
    assert usage_count == 7


@pytest.mark.parametrize(
    ("model_name", "weight_license"),
    [
        ("JinaCLIP-v2", "Apache-2.0"),
        ("jinaclip-v2", "MIT"),
        ("Jina Reranker v3.5", "Apache-2.0"),
        ("TimesFM 3.0", "Apache-2.0"),
        ("CustomEmbed-1B", "CC BY-NC 4.0"),
        ("ResearchVLM-7B", "Non-Commercial Research License"),
        ("PropModel-2B", "Proprietary-NC"),
        ("UnknownLic-1B", "GPL-3.0"),
    ],
)
def test_quarantine_enforcement_and_routing_block(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
    model_name: str,
    weight_license: str,
) -> None:
    _db, svc = router_env
    status, model = svc.register_model(
        tenant_id="tenant-q",
        actor_id="bob",
        model_name=model_name,
        modality="Multimodal Embed",
        params_label="1B",
        weight_license=weight_license,
        vram_profile="L4 / 4 GB ONNX FP16",
        deployment_tier="balanced_cloud_l4",
        cost_per_1k_transfers_usd=0.07,
    )
    assert status == 201
    assert model["commercial_allowed"] is False
    assert isinstance(model["quarantine_reason"], str) and model["quarantine_reason"]

    commercial_only = svc.list_models(tenant_id="tenant-q", include_quarantined=False)
    assert commercial_only == []

    with pytest.raises(DomainValidationError) as exc_info:
        svc.route_workload(
            tenant_id="tenant-q",
            actor_id="bob",
            model_id=model["model_id"],
            combo_profile="balanced_cloud_l4",
            workload_transfers=1000,
            tier_revenue_usd=12.0,
        )
    assert exc_info.value.code == "QUARANTINED_MODEL"


def test_unit_economics_and_hmac_signature(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    db, svc = router_env
    seeded = svc.seed_default_matrix(tenant_id="tenant-e", actor_id="carol")
    by_name = {m["model_name"]: m for m in seeded}

    desktop_model = by_name["Qwen3.5-4B"]
    desktop_dec = svc.route_workload(
        tenant_id="tenant-e",
        actor_id="carol",
        model_id=desktop_model["model_id"],
        combo_profile="desktop_cpu",
        workload_transfers=5000,
        tier_revenue_usd=12.0,
    )
    assert desktop_dec["estimated_cost_usd"] == 0.0
    assert desktop_dec["gross_margin_pct"] == 100.0

    cloud_model = by_name["SigLIP-2 SO400M"]
    cloud_dec = svc.route_workload(
        tenant_id="tenant-e",
        actor_id="carol",
        model_id=cloud_model["model_id"],
        combo_profile="balanced_cloud_l4",
        workload_transfers=1000,
        tier_revenue_usd=12.0,
    )
    assert 0.04 <= cloud_dec["estimated_cost_usd"] <= 0.09
    assert cloud_dec["estimated_cost_usd"] == 0.06
    assert cloud_dec["gross_margin_pct"] >= 95.0
    assert cloud_dec["gross_margin_pct"] == 99.5

    expected_payload = (
        f"{cloud_dec['decision_id']}|tenant-e|{cloud_model['model_id']}|"
        f"balanced_cloud_l4|1000|{cloud_dec['estimated_cost_usd']:.6f}|"
        f"{cloud_dec['gross_margin_pct']:.2f}|{cloud_dec['created_at']}"
    )
    assert cloud_dec["signature_hmac"] == hmac_sha256_hex(
        db.signing_secret, expected_payload
    )

    fetched = svc.get_model(tenant_id="tenant-e", model_id=cloud_model["model_id"])
    assert len(fetched["routing_decisions"]) == 1
    assert fetched["routing_decisions"][0]["decision_id"] == cloud_dec["decision_id"]


def test_route_workload_validation_errors(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    _db, svc = router_env
    seeded = svc.seed_default_matrix(tenant_id="tenant-v", actor_id="dave")
    model_id = seeded[0]["model_id"]

    with pytest.raises(DomainValidationError) as bad_profile:
        svc.route_workload(
            tenant_id="tenant-v",
            actor_id="dave",
            model_id=model_id,
            combo_profile="invalid_gpu_tier",
            workload_transfers=100,
        )
    assert bad_profile.value.code == "INVALID_COMBO_PROFILE"

    with pytest.raises(DomainValidationError) as bad_count:
        svc.route_workload(
            tenant_id="tenant-v",
            actor_id="dave",
            model_id=model_id,
            combo_profile="desktop_cpu",
            workload_transfers=0,
        )
    assert bad_count.value.code == "INVALID_WORKLOAD_TRANSFERS"


def test_idempotency_replay_and_conflict(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    _db, svc = router_env
    status1, m1 = svc.register_model(
        tenant_id="tenant-i",
        actor_id="eve",
        model_name="FastEmbed-Mini",
        modality="Local Text Embed",
        params_label="33M",
        weight_license="MIT",
        vram_profile="CPU / <1 GB ONNX",
        deployment_tier="desktop_cpu",
        cost_per_1k_transfers_usd=0.0,
        idempotency_key="idem-key-1",
    )
    status2, m2 = svc.register_model(
        tenant_id="tenant-i",
        actor_id="eve",
        model_name="FastEmbed-Mini",
        modality="Local Text Embed",
        params_label="33M",
        weight_license="MIT",
        vram_profile="CPU / <1 GB ONNX",
        deployment_tier="desktop_cpu",
        cost_per_1k_transfers_usd=0.0,
        idempotency_key="idem-key-1",
    )
    assert status1 == 201
    assert status2 == 201
    assert m1["model_id"] == m2["model_id"]

    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_model(
            tenant_id="tenant-i",
            actor_id="eve",
            model_name="Different-Model",
            modality="Local Text Embed",
            params_label="33M",
            weight_license="MIT",
            vram_profile="CPU / <1 GB ONNX",
            deployment_tier="desktop_cpu",
            cost_per_1k_transfers_usd=0.0,
            idempotency_key="idem-key-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_update_and_conflict(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    _db, svc = router_env
    _status, model = svc.register_model(
        tenant_id="tenant-o",
        actor_id="frank",
        model_name="AudioLite-10M",
        modality="Micro Audio Indexer",
        params_label="10M",
        weight_license="BSD-3-Clause",
        vram_profile="CPU / <1 GB",
        deployment_tier="desktop_cpu",
        cost_per_1k_transfers_usd=0.0,
    )
    updated = svc.update_model(
        tenant_id="tenant-o",
        actor_id="frank",
        model_id=model["model_id"],
        expected_version=1,
        cost_per_1k_transfers_usd=0.04,
        deployment_tier="enterprise_a40",
        vram_profile="A40 / 8 GB FP16",
    )
    assert updated["version"] == 2
    assert updated["cost_per_1k_transfers_usd"] == 0.04
    assert updated["deployment_tier"] == "enterprise_a40"
    assert updated["vram_profile"] == "A40 / 8 GB FP16"

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_model(
            tenant_id="tenant-o",
            actor_id="frank",
            model_id=model["model_id"],
            expected_version=1,
            cost_per_1k_transfers_usd=0.09,
        )
    assert exc_info.value.current_version == 2
    assert exc_info.value.code == "OPTIMISTIC_LOCK_CONFLICT"


def test_cross_tenant_isolation(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    _db, svc = router_env
    seeded = svc.seed_default_matrix(tenant_id="tenant-alpha", actor_id="alice")
    target_id = seeded[0]["model_id"]

    assert svc.list_models(tenant_id="tenant-beta") == []

    with pytest.raises(ResourceNotFoundError):
        svc.get_model(tenant_id="tenant-beta", model_id=target_id)

    with pytest.raises(ResourceNotFoundError):
        svc.update_model(
            tenant_id="tenant-beta",
            actor_id="mallory",
            model_id=target_id,
            expected_version=1,
            cost_per_1k_transfers_usd=0.5,
        )

    with pytest.raises(ResourceNotFoundError):
        svc.route_workload(
            tenant_id="tenant-beta",
            actor_id="mallory",
            model_id=target_id,
            combo_profile="desktop_cpu",
            workload_transfers=100,
        )

    with pytest.raises(ResourceNotFoundError):
        svc.delete_model(
            tenant_id="tenant-beta", actor_id="mallory", model_id=target_id
        )


def test_hard_cascading_delete_and_cloudevents(
    router_env: tuple[Batch8SqliteDatabase, OpenWeightRouterService],
) -> None:
    db, svc = router_env
    seeded = svc.seed_default_matrix(tenant_id="tenant-d", actor_id="grace")
    model_id = seeded[2]["model_id"]  # SigLIP-2 SO400M

    svc.route_workload(
        tenant_id="tenant-d",
        actor_id="grace",
        model_id=model_id,
        combo_profile="balanced_cloud_l4",
        workload_transfers=1000,
    )
    svc.route_workload(
        tenant_id="tenant-d",
        actor_id="grace",
        model_id=model_id,
        combo_profile="desktop_cpu",
        workload_transfers=2000,
    )

    result = svc.delete_model(tenant_id="tenant-d", actor_id="grace", model_id=model_id)
    assert result["deleted"] is True
    assert result["cascaded_decisions"] == 2

    with pytest.raises(ResourceNotFoundError):
        svc.get_model(tenant_id="tenant-d", model_id=model_id)

    with db.connect() as conn:
        remaining_decisions = conn.execute(
            "SELECT COUNT(*) FROM svd_b8_f79_routing_decisions WHERE model_id = ?",
            (model_id,),
        ).fetchone()[0]
        event_types = [
            r[0]
            for r in conn.execute(
                "SELECT event_type FROM svd_b8_cloudevents_outbox WHERE tenant_id = ?",
                ("tenant-d",),
            ).fetchall()
        ]

    assert remaining_decisions == 0
    assert "svd.b8.f79.model.registered" in event_types
    assert "svd.b8.f79.workload.routed" in event_types
    assert "svd.b8.f79.model.deleted" in event_types


def test_rate_limiter_and_circuit_breaker(tmp_path: Path) -> None:
    db = Batch8SqliteDatabase(
        tmp_path / "batch8_f79_rl.sqlite3",
        signing_secret="secret",
        encryption_key="key",
        rate_limiter=AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.0),
        circuit_breaker=SlidingWindowCircuitBreaker(failure_threshold=1),
    )
    svc = OpenWeightRouterService(db)

    svc.list_models(tenant_id="tenant-rl")
    with pytest.raises(RateLimitExceededError):
        svc.list_models(tenant_id="tenant-rl")

    db.circuit_breaker.record_failure("tenant-cb")
    with pytest.raises(CircuitOpenError):
        svc.list_models(tenant_id="tenant-cb")
