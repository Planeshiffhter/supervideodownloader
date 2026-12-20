"""Tests for R13-F68 (Air-Gapped On-Prem Transfer Node)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch6.f68_airgap_node import SUPPORTED_REGIMES, AirGappedNodeService
from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


@pytest.fixture()
def airgap_env(tmp_path: Path) -> tuple[Batch6SqliteDatabase, AirGappedNodeService]:
    db = Batch6SqliteDatabase(
        tmp_path / "b6_f68.sqlite3",
        signing_secret="test-f68-signing-secret-key",
        encryption_key="test-f68-encryption-master-key",
    )
    return db, AirGappedNodeService(db)


def test_supported_regimes_constant() -> None:
    assert SUPPORTED_REGIMES == {"TPN_HIPAA", "TPN_GOLD", "HIPAA_AIRGAP", "GOV_SECRET"}


def test_node_crud_idempotency_locking_and_isolation(
    airgap_env: tuple[Batch6SqliteDatabase, AirGappedNodeService],
) -> None:
    db, svc = airgap_env

    status, node = svc.create_node(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="studio-node-01",
        compliance_regime="TPN_GOLD",
        k8s_namespace="svd-airgap-prod",
        idempotency_key="idem-node-1",
    )
    assert status == 201
    assert node["allow_cloud_egress"] is False
    assert node["compliance_regime"] == "TPN_GOLD"
    assert node["version"] == 1

    # Idempotency replay returns identical response without duplicate row.
    replay_status, replay_node = svc.create_node(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="studio-node-01",
        compliance_regime="TPN_GOLD",
        k8s_namespace="svd-airgap-prod",
        idempotency_key="idem-node-1",
    )
    assert replay_status == 201
    assert replay_node == node
    assert len(svc.list_nodes(tenant_id="tenant-a")) == 1

    # Idempotency conflict with different payload.
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_node(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="studio-node-02",
            compliance_regime="TPN_GOLD",
            k8s_namespace="svd-airgap-prod",
            idempotency_key="idem-node-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    # Tenant isolation.
    assert svc.list_nodes(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_node(tenant_id="tenant-b", node_id=node["node_id"])

    # Update + optimistic lock conflict.
    updated = svc.update_node(
        tenant_id="tenant-a",
        actor_id="actor-1",
        node_id=node["node_id"],
        expected_version=1,
        name="studio-node-01-renamed",
        k8s_namespace="svd-airgap-stage",
        status="maintenance",
    )
    assert updated["version"] == 2
    assert updated["name"] == "studio-node-01-renamed"
    assert updated["status"] == "maintenance"

    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.update_node(
            tenant_id="tenant-a",
            actor_id="actor-1",
            node_id=node["node_id"],
            expected_version=1,
            name="stale-write",
        )
    assert lock_exc.value.current_version == 2

    # Register a bundle, then test cascading delete with stale lock then valid lock.
    svc.register_bundle(
        tenant_id="tenant-a",
        actor_id="actor-1",
        node_id=node["node_id"],
        image_ref="registry.local/svd-node:v1.4.0",
        image_sha256=SHA_A,
        helm_chart_version="1.4.0",
    )

    with pytest.raises(OptimisticLockError):
        svc.delete_node(
            tenant_id="tenant-a",
            actor_id="actor-1",
            node_id=node["node_id"],
            expected_version=1,
        )

    deleted = svc.delete_node(
        tenant_id="tenant-a",
        actor_id="actor-1",
        node_id=node["node_id"],
        expected_version=2,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_bundles"] == 1

    with pytest.raises(ResourceNotFoundError):
        svc.get_node(tenant_id="tenant-a", node_id=node["node_id"])

    with db.connect() as conn:
        bundle_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b6_airgap_bundles WHERE node_id = ?",
            (node["node_id"],),
        ).fetchone()["cnt"]
        events = conn.execute(
            "SELECT event_type FROM svd_b6_cloudevents_outbox WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchall()
    assert bundle_count == 0
    event_types = {row["event_type"] for row in events}
    assert "svd.r13_f68.node.created" in event_types
    assert "svd.r13_f68.bundle.registered" in event_types
    assert "svd.r13_f68.node.deleted" in event_types


def test_airgap_egress_and_validation_guards(
    airgap_env: tuple[Batch6SqliteDatabase, AirGappedNodeService],
) -> None:
    _, svc = airgap_env

    with pytest.raises(DomainValidationError) as egress_exc:
        svc.create_node(
            tenant_id="tenant-sec",
            actor_id="actor-sec",
            name="bad-node",
            allow_cloud_egress=True,
        )
    assert egress_exc.value.code == "AIRGAP_EGRESS_FORBIDDEN"

    with pytest.raises(DomainValidationError) as regime_exc:
        svc.create_node(
            tenant_id="tenant-sec",
            actor_id="actor-sec",
            name="bad-regime",
            compliance_regime="PUBLIC_CLOUD",
        )
    assert regime_exc.value.code == "INVALID_COMPLIANCE_REGIME"

    with pytest.raises(DomainValidationError) as ns_exc:
        svc.create_node(
            tenant_id="tenant-sec",
            actor_id="actor-sec",
            name="bad-ns",
            k8s_namespace="Invalid_Namespace",
        )
    assert ns_exc.value.code == "INVALID_NAMESPACE"


@pytest.mark.parametrize(
    "public_ref",
    [
        "ghcr.io/acme/svd-node:v1.4.0",
        "docker.io/library/alpine:3.19",
        "index.docker.io/library/nginx:latest",
        "gcr.io/my-proj/svd-node:1.0",
        "us.gcr.io/my-proj/svd-node:1.0",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/svd-node:1.0",
        "myreg.azurecr.io/svd-node:1.0",
        "alpine:latest",
    ],
)
def test_public_registry_blocked(
    airgap_env: tuple[Batch6SqliteDatabase, AirGappedNodeService],
    public_ref: str,
) -> None:
    _, svc = airgap_env
    _, node = svc.create_node(
        tenant_id="tenant-reg",
        actor_id="actor-reg",
        name="airgap-reg-node",
    )
    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_bundle(
            tenant_id="tenant-reg",
            actor_id="actor-reg",
            node_id=node["node_id"],
            image_ref=public_ref,
            image_sha256=SHA_A,
            helm_chart_version="1.4.0",
        )
    assert exc_info.value.code == "PUBLIC_REGISTRY_BLOCKED"


def test_bundle_registration_drift_and_tamper_detection(
    airgap_env: tuple[Batch6SqliteDatabase, AirGappedNodeService],
) -> None:
    db, svc = airgap_env
    _, node = svc.create_node(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        name="vault-node-1",
        compliance_regime="GOV_SECRET",
    )
    img_core = "registry.local/svd-node:v1.4.0"
    img_sidecar = "airgap.corp/svd-sidecar:v1.4.0"

    bundle_core = svc.register_bundle(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        node_id=node["node_id"],
        image_ref=img_core,
        image_sha256=SHA_A,
        helm_chart_version="1.4.0",
    )
    svc.register_bundle(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        node_id=node["node_id"],
        image_ref=img_sidecar,
        image_sha256=SHA_B,
        helm_chart_version="1.4.0",
    )
    assert len(bundle_core["signature_hmac"]) == 64

    # Invalid digest rejected.
    with pytest.raises(DomainValidationError) as digest_exc:
        svc.register_bundle(
            tenant_id="tenant-drift",
            actor_id="actor-drift",
            node_id=node["node_id"],
            image_ref="registry.local/svd-worker:v1.0.0",
            image_sha256="not-a-sha256",
            helm_chart_version="1.0.0",
        )
    assert digest_exc.value.code == "INVALID_IMAGE_DIGEST"

    # Zero drift when digests match and signatures are intact.
    ok_report = svc.verify_drift(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        node_id=node["node_id"],
        observed_digests={img_core: SHA_A, img_sidecar: SHA_B},
    )
    assert ok_report["drift_detected"] is False
    assert ok_report["verified_bundles"] == 2
    assert ok_report["drifted_images"] == []
    assert ok_report["missing_images"] == []
    assert ok_report["signature_failures"] == []
    assert ok_report["airgap_compliant"] is True

    # Mismatched digest and missing image detected.
    drift_report = svc.verify_drift(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        node_id=node["node_id"],
        observed_digests={img_core: SHA_C},
    )
    assert drift_report["drift_detected"] is True
    assert drift_report["drifted_images"] == [img_core]
    assert drift_report["missing_images"] == [img_sidecar]
    assert drift_report["signature_failures"] == []
    assert drift_report["airgap_compliant"] is False

    # Tamper signature_hmac directly in SQLite and verify detection.
    with db.connect() as conn:
        conn.execute(
            "UPDATE svd_b6_airgap_bundles SET signature_hmac = ? WHERE bundle_id = ?",
            ("0" * 64, bundle_core["bundle_id"]),
        )

    tamper_report = svc.verify_drift(
        tenant_id="tenant-drift",
        actor_id="actor-drift",
        node_id=node["node_id"],
        observed_digests={img_core: SHA_A, img_sidecar: SHA_B},
    )
    assert tamper_report["drift_detected"] is False
    assert tamper_report["signature_failures"] == [img_core]
    assert tamper_report["airgap_compliant"] is False
