"""Platform review must not certify caller-reported evidence."""

import pytest

from core.prod_batch16.f40_final_platform_integration import (
    FinalPlatformIntegrationService,
)
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    return FinalPlatformIntegrationService(
        Batch16SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)
    )


def create(svc, **kw):
    return svc.certify_platform(
        **(
            dict(
                tenant_id="a",
                actor_id="owner",
                platform_version="1.2.3",
                idempotency_key="create",
            )
            | kw
        )
    )[1]


@pytest.mark.parametrize(
    "kw",
    [
        {"batches_verified": True},
        {"features_verified": 81},
        {"tests_passed": 1.5},
        {"platform_version": "1|2"},
    ],
)
def test_invalid(svc, kw):
    with pytest.raises(DomainValidationError):
        create(svc, **kw)


def test_not_certified(svc):
    doc = create(svc)
    assert doc["status"] == "review_pending" and "attestation_hmac" not in doc
    result = svc.verify_certification("a", doc["cert_id"])
    assert (
        result["metadata_integrity"]
        and not result["verified"]
        and not result["release_authorized"]
    )


def test_create_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_certifications("a") == []


def test_owner_replay(svc):
    doc = create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="other")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_certification(
            tenant_id="a", actor_id="other", cert_id=doc["cert_id"], expected_version=1
        )


def test_delete_replay(svc):
    doc = create(svc)
    svc.delete_certification(
        tenant_id="a", actor_id="owner", cert_id=doc["cert_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        create(svc)


def test_schema_vs_claims(svc):
    doc = create(svc, batches_verified=16, features_verified=80, tests_passed=1000)
    review = svc.local_review(tenant_id="a", actor_id="owner", cert_id=doc["cert_id"])
    assert (
        review["local_schema_present"]["F40"]
        and not review["local_schema_present"]["F01"]
    )
    assert (
        not review["schema_is_functional_evidence"] and not review["release_authorized"]
    )
    assert review["review"]["reported_counts"] == {
        "batches": 16,
        "features": 80,
        "tests": 1000,
    }
    with pytest.raises(ResourceNotFoundError):
        svc.local_review(tenant_id="b", actor_id="owner", cert_id=doc["cert_id"])


def test_tampered_and_legacy(svc):
    doc = create(svc)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_platform_certifications_f40 SET tests_passed=99"
        )
    legacy = svc.verify_certification("a", doc["cert_id"])
    assert legacy["status"] == "legacy_unverified" and legacy["reported_counts"] is None
    with pytest.raises(DomainValidationError):
        svc.local_review(tenant_id="a", actor_id="owner", cert_id=doc["cert_id"])
    with pytest.raises(DomainValidationError):
        create(svc)


def test_delete_rollback(svc, monkeypatch):
    doc = create(svc)

    def fail(**kw):
        raise RuntimeError("outbox")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_certification(
            tenant_id="a", actor_id="owner", cert_id=doc["cert_id"], expected_version=1
        )
    assert svc.get_certification("a", doc["cert_id"]) == doc
