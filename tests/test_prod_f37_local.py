"""F37 local review and non-release regressions."""

from datetime import UTC, datetime, timedelta

import pytest

from core.prod_batch16.f37_federated_sharing import FederatedSharingMarketplaceService
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    return FederatedSharingMarketplaceService(
        Batch16SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)
    )


def create(svc, **kw):
    return svc.create_listing(
        **(
            dict(
                tenant_id="a",
                actor_id="owner",
                dataset_slug="fixture",
                title="Fixture",
                idempotency_key="create",
            )
            | kw
        )
    )[1]


def grant(svc, doc, **kw):
    return svc.grant_access(
        **(
            dict(
                tenant_id="a",
                actor_id="owner",
                listing_id=doc["listing_id"],
                grantee_org="org-b",
                expires_at=(datetime.now(UTC) + timedelta(days=1))
                .replace(microsecond=0)
                .isoformat(),
            )
            | kw
        )
    )


@pytest.mark.parametrize(
    "kw",
    [
        {"dataset_slug": "../unsafe"},
        {"price_usd": float("inf")},
        {"manifest_text": "not JSON"},
        {"price_usd": True},
    ],
)
def test_invalid_listing(svc, kw):
    with pytest.raises(DomainValidationError):
        create(svc, **kw)


def test_listing_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_listings("a") == []


def test_actor_replay(svc):
    create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="other")


def test_grant_not_active(svc):
    doc = create(svc)
    assert doc["status"] == "draft"
    proposal = grant(svc, doc)
    assert proposal["status"] == "pending_review" and not proposal["access_granted"]
    assert "grant_signature_hmac" not in proposal


def test_invalid_grant(svc):
    doc = create(svc)
    with pytest.raises(DomainValidationError):
        grant(svc, doc, expires_at="2000-01-01T00:00:00Z")
    with pytest.raises(ResourceNotFoundError):
        grant(svc, doc, actor_id="other")


def test_grant_rollback(svc, monkeypatch):
    doc = create(svc)

    def fail(**kw):
        raise RuntimeError("ledger failure")

    monkeypatch.setattr(svc.db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError):
        grant(svc, doc)
    assert svc.get_listing("a", doc["listing_id"])["grants"] == []


def test_retire_preserves_history(svc):
    doc = create(svc)
    grant(svc, doc)
    svc.delete_listing(
        tenant_id="a",
        actor_id="owner",
        listing_id=doc["listing_id"],
        expected_version=1,
    )
    retired = svc.get_listing("a", doc["listing_id"])
    assert (
        retired["status"] == "retired" and retired["grants"][0]["status"] == "revoked"
    )


def test_replay_and_retire(svc):
    from concurrent.futures import ThreadPoolExecutor

    doc = create(svc)
    expires = (datetime.now(UTC) + timedelta(days=1)).replace(microsecond=0).isoformat()

    def submit(_):
        return grant(svc, doc, expires_at=expires, idempotency_key="proposal")

    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(submit, range(2))
    assert first == second
    ident = doc["listing_id"]
    with svc.db.use_connection() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM supervideodownloader_federated_grants_f37"
            ).fetchone()[0]
            == 1
        )
    with pytest.raises(ResourceNotFoundError):
        svc.get_listing("b", ident, "owner")
    svc.delete_listing(
        tenant_id="a", actor_id="owner", listing_id=ident, expected_version=1
    )
    with pytest.raises(DomainValidationError):
        submit(0)
    with pytest.raises(DomainValidationError):
        create(svc)


def test_legacy_and_retire_rollback(svc, monkeypatch):
    doc = create(svc)
    ident = doc["listing_id"]
    grant(svc, doc)
    with svc.db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_federated_listings_f37 SET status='published'"
        )
        conn.execute(
            "UPDATE supervideodownloader_federated_grants_f37 SET status='active'"
        )
    legacy = svc.get_listing("a", ident)
    assert legacy["status"] == "legacy_unverified"
    assert legacy["grants"][0]["status"] == "legacy_unverified"
    assert "grant_signature_hmac" not in legacy["grants"][0]
    with pytest.raises(DomainValidationError):
        grant(svc, doc)

    def fail(**kw):
        raise RuntimeError("outbox failure")

    monkeypatch.setattr(svc.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_listing(
            tenant_id="a", actor_id="owner", listing_id=ident, expected_version=1
        )
    assert svc.get_listing("a", ident) == legacy
