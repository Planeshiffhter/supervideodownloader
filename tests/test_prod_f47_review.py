import pytest

from core.prod_batch2.f47_oauth_archive import (
    CreatorOAuthArchiveService,
    FEATURE_ID,
    compute_pkce_s256_challenge,
    auto_tag_archive_metadata,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def fixture(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "f47.db", signing_secret="fixture", encryption_key="fixture"
    )
    try:
        yield db, CreatorOAuthArchiveService(db)
    finally:
        db.close()


def create(svc, actor="owner", **kwargs):
    return svc.create_archive(
        "tenant",
        actor,
        **(
            dict(
                platform="youtube",
                channel_id="fixture-channel",
                consent_scope="youtube.readonly",
                consent_granted=True,
            )
            | kwargs
        ),
    )


def test_scope_exact_not_substring(fixture):
    _, svc = fixture
    with pytest.raises(DomainValidationError):
        create(svc, consent_scope="evil-youtube.readonly")


def test_consent_intent_not_provider_proof(fixture):
    _, svc = fixture
    _, row = create(svc)
    assert row["consent_granted"] is False


def test_no_false_creator_label():
    assert "creator_owned" not in auto_tag_archive_metadata(
        "fixture", platform="youtube"
    )


def test_pkce_strict_length_and_charset():
    for invalid in ("!" * 43, "a" * 129, "é" * 43):
        with pytest.raises(DomainValidationError):
            compute_pkce_s256_challenge(invalid)


def test_cross_actor_revoke_denied(fixture):
    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.revoke_consent("tenant", "other", row["archive_id"], expected_version=1)


def test_no_caller_supplied_token_flow(fixture):
    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(DomainValidationError):
        svc.start_oauth_authorization(
            "tenant",
            "owner",
            row["archive_id"],
            client_id="fixture",
            redirect_uri="https://example.test/callback",
        )


def test_caller_counts_not_real_sync(fixture):
    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(DomainValidationError):
        svc.sync_incremental(
            "tenant",
            "owner",
            row["archive_id"],
            next_cursor="end",
            new_items_count=50,
            quota_cost=1,
            expected_version=1,
        )


def test_create_atomic(fixture, monkeypatch):
    db, svc = fixture

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            create(svc, idempotency_key="retry")
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b2_oauth_archives").fetchone()[0] == 0
    )
    assert create(svc, idempotency_key="retry")[0] == 201


def test_no_fake_usage(fixture):
    db, svc = fixture
    create(svc)
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)["units_consumed"]
        == 0
    )


def test_local_import_replay_conflict_limit_revoke_and_delete(fixture):
    db, svc = fixture
    _, row = create(svc, quota_remaining=2, idempotency_key="create")
    archive = row["archive_id"]
    args = dict(
        items=[
            {"item_id": "a", "title": "Fixture 4k tutorial"},
            {"item_id": "b", "title": "Fixture HDR"},
        ],
        expected_version=1,
        idempotency_key="batch",
    )
    first = svc.import_local_metadata("tenant", "owner", archive, **args)
    assert (
        first["local_items"] == 2
        and first["items_synced"] == 0
        and first["quota_remaining"] is None
    )
    assert first["added_items"] == 2 and first["version"] == 2
    assert svc.import_local_metadata("tenant", "owner", archive, **args) == first
    # Already accepted identical metadata is not counted again.
    assert (
        svc.import_local_metadata(
            "tenant",
            "owner",
            archive,
            **(args | {"expected_version": 2, "idempotency_key": "repeat"}),
        )["added_items"]
        == 0
    )
    assert (
        svc.list_local_items("tenant", "owner", archive, after="a")[0]["item_id"] == "b"
    )
    for items in (
        [{"item_id": "a", "title": "Changed"}],
        [{"item_id": "c", "title": "Over limit"}],
    ):
        with pytest.raises(DomainValidationError):
            svc.import_local_metadata(
                "tenant",
                "owner",
                archive,
                items=items,
                expected_version=2,
                idempotency_key="bad",
            )
    assert len(svc.list_local_items("tenant", "owner", archive)) == 2
    with pytest.raises(ResourceNotFoundError):
        svc.list_local_items("tenant", "other", archive)
    revoked = svc.revoke_consent("tenant", "owner", archive, expected_version=2)
    assert not revoked["local_permission"]
    with pytest.raises(DomainValidationError):
        svc.import_local_metadata("tenant", "owner", archive, **args)
    with pytest.raises(DomainValidationError):
        svc.list_local_items("tenant", "owner", archive)
    svc.delete_archive("tenant", "owner", archive, expected_version=3)
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b2_f47_local_items").fetchone()[0]
        == 0
    )
    with pytest.raises(DomainValidationError):
        create(svc, quota_remaining=2, idempotency_key="create")
    assert (
        db.sum_usage_ledger(tenant_id="tenant", feature_id=FEATURE_ID)["units_consumed"]
        == 0
    )


def test_import_outbox_failure_rolls_back(fixture, monkeypatch):
    db, svc = fixture
    _, row = create(svc)
    archive = row["archive_id"]
    args = dict(
        items=[{"item_id": "a", "title": "Fixture"}],
        expected_version=1,
        idempotency_key="batch",
    )

    def fail(**kwargs):
        raise RuntimeError("fixture")

    with monkeypatch.context() as patch:
        patch.setattr(db, "emit_cloudevent", fail)
        with pytest.raises(RuntimeError):
            svc.import_local_metadata("tenant", "owner", archive, **args)
    assert svc.list_local_items("tenant", "owner", archive) == []
    assert svc.import_local_metadata("tenant", "owner", archive, **args)["version"] == 2


def test_provider_fetch_and_token_submission_unavailable(fixture):
    import asyncio

    _, svc = fixture
    _, row = create(svc)
    with pytest.raises(DomainValidationError):
        svc.complete_oauth_exchange(
            "tenant",
            "owner",
            row["archive_id"],
            state="fixture",
            code_verifier="a" * 43,
            access_token="fixture",
            refresh_token="fixture",
        )
    with pytest.raises(DomainValidationError):
        asyncio.run(
            svc.fetch_platform_page_http(
                "tenant",
                "owner",
                row["archive_id"],
                api_url="https://example.test",
                expected_version=1,
            )
        )
    assert (
        compute_pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )
