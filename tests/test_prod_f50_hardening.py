import pytest
from core.prod_batch2.f50_mirror_failover import MirrorFailoverService, compute_ewma
from core.prod_batch2.repositories import Batch2SqliteDatabase, DomainValidationError

MIRRORS = ["https://a.example.com/file", "https://b.example.com/file"]


@pytest.fixture
def db(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "db.sqlite", signing_secret="isolated-test-secret"
    )
    yield db
    db.close()


def pool(db):
    return MirrorFailoverService(db).create_pool(
        "tenant", "owner", asset_key="asset", expected_etag='"tag"', mirrors=MIRRORS
    )[1]


@pytest.mark.parametrize("sample", [float("nan"), float("inf"), True])
def test_invalid_latency(sample):
    with pytest.raises(DomainValidationError):
        compute_ewma(0, sample)


@pytest.mark.parametrize(
    "url",
    [
        "https://user:secret@a.example.com/file",
        "https://a.example.com/file?token=secret",
    ],
)
def test_sensitive_locator(db, url):
    with pytest.raises(DomainValidationError):
        MirrorFailoverService(db).create_pool(
            "tenant",
            "owner",
            asset_key="asset",
            expected_etag='"tag"',
            mirrors=[url, MIRRORS[1]],
        )


def test_creation_rollback(db, monkeypatch):
    svc = MirrorFailoverService(db)

    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        pool(db)
    assert svc.list_pools("tenant") == []


def test_non_success_is_not_healthy(db):
    p = pool(db)
    got = MirrorFailoverService(db).record_probe_or_failover(
        "tenant",
        "owner",
        p["pool_id"],
        expected_version=1,
        observed_latency_ms=5,
        observed_etag='"tag"',
        http_status=302,
    )
    assert got["status"] != "healthy"


async def test_public_probe_disabled(db):
    p = pool(db)
    with pytest.raises(DomainValidationError):
        await MirrorFailoverService(db).probe_active_mirror_http(
            "tenant", "owner", p["pool_id"], expected_version=1
        )


def test_probe_rolls_back(db, monkeypatch):
    p = pool(db)
    svc = MirrorFailoverService(db)

    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.record_probe_or_failover(
            "tenant",
            "owner",
            p["pool_id"],
            expected_version=1,
            observed_latency_ms=5,
            observed_etag='"tag"',
        )
    assert svc.get_pool("tenant", p["pool_id"]) == p
    assert svc.list_probes("tenant", p["pool_id"]) == []


def test_local_review(db):
    import hashlib
    from core.prod_batch2.f50_local_review import LocalMirrorReview
    from core.prod_batch2.repositories import ResourceNotFoundError

    svc = LocalMirrorReview(db)
    payload = b"synthetic local asset"
    review = svc.create(
        "tenant",
        "owner",
        candidates=["first", "second"],
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        expected_size=len(payload),
    )
    rid = review["review_id"]
    assert review["first_matching_fixture"] is None
    assert (
        svc.check("tenant", "owner", rid, "first", b"wrong")["first_matching_fixture"]
        is None
    )
    assert (
        svc.check("tenant", "owner", rid, "second", payload)["first_matching_fixture"]
        == "second"
    )
    assert svc.check("tenant", "owner", rid, "second", payload)["replayed"]
    with pytest.raises(DomainValidationError):
        svc.check("tenant", "owner", rid, "second", b"wrong")
    with pytest.raises(ResourceNotFoundError):
        svc.get("tenant", "other", rid)
    with pytest.raises(ResourceNotFoundError):
        svc.get("foreign", "owner", rid)
    assert not svc.get("tenant", "owner", rid)["live_health_verified"]
    assert not svc.get("tenant", "owner", rid)["release_authorized"]


def test_weak_etag_does_not_match_strong(db):
    p = pool(db)
    result = MirrorFailoverService(db).record_probe_or_failover(
        "tenant",
        "owner",
        p["pool_id"],
        observed_latency_ms=5,
        observed_etag='W/"tag"',
        expected_version=1,
    )
    assert result["status"] == "degraded"
    assert not result["live_health_verified"]
