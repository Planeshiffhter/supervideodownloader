"""Local range metadata and accounting regressions."""

from contextlib import closing
import pytest

from core.prod_batch1.f42_nvme_prefetch import (
    NvmeByteRangePrefetchService,
    predict_next_playhead_ranges,
)
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    with closing(Batch1SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)) as db:
        yield NvmeByteRangePrefetchService(db)


def prefetch(svc, **kw):
    args = dict(
        asset_key="fixture",
        byte_start=0,
        byte_end=3,
        payload_bytes=b"abcd",
        idempotency_key="first",
    )
    actor = kw.pop("actor_id", "owner")
    tenant = kw.pop("tenant_id", "a")
    return svc.prefetch_range(tenant, actor, **(args | kw))[1]


@pytest.mark.parametrize(
    "kw",
    [
        {"byte_end": 4},
        {"byte_start": True},
        {"asset_key": "https://example.invalid"},
        {"byte_end": 2**63 - 1},
    ],
)
def test_invalid_range(svc, kw):
    with pytest.raises(DomainValidationError):
        prefetch(svc, **kw)


def test_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox failed")

    monkeypatch.setattr(svc._db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        prefetch(svc)
    assert svc.list_ranges("a") == []


def test_no_fake_hit(svc):
    doc = prefetch(svc)
    assert (
        doc["p95_hit_ms"] is None
        and doc["hit_count"] == 0
        and not doc["cache_payload_available"]
    )
    assert (
        svc._db.sum_usage_ledger(tenant_id="a", feature_id="R13-F42")[
            "bytes_transferred"
        ]
        == 0
    )


def test_conflicting_content(svc):
    prefetch(svc)
    with pytest.raises(DomainValidationError):
        prefetch(svc, payload_bytes=b"wxyz", idempotency_key="second")


def test_actor_replay(svc):
    prefetch(svc)
    with pytest.raises(DomainValidationError):
        prefetch(svc, actor_id="other")


def test_deleted_replay(svc):
    doc = prefetch(svc)
    svc.delete_range("a", "owner", doc["range_id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        prefetch(svc)


def test_prediction_clamped():
    assert predict_next_playhead_ranges(byte_start=0, byte_end=3, asset_size=7) == [
        (4, 6)
    ]


def test_receipt_ownership_replay_and_legacy(svc):
    doc = prefetch(svc, asset_size=7)
    assert doc["predicted_next_ranges"] == [[4, 6]]
    assert prefetch(svc, asset_size=7) == doc
    assert prefetch(svc, asset_size=7, idempotency_key="same") == doc
    with pytest.raises(ResourceNotFoundError):
        svc.get_range("a", doc["range_id"], "other")
    with pytest.raises(ResourceNotFoundError):
        svc.get_range("b", doc["range_id"], "owner")
    with svc._db.transaction() as conn:
        conn.execute("DELETE FROM svd_b1_f42_range_receipts")
    assert svc.get_range("a", doc["range_id"])["status"] == "legacy_unverified"
    with pytest.raises(ResourceNotFoundError):
        prefetch(svc, asset_size=7)


def test_actual_fixture_cache():
    from core.prod_batch1.f42_fixture_cache import (
        FIXTURE,
        FixtureRangeCache,
        diagnostic,
    )

    cache = FixtureRangeCache(8)
    assert cache.read("a", "owner", 3, 6) == (FIXTURE[3:7], False)
    assert cache.read("a", "owner", 3, 6) == (FIXTURE[3:7], True)
    assert cache.read("b", "owner", 3, 6)[1] is False
    assert cache.read("a", "other", 3, 6)[1] is False
    assert cache.used == 8 and cache.evictions == 1
    assert cache.read("a", "owner", 3, 6)[1] is False
    report = diagnostic()
    assert report["hits"] == 3 and report["misses"] == 3 and report["evictions"] == 1
    assert report["sample_count"] == 3 and not report["sla_verified"]


def test_delete_rolls_back(svc, monkeypatch):
    doc = prefetch(svc)

    def fail(**kw):
        raise RuntimeError("outbox")

    monkeypatch.setattr(svc._db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_range("a", "owner", doc["range_id"], expected_version=1)
    assert svc.get_range("a", doc["range_id"]) == doc
