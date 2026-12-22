"""Isolated 1-feature-per-PR regression tests for R13-F21."""

from __future__ import annotations

from pathlib import Path
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.prod_batch13.f21_edge_cache_streaming import EdgeCacheStreamingService
from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
)


def test_r13_f21_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f21.db", signing_secret="s" * 32)
    svc = EdgeCacheStreamingService(db)
    assert svc is not None
    assert svc.list_benchmarks("tenant-alpha") == []
    assert svc.list_benchmarks("tenant-beta") == []


@pytest.fixture
def service(tmp_path):
    db = Batch13SqliteDatabase(tmp_path / "cache.db", signing_secret="s" * 32)
    return EdgeCacheStreamingService(db)


def create(service, **kwargs):
    args = dict(
        tenant_id="a",
        actor_id="u",
        cache_namespace="fixture",
        baseline_p95_ms=100,
        optimized_p95_ms=40,
        lru_max_bytes=1024,
    )
    args.update(kwargs)
    return service.create_benchmark(**args)[1]


def put(service, bm, key, payload, **kwargs):
    args = dict(
        tenant_id="a",
        actor_id="u",
        benchmark_id=bm["benchmark_id"],
        cache_key=key,
        payload_bytes=payload,
        expected_version=bm["version"],
    )
    args.update(kwargs)
    return service.put_or_coalesce_entry(**args)


def test_replacement_obeys_budget_and_expiry(service):
    bm = create(service)
    bm = put(service, bm, "one", b"a" * 400)
    bm = put(service, bm, "two", b"b" * 400)
    bm = put(service, bm, "one", b"c" * 900)
    assert bm["total_cached_bytes"] == 900
    assert bm["evicted_keys"] == ["two"]
    with closing(service.db.connect()) as conn, conn:
        conn.execute(
            "UPDATE supervideodownloader_edge_cache_entries_f21 SET expires_at='2000-01-01T00:00:00Z'"
        )
    assert service.get_benchmark("a", bm["benchmark_id"])["total_cached_bytes"] == 0
    bm = put(service, bm, "one", b"d" * 10)
    assert bm["entries"][0]["hit_count"] == 1


def test_report_is_advisory_and_rejects_invalid_measurements(service):
    for value in [float("nan"), float("inf"), True, -1]:
        with pytest.raises(DomainValidationError):
            create(service, optimized_p95_ms=value)
    bm = create(service)
    assert bm["measurement_source"] == "caller_reported"
    assert not bm["release_authoritative"]
    assert not bm["transport_verified"]


def test_failed_usage_rolls_back_cache_mutation(service, monkeypatch):
    bm = create(service)

    def fail(**kwargs):
        raise RuntimeError("fixture failure")

    monkeypatch.setattr(service.db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError, match="fixture failure"):
        put(service, bm, "one", b"a")
    state = service.get_benchmark("a", bm["benchmark_id"])
    assert state["version"] == bm["version"]
    assert state["entries"] == []


def test_concurrent_same_version_has_single_winner(service):
    bm = create(service)

    def worker(key):
        try:
            put(service, bm, key, b"a")
            return "ok"
        except OptimisticLockError:
            return "stale"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(worker, ["one", "two"])) == ["ok", "stale"]
    assert len(service.get_benchmark("a", bm["benchmark_id"])["entries"]) == 1


def test_replay_and_tenant_scope(service):
    bm = create(service, idempotency_key="one", optimized_p95_ms=60.001)
    assert not bm["sla_met"]
    assert create(service, idempotency_key="one", optimized_p95_ms=60.001) == bm
    with pytest.raises(DomainValidationError):
        create(
            service, idempotency_key="one", actor_id="other", optimized_p95_ms=60.001
        )
    with pytest.raises(ResourceNotFoundError):
        put(service, bm, "one", b"a", tenant_id="b")
    assert service.list_benchmarks("b") == []
    next_bm = put(service, bm, "one", b"a")
    next_bm = put(service, next_bm, "one", b"a")
    assert next_bm["entries"][0]["hit_count"] == 2
    next_bm = put(service, next_bm, "one", b"b")
    assert next_bm["entries"][0]["hit_count"] == 1


def test_create_and_delete_are_atomic(service, monkeypatch):
    original = service.db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox failed")

    monkeypatch.setattr(service.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError, match="fixture outbox"):
        create(service, idempotency_key="one")
    assert service.list_benchmarks("a") == []
    monkeypatch.setattr(service.db, "emit_cloudevent", original)
    bm = create(service, idempotency_key="one")
    bm = put(service, bm, "one", b"a")
    monkeypatch.setattr(service.db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError, match="fixture outbox"):
        service.delete_benchmark(
            tenant_id="a",
            actor_id="u",
            benchmark_id=bm["benchmark_id"],
            expected_version=bm["version"],
        )
    assert service.get_benchmark("a", bm["benchmark_id"])["entries"] == bm["entries"]
    with closing(service.db.connect()) as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_batch13_usage_ledger").fetchone()[0]
            == 2
        )
