"""Isolated 1-feature-per-PR regression tests for R13-F21."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f21_edge_cache_streaming import EdgeCacheStreamingService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f21_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f21.db", signing_secret="s" * 32)
    svc = EdgeCacheStreamingService(db)
    assert svc is not None
    assert svc.list_benchmarks("tenant-alpha") == []
    assert svc.list_benchmarks("tenant-beta") == []
