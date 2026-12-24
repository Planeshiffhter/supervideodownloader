"""Isolated 1-feature-per-PR regression tests for R13-F42."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch1.f42_nvme_prefetch import NvmeByteRangePrefetchService
from core.prod_batch1.repositories import Batch1SqliteDatabase


def test_r13_f42_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch1SqliteDatabase(tmp_path / "r13_f42.db", signing_secret="s" * 32)
    svc = NvmeByteRangePrefetchService(db)
    assert svc is not None
    assert svc.list_ranges("tenant-alpha") == []
    assert svc.list_ranges("tenant-beta") == []
