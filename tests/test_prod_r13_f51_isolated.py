"""Isolated 1-feature-per-PR regression tests for R13-F51."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch3.f51_geo_egress import GeoRoutedEgressService
from core.prod_batch3.repositories import Batch3SqliteDatabase


def test_r13_f51_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch3SqliteDatabase(
        tmp_path / "r13_f51.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = GeoRoutedEgressService(db)
    assert svc is not None
    assert svc.list_bindings("tenant-alpha") == []
    assert svc.list_bindings("tenant-beta") == []
