"""Isolated 1-feature-per-PR regression tests for R13-F36."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch16.f36_geo_replication import GeoReplicationService
from core.prod_batch16.repositories import Batch16SqliteDatabase


def test_r13_f36_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch16SqliteDatabase(tmp_path / "r13_f36.db", signing_secret="s" * 32)
    svc = GeoReplicationService(db)
    assert svc is not None
    assert svc.list_topologies("tenant-alpha") == []
    assert svc.list_topologies("tenant-beta") == []
