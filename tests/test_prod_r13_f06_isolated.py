"""Isolated 1-feature-per-PR regression tests for R13-F06."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch10.f06_bandwidth_proxy_mesh import BandwidthProxyMeshService
from core.prod_batch10.repositories import Batch10SqliteDatabase


def test_r13_f06_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch10SqliteDatabase(
        tmp_path / "r13_f06.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = BandwidthProxyMeshService(db)
    assert svc is not None
