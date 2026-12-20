"""Isolated 1-feature-per-PR regression tests for R13-F56."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch4.f56_c2c_relay import CloudToCloudRelayService
from core.prod_batch4.repositories import Batch4SqliteDatabase


def test_r13_f56_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch4SqliteDatabase(
        tmp_path / "r13_f56.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = CloudToCloudRelayService(db)
    assert svc is not None
    assert svc.list_relays("tenant-alpha") == []
    assert svc.list_relays("tenant-beta") == []
