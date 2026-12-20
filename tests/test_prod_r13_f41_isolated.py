"""Isolated 1-feature-per-PR regression tests for R13-F41."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch1.f41_quic_transfer import QuicTransferCoreService
from core.prod_batch1.repositories import Batch1SqliteDatabase


def test_r13_f41_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch1SqliteDatabase(tmp_path / "r13_f41.db", signing_secret="s" * 32)
    svc = QuicTransferCoreService(db)
    assert svc is not None
    assert svc.list_transfers("tenant-alpha") == []
    assert svc.list_transfers("tenant-beta") == []
