"""Isolated 1-feature-per-PR regression tests for R13-F01."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import Batch9SqliteDatabase


def test_r13_f01_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch9SqliteDatabase(
        tmp_path / "r13_f01.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = MultiStreamQuicAcceleratorService(db)
    assert svc is not None
