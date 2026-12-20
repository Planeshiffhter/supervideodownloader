"""Isolated 1-feature-per-PR regression tests for R13-F61."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch5.f61_mcp_transfers import McpTransferServerService
from core.prod_batch5.repositories import Batch5SqliteDatabase


def test_r13_f61_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch5SqliteDatabase(
        tmp_path / "r13_f61.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = McpTransferServerService(db)
    assert svc is not None
