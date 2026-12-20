"""Isolated 1-feature-per-PR regression tests for R13-F28."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f28_r42_lightrag_graph import LightRagGraphService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f28_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f28.db", signing_secret="s" * 32)
    svc = LightRagGraphService(db)
    assert svc is not None
    assert svc.list_entities("tenant-alpha") == []
    assert svc.list_entities("tenant-beta") == []
