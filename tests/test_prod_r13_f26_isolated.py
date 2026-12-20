"""Isolated 1-feature-per-PR regression tests for R13-F26."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f26_r25_branded_email import BrandedEmailEdgeService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f26_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f26.db", signing_secret="s" * 32)
    svc = BrandedEmailEdgeService(db)
    assert svc is not None
    assert svc.list_domains("tenant-alpha") == []
    assert svc.list_domains("tenant-beta") == []
