"""Isolated 1-feature-per-PR regression tests for R13-F47."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch2.f47_oauth_archive import CreatorOAuthArchiveService
from core.prod_batch2.repositories import Batch2SqliteDatabase


def test_r13_f47_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch2SqliteDatabase(
        tmp_path / "r13_f47.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    svc = CreatorOAuthArchiveService(db)
    assert svc is not None
    assert svc.list_archives("tenant-alpha", actor_id="owner") == []
    assert svc.list_archives("tenant-beta", actor_id="owner") == []
