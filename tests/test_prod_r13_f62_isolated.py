"""Isolated 1-feature-per-PR regression tests for R13-F62."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch5.f62_workflow_hooks import WorkflowHookService
from core.prod_batch5.repositories import Batch5SqliteDatabase


def test_r13_f62_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch5SqliteDatabase(
        tmp_path / "r13_f62.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = WorkflowHookService(db)
    assert svc is not None
