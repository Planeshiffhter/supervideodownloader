"""Isolated 1-feature-per-PR regression tests for R13-F30."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f30_r34_neural_ocr import NeuralOcrIngestionService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f30_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f30.db", signing_secret="s" * 32)
    svc = NeuralOcrIngestionService(db)
    assert svc is not None
    assert svc.list_jobs("tenant-alpha") == []
    assert svc.list_jobs("tenant-beta") == []
