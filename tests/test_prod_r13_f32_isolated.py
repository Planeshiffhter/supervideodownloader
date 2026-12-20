"""Isolated 1-feature-per-PR regression tests for R13-F32."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch15.f32_plugin_runtime import SandboxedPluginRuntimeService
from core.prod_batch15.repositories import Batch15SqliteDatabase


def test_r13_f32_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch15SqliteDatabase(tmp_path / "r13_f32.db", signing_secret="s" * 32)
    svc = SandboxedPluginRuntimeService(db)
    assert svc is not None
    assert svc.list_plugins("tenant-alpha") == []
    assert svc.list_plugins("tenant-beta") == []
