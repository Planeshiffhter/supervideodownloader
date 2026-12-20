"""Isolated 1-feature-per-PR regression tests for R13-F35."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch15.f35_autonomous_agent_v2 import AutonomousDomainAgentV2Service
from core.prod_batch15.repositories import Batch15SqliteDatabase


def test_r13_f35_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch15SqliteDatabase(tmp_path / "r13_f35.db", signing_secret="s" * 32)
    svc = AutonomousDomainAgentV2Service(db)
    assert svc is not None
    assert svc.list_runs("tenant-alpha") == []
    assert svc.list_runs("tenant-beta") == []
