"""Isolated 1-feature-per-PR regression tests for R13-F15."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch11.f15_ci_quality_suite import CiQualitySuiteService
from core.prod_batch11.repositories import Batch11SqliteDatabase


def test_r13_f15_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch11SqliteDatabase(tmp_path / "r13_f15.db")
    svc = CiQualitySuiteService(db, signing_secret="s" * 32)
    assert svc is not None
    assert svc.list_suites("tenant-alpha") == []
    assert svc.list_suites("tenant-beta") == []


def test_quality_gate_cannot_pass_missing_or_malformed_evidence(tmp_path):
    import pytest
    from core.prod_batch11.repositories import DomainValidationError

    db = Batch11SqliteDatabase(tmp_path / "gate.db")
    svc = CiQualitySuiteService(db, signing_secret="s" * 32)
    for invalid in (
        {"p95_budget_ms": float("inf")},
        {"min_coverage_pct": True},
        {"stages_dag": []},
        {"stages_dag": [{"id": "a"}, {"id": "a"}]},
    ):
        with pytest.raises(DomainValidationError):
            svc.create_suite(
                "tenant",
                "actor",
                suite_name="fixture",
                contract_version="2.0.0",
                **invalid,
            )
    suite = svc.create_suite(
        "tenant", "actor", suite_name="fixture", contract_version="2.0.0"
    )
    args = dict(
        baseline_contract={"id": "string"},
        candidate_contract={"id": "string"},
        latency_samples_ms=[1.0, 2.0],
        coverage_pct=95,
        idor_probe_results=[{"probe_id": "foreign", "cross_tenant_leak": False}],
    )
    for invalid in (
        {"baseline_contract": {}},
        {"idor_probe_results": []},
        {"idor_probe_results": [{}]},
        {"idor_probe_results": [{"probe_id": "foreign", "cross_tenant_leak": "false"}]},
        {"latency_samples_ms": [float("inf")]},
        {"coverage_pct": True},
    ):
        with pytest.raises(DomainValidationError):
            svc.evaluate_quality_gate(
                "tenant", "actor", suite["id"], **(args | invalid)
            )
    assert svc.list_checks("tenant") == []
    passed = svc.evaluate_quality_gate(
        "tenant", "actor", suite["id"], **(args | {"idempotency_key": "one"})
    )
    assert passed["passed"] and passed["report"]["release_authoritative"] is False
    assert svc.get_suite("tenant", suite["id"])["last_verdict"] == "advisory_passed"
    assert (
        svc.evaluate_quality_gate(
            "tenant", "actor", suite["id"], **(args | {"idempotency_key": "one"})
        )
        == passed
    )
    updated = svc.update_suite(
        "tenant", "actor", suite["id"], expected_version=1, p95_budget_ms=0.5
    )
    assert updated["last_verdict"] == "pending"
    with pytest.raises(DomainValidationError):
        svc.evaluate_quality_gate(
            "tenant", "actor", suite["id"], **(args | {"idempotency_key": "one"})
        )
    failed = svc.evaluate_quality_gate("tenant", "actor", suite["id"], **args)
    assert not failed["passed"] and failed["report"]["suite_version"] == 2


def test_gate_and_outbox_commit_atomically(tmp_path):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor
    import pytest

    db = Batch11SqliteDatabase(tmp_path / "atomic.db")
    svc = CiQualitySuiteService(db, signing_secret="s" * 32)
    suite = svc.create_suite(
        "tenant", "actor", suite_name="fixture", contract_version="2.0.0"
    )
    args = dict(
        baseline_contract={"id": "string"},
        candidate_contract={"id": "string"},
        latency_samples_ms=[1],
        coverage_pct=95,
        idor_probe_results=[{"probe_id": "foreign", "cross_tenant_leak": False}],
        idempotency_key="once",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b11_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        svc.evaluate_quality_gate("tenant", "actor", suite["id"], **args)
    assert svc.list_checks("tenant") == []
    assert svc.get_suite("tenant", suite["id"])["last_verdict"] == "pending"
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER stop_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda _: svc.evaluate_quality_gate(
                    "tenant", "actor", suite["id"], **args
                ),
                range(2),
            )
        )
    assert results[0] == results[1]
    assert len(svc.list_checks("tenant")) == 1
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation='evaluate_quality_gate'"
            ).fetchone()[0]
            == 1
        )
