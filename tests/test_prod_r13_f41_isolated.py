"""Isolated 1-feature-per-PR regression tests for R13-F41."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch1.f41_quic_transfer import QuicTransferCoreService
from core.prod_batch1.repositories import Batch1SqliteDatabase


def test_r13_f41_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch1SqliteDatabase(tmp_path / "r13_f41.db", signing_secret="s" * 32)
    svc = QuicTransferCoreService(db)
    assert svc is not None
    assert svc.list_transfers("tenant-alpha") == []
    assert svc.list_transfers("tenant-beta") == []
    db.close()


def test_progress_cannot_regress_or_claim_completion_early(tmp_path):
    import pytest
    from core.prod_batch1.repositories import DomainValidationError

    db = Batch1SqliteDatabase(tmp_path / "progress.db", signing_secret="s" * 32)
    try:
        svc = QuicTransferCoreService(db)
        _, job = svc.create_transfer(
            "tenant", "operator", url="https://example.com/file", bytes_total=10
        )
        transfer = job["transfer_id"]
        with pytest.raises(DomainValidationError):
            svc.update_progress(
                "tenant",
                "operator",
                transfer,
                bytes_completed=2,
                expected_version=1,
                status="completed",
            )
        running = svc.update_progress(
            "tenant", "operator", transfer, bytes_completed=4, expected_version=1
        )
        assert running["throughput_gbps"] == 0
        assert running["throughput_measured"] is False
        assert running["transport_verified"] is False
        with pytest.raises(DomainValidationError):
            svc.update_progress(
                "tenant", "operator", transfer, bytes_completed=3, expected_version=2
            )
        completed = svc.update_progress(
            "tenant", "operator", transfer, bytes_completed=10, expected_version=2
        )
        assert completed["status"] == "completed"
        with pytest.raises(DomainValidationError):
            svc.update_progress(
                "tenant", "operator", transfer, bytes_completed=10, expected_version=3
            )
        assert db.sum_usage_ledger(tenant_id="tenant")["bytes_transferred"] == 10
    finally:
        db.close()


def test_create_and_progress_are_atomic_and_concurrent_replay_is_exact(tmp_path):
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor

    import pytest
    from core.prod_batch1.repositories import OptimisticLockError

    path = tmp_path / "atomic.db"
    db = Batch1SqliteDatabase(path, signing_secret="s" * 32)
    svc = QuicTransferCoreService(db)

    def create():
        return svc.create_transfer(
            "tenant",
            "operator",
            url="https://example.com/file",
            bytes_total=10,
            idempotency_key="once",
        )

    try:
        db.conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b1_cloudevents_outbox BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            create()
        with sqlite3.connect(path) as check:
            for table in (
                "svd_b1_quic_transfers",
                "svd_b1_usage_ledger",
                "svd_b1_idempotency_keys",
                "svd_b1_cloudevents_outbox",
            ):
                assert check.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        db.conn.execute("DROP TRIGGER stop_event")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: create(), range(2)))
        assert results[0] == results[1]
        job = results[0][1]["transfer_id"]
        db.conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b1_cloudevents_outbox BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            svc.update_progress(
                "tenant", "operator", job, bytes_completed=4, expected_version=1
            )
        assert svc.get_transfer("tenant", job)["version"] == 1
        assert db.sum_usage_ledger(tenant_id="tenant")["entries"] == 1
        db.conn.execute("DROP TRIGGER stop_event")

        def progress():
            try:
                svc.update_progress(
                    "tenant", "operator", job, bytes_completed=4, expected_version=1
                )
                return "ok"
            except OptimisticLockError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(lambda _: progress(), range(2))) == [
                "conflict",
                "ok",
            ]
        assert db.sum_usage_ledger(tenant_id="tenant")["bytes_transferred"] == 4
        assert len(db.list_cloudevents(tenant_id="tenant")) == 2
        assert svc.list_transfers("other") == []
    finally:
        db.close()


def test_transfer_rejects_nonfinite_and_noninteger_metadata(tmp_path):
    import pytest
    from core.prod_batch1.repositories import DomainValidationError

    db = Batch1SqliteDatabase(tmp_path / "validation.db", signing_secret="s" * 32)
    try:
        svc = QuicTransferCoreService(db)
        for invalid in (
            {"rtt_ms": float("nan")},
            {"loss_pct": float("inf")},
            {"bytes_total": True},
            {"max_streams": 1.5},
            {"udp_blocked": "false"},
        ):
            with pytest.raises(DomainValidationError):
                svc.create_transfer(
                    "tenant",
                    "operator",
                    url="https://example.com/file",
                    **({"bytes_total": 10} | invalid),
                )
        assert svc.list_transfers("tenant") == []
    finally:
        db.close()
