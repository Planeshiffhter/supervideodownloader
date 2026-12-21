"""Isolated 1-feature-per-PR regression tests for R13-F01."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
import pytest

from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    OptimisticLockError,
    ResourceNotFoundError,
)


def test_r13_f01_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch9SqliteDatabase(
        tmp_path / "r13_f01.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = MultiStreamQuicAcceleratorService(db)
    assert svc is not None


def test_concurrent_transitions_allow_only_one_writer(tmp_path: Path) -> None:
    db = Batch9SqliteDatabase(
        tmp_path / "concurrent.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    service = MultiStreamQuicAcceleratorService(db)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for index in range(8):
            tenant = f"tenant-{index}"
            _, job = service.create_transfer(
                tenant_id=tenant,
                actor_id="operator",
                target_url="https://example.com/archive",
                total_bytes=1024,
                stream_count=2,
            )
            start = Barrier(2, timeout=10)

            def transition(status: str, tenant=tenant, job=job, start=start) -> str:
                start.wait()
                try:
                    result = service.transition_transfer(
                        tenant_id=tenant,
                        actor_id="operator",
                        transfer_id=job["id"],
                        expected_version=job["version"],
                        target_status=status,
                    )
                except OptimisticLockError:
                    return "conflict"
                return result["status"]

            first = pool.submit(transition, "negotiating_h3")
            second = pool.submit(transition, "fallback_h2")
            outcomes = [first.result(timeout=10), second.result(timeout=10)]
            assert outcomes.count("conflict") == 1
            result = service.get_transfer(tenant_id=tenant, transfer_id=job["id"])
            assert result["version"] == 2
            assert result["status"] in outcomes
            with pytest.raises(ResourceNotFoundError):
                service.get_transfer(tenant_id="other-tenant", transfer_id=job["id"])


@pytest.mark.parametrize(
    ("total_bytes", "streams", "expected"),
    [(10, 6, [2, 2, 2, 2, 1, 1]), (3, 8, [1, 1, 1]), (1, 1, [1])],
)
def test_create_balances_contiguous_ranges(tmp_path, total_bytes, streams, expected):
    service = MultiStreamQuicAcceleratorService(
        Batch9SqliteDatabase(
            tmp_path / "ranges.db", signing_secret="s" * 32, encryption_key="e" * 32
        )
    )
    status, transfer = service.create_transfer(
        tenant_id="tenant",
        actor_id="operator",
        target_url="https://example.com/archive",
        total_bytes=total_bytes,
        stream_count=streams,
    )

    assert status == 201
    offset = 0
    for segment, size in zip(transfer["segments"], expected, strict=True):
        assert segment["byte_start"] == offset
        assert segment["byte_end"] == offset + size - 1
        offset += size
    assert offset == total_bytes


def test_failed_transfer_outbox_write_rolls_back_and_retry_is_idempotent(tmp_path):
    db = Batch9SqliteDatabase(
        tmp_path / "retry.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    service = MultiStreamQuicAcceleratorService(db)
    args = dict(
        tenant_id="owner",
        actor_id="operator",
        target_url="https://example.com/archive",
        total_bytes=24,
        idempotency_key="one-transfer",
    )
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_test_event BEFORE INSERT ON svd_b9_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'test outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="test outbox failure"):
        service.create_transfer(**args)

    assert service.list_transfers(tenant_id="owner") == []
    with db.connect() as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b9_usage_ledger").fetchone()[0] == 0
        )
        conn.execute("DROP TRIGGER fail_test_event")

    status, first = service.create_transfer(**args)
    replay_status, replay = service.create_transfer(**args)
    assert status == replay_status == 201
    assert first == replay
    assert len(service.list_transfers(tenant_id="owner")) == 1
    with db.connect() as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b9_usage_ledger").fetchone()[0] == 1
        )
        assert (
            conn.execute("SELECT count(*) FROM svd_b9_cloudevents_outbox").fetchone()[0]
            == 1
        )
