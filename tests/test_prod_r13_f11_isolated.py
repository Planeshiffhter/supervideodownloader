"""Isolated 1-feature-per-PR regression tests for R13-F11."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest

from core.prod_batch11.f11_r07_telemetry_metering import TelemetryMeteringService
from core.prod_batch11.repositories import Batch11SqliteDatabase, DomainValidationError


def test_r13_f11_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch11SqliteDatabase(tmp_path / "r13_f11.db")
    svc = TelemetryMeteringService(db, signing_secret="s" * 32)
    assert svc is not None
    assert svc.list_slo_windows("tenant-alpha") == []
    assert svc.list_slo_windows("tenant-beta") == []


def test_invalid_telemetry_cannot_leave_partial_metering_state(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "metering.db")
    svc = TelemetryMeteringService(db, signing_secret="s" * 32)
    for threshold in (float("inf"), float("nan"), True):
        with pytest.raises(DomainValidationError):
            svc.create_slo_window(
                "tenant",
                "operator",
                service_name="media",
                cost_anomaly_threshold_usd=threshold,
            )
    assert svc.list_slo_windows("tenant") == []
    window = svc.create_slo_window(
        "tenant", "operator", service_name="media", head_sample_rate=0
    )
    args = ("tenant", "operator", window["id"])
    with pytest.raises(DomainValidationError):
        svc.update_slo_window(
            *args, expected_version=1, cost_anomaly_threshold_usd=float("inf")
        )
    data = {
        "trace_id": "trace",
        "span_name": "transfer",
        "is_error": True,
        "duration_ms": 2.0,
    }
    for invalid in (
        {"duration_ms": float("nan")},
        {"cost_usd": float("inf")},
        {"cost_usd": 10**20},
        {"is_error": "false"},
    ):
        with pytest.raises(DomainValidationError):
            svc.ingest_span(*args, **(data | invalid), idempotency_key="retryable")
    with db.connect() as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b11_f11_span_samples").fetchone()[0]
            == 0
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation = 'ingest_span'"
            ).fetchone()[0]
            == 0
        )
    accepted = svc.ingest_span(
        *args, **data, cost_usd=0.000249, idempotency_key="retryable"
    )
    assert accepted["sampled"] is True
    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT cost_micro_usd FROM svd_b11_usage_ledger WHERE operation = 'ingest_span'"
            ).fetchone()[0]
            == 249
        )


def test_span_outbox_failure_rolls_back_and_parallel_retry_meters_once(tmp_path):
    db = Batch11SqliteDatabase(tmp_path / "atomic-span.db")
    svc = TelemetryMeteringService(db, signing_secret="s" * 32)
    window = svc.create_slo_window("tenant", "operator", service_name="media")

    def ingest():
        return svc.ingest_span(
            "tenant",
            "operator",
            window["id"],
            trace_id="trace",
            span_name="transfer",
            duration_ms=2,
            is_error=True,
            cost_usd=0.001,
            idempotency_key="span-once",
        )

    spans = "SELECT count(*) FROM svd_b11_f11_span_samples"
    usage = "SELECT count(*) FROM svd_b11_usage_ledger WHERE operation = 'ingest_span'"
    keys = (
        "SELECT count(*) FROM svd_b11_idempotency_keys WHERE scope = 'f11:ingest_span'"
    )
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_span_outbox BEFORE INSERT ON svd_b11_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced span outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="forced span outbox failure"):
        ingest()
    with db.connect() as conn:
        assert [conn.execute(sql).fetchone()[0] for sql in (spans, usage, keys)] == [
            0,
            0,
            0,
        ]
        conn.execute("DROP TRIGGER fail_span_outbox")

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = [
            future.result() for future in (pool.submit(ingest), pool.submit(ingest))
        ]
    assert first == second
    with db.connect() as conn:
        assert [conn.execute(sql).fetchone()[0] for sql in (spans, usage, keys)] == [
            1,
            1,
            1,
        ]
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_cloudevents_outbox WHERE subject = ?",
                (first["id"],),
            ).fetchone()[0]
            == 1
        )
