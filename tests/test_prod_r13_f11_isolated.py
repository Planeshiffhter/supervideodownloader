"""Isolated 1-feature-per-PR regression tests for R13-F11."""

from __future__ import annotations

import sqlite3
from contextlib import closing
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
    with closing(db.connect()) as conn, conn:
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
    with closing(db.connect()) as conn, conn:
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
    with closing(db.connect()) as conn, conn:
        conn.execute("""
            CREATE TRIGGER fail_span_outbox BEFORE INSERT ON svd_b11_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced span outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="forced span outbox failure"):
        ingest()
    with closing(db.connect()) as conn, conn:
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
    with closing(db.connect()) as conn, conn:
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


async def test_authenticated_usage_read_is_scoped_and_never_recharges(tmp_path):
    from datetime import UTC, datetime, timedelta

    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer

    from app.services.prod_auth_guard import (
        ProdAuthGuard,
        SqliteAuthRepository,
        load_validated_secrets,
    )
    from core.prod_batch9.repositories import Batch9SqliteDatabase
    from core.prod_batch10.repositories import Batch10SqliteDatabase
    from core.prod_batch11.f11_usage_routes import (
        USAGE_PATH,
        mount_transfer_usage_routes,
    )

    path = tmp_path / "usage.db"
    secret = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
    db9 = Batch9SqliteDatabase(path, **secret)
    db10 = Batch10SqliteDatabase(path, **secret)
    db11 = Batch11SqliteDatabase(path)
    svc = TelemetryMeteringService(db11, signing_secret=secret["signing_secret"])
    for tenant, units in (("tenant", 4), ("other", 999)):
        db9.record_usage(
            tenant_id=tenant,
            actor_id="operator",
            feature_id="R13-F01",
            resource_id="fixture",
            operation="verified_held_artifact",
            units=units + 1,
            unit_kind="bytes",
        )
        db9.record_usage(
            tenant_id=tenant,
            actor_id="operator",
            feature_id="R13-F02",
            resource_id="fixture",
            operation="checkpoint_chunk",
            units=units,
            unit_kind="bytes",
        )
        db10.record_usage(
            tenant_id=tenant,
            actor_id="operator",
            feature_id="R13-F08",
            resource_id="fixture",
            operation="scan_artifact",
            units=units,
            unit_kind="bytes",
        )
    with closing(db11.connect()) as conn, conn:
        baseline = conn.execute("SELECT count(*) FROM svd_b11_usage_ledger").fetchone()[
            0
        ]
    import os
    from unittest.mock import patch

    with patch.dict(
        os.environ,
        {
            "SVD_SIGNING_SECRET": secret["signing_secret"],
            "SVD_ENCRYPTION_KEY": secret["encryption_key"],
        },
    ):
        secrets = load_validated_secrets()
    with closing(SqliteAuthRepository(path)) as auth:
        _, key = auth.issue_api_key(
            tenant_id="tenant", actor_id="viewer", roles=["viewer"]
        )
        _, other = auth.issue_api_key(
            tenant_id="other", actor_id="viewer", roles=["viewer"]
        )
        app = web.Application()
        mount_transfer_usage_routes(app, ProdAuthGuard(auth, secrets), svc)
        today = datetime.now(UTC).date()
        query = {
            "start_date": today.isoformat(),
            "end_date": (today + timedelta(days=1)).isoformat(),
        }
        headers = {"Authorization": f"Bearer {key}"}
        async with TestClient(TestServer(app)) as client:
            assert (await client.get(USAGE_PATH, params=query)).status == 401
            assert (
                await client.get(
                    USAGE_PATH, params=query | {"tenant_id": "other"}, headers=headers
                )
            ).status == 400
            assert (
                await client.get(
                    USAGE_PATH,
                    params=query | {"end_date": query["start_date"]},
                    headers=headers,
                )
            ).status == 400
            response = await client.get(USAGE_PATH, params=query, headers=headers)
            assert (
                response.status == 200
                and response.headers["Cache-Control"] == "no-store"
            )
            result = await response.json()
            assert result["billing_authoritative"] is False
            assert [(x["feature_id"], x["units"]) for x in result["usage"]] == [
                ("R13-F01", 5.0),
                ("R13-F02", 4.0),
                ("R13-F08", 4.0),
            ]
            assert (
                await (
                    await client.get(USAGE_PATH, params=query, headers=headers)
                ).json()
                == result
            )
            foreign = await (
                await client.get(
                    USAGE_PATH,
                    params=query,
                    headers={"Authorization": f"Bearer {other}"},
                )
            ).json()
            assert [x["units"] for x in foreign["usage"]] == [1000.0, 999.0, 999.0]
    with closing(db11.connect()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b11_usage_ledger").fetchone()[0]
            == baseline
        )
        assert (
            conn.execute("SELECT count(*) FROM svd_b11_f11_span_samples").fetchone()[0]
            == 0
        )


async def test_usage_runtime_mount_validates_secrets_and_closes_auth(
    tmp_path, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer

    from app.services.prod_auth_guard import (
        AuthConfigurationError,
        SqliteAuthRepository,
    )
    from core.prod_batch11 import f11_runtime
    from core.prod_batch11.f11_usage_routes import USAGE_PATH
    from core.prod_platform.migrations import apply_all_migrations

    path = tmp_path / "mounted.db"
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SVD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        f11_runtime.configure_f11(web.Application(), path)
    assert not path.exists()
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    apply_all_migrations(path)
    with closing(SqliteAuthRepository(path)) as auth:
        _, key = auth.issue_api_key(
            tenant_id="fixture", actor_id="viewer", roles=["viewer"]
        )
    closed = []

    class TrackedAuth(SqliteAuthRepository):
        def close(self):
            closed.append(True)
            super().close()

    monkeypatch.setattr(f11_runtime, "SqliteAuthRepository", TrackedAuth)
    today = datetime.now(UTC).date()
    query = {
        "start_date": today.isoformat(),
        "end_date": (today + timedelta(days=1)).isoformat(),
    }
    app = web.Application()
    f11_runtime.configure_f11(app, path)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(USAGE_PATH, params=query)).status == 401
        response = await client.get(
            USAGE_PATH, params=query, headers={"X-API-Key": key}
        )
        assert response.status == 200
        assert response.headers["Cache-Control"] == "no-store"
        result = await response.json()
        assert result["usage"] == [] and result["workflow_runs"] == []
        assert result["billing_authoritative"] is False
        assert not closed
    assert closed == [True]


def test_workflow_counts_require_matching_durable_poll_receipts(tmp_path):
    import json
    from core.prod_batch9.repositories import Batch9SqliteDatabase
    from core.prod_batch10.repositories import Batch10SqliteDatabase

    path = tmp_path / "receipts.db"
    secret = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
    Batch9SqliteDatabase(path, **secret)
    Batch10SqliteDatabase(path, **secret)
    db = Batch11SqliteDatabase(path)
    svc = TelemetryMeteringService(db, signing_secret=secret["signing_secret"])
    event_types = [
        "com.aether.r13.multi_stream_http_3_quic_accelerator.v1",
        "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1",
        "com.aether.r13.malware_hash_quarantine_scanner.v1",
    ]
    now = "2026-12-20T12:00:00Z"
    with closing(db.connect()) as conn, conn:

        def fixture(tenant, suffix, event_type, receipt=True, bad=False):
            bridge = "bridge-" + suffix
            run = "run-" + suffix
            event = "event-" + suffix
            source = "source-" + suffix
            payload = dict(
                action="workflow.queued",
                source_event_id=source,
                source_type=event_type,
                bridge_id=bridge,
                release_status="held",
            )
            conn.execute(
                """INSERT INTO supervideodownloader_cloudevents_outbox_f13
                   (id,tenant_id,actor_id,workflow_name,trigger_event_type,target_endpoint,
                    audit_checksum,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    bridge,
                    tenant,
                    "fixture",
                    "fixture",
                    event_type,
                    "https://example.com/unused",
                    "fixture",
                    now,
                    now,
                ),
            )
            conn.execute(
                """INSERT INTO svd_b11_cloudevents_outbox
                   (id,tenant_id,event_type,source,subject,event_time,data_json,signature_hmac,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    event,
                    tenant,
                    "com.aether.r13.r03_cloudevents_durable_workflow_bridge.v1",
                    "fixture",
                    bridge,
                    now,
                    json.dumps(payload),
                    "fixture",
                    now,
                ),
            )
            conn.execute(
                """INSERT INTO svd_b11_f13_workflow_runs
                   (id,bridge_id,tenant_id,event_id,event_type,run_status,envelope_hmac,output_json,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    run,
                    bridge,
                    tenant,
                    event,
                    event_type,
                    "local_acknowledged",
                    "fixture",
                    json.dumps({"source_event_id": source}),
                    now,
                ),
            )
            if receipt:
                conn.execute(
                    """INSERT INTO svd_b11_idempotency_keys
                       (tenant_id,scope,idempotency_key,request_hash,response_json,status_code,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        tenant,
                        "f13.lifecycle_poll:" + bridge,
                        source,
                        "fixture",
                        "invalid json"
                        if bad
                        else json.dumps({"run_id": run, "status": "queued"}),
                        200,
                        now,
                    ),
                )

        for i, event_type in enumerate(event_types):
            fixture("tenant", str(i), event_type)
        fixture("tenant", "unbound", event_types[1], receipt=False)
        fixture("tenant", "corrupt", event_types[2], bad=True)
        fixture("other", "foreign", event_types[0])
        before = conn.execute("SELECT count(*) FROM svd_b11_usage_ledger").fetchone()[0]
    query = {"start_date": "2026-12-20", "end_date": "2026-12-21"}
    report = svc.transfer_usage_snapshot("tenant", **query)
    assert sorted(r["event_type"] for r in report["workflow_runs"]) == sorted(
        event_types
    )
    assert all(
        r["runs"] == 1 and r["run_status"] == "local_acknowledged"
        for r in report["workflow_runs"]
    )
    assert report == svc.transfer_usage_snapshot("tenant", **query)
    assert len(svc.transfer_usage_snapshot("other", **query)["workflow_runs"]) == 1
    assert not report["billing_authoritative"]
    with closing(db.connect()) as conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b11_usage_ledger").fetchone()[0]
            == before
        )
