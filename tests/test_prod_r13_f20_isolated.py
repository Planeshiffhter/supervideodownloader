"""Isolated 1-feature-per-PR regression tests for R13-F20."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.repositories import Batch12SqliteDatabase


def test_r13_f20_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch12SqliteDatabase(tmp_path / "r13_f20.db")
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    assert svc is not None
    assert svc.list_entitlements("tenant-alpha") == []
    assert svc.list_entitlements("tenant-beta") == []


def test_period_drafts_are_incremental_fixed_point_and_not_charge_authority(tmp_path):
    import pytest
    from core.prod_batch12.repositories import DomainValidationError

    db = Batch12SqliteDatabase(tmp_path / "billing.db")
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    ent = svc.create_entitlement(
        "tenant",
        "actor",
        plan_tier="pro",
        monthly_quota_gb=10,
        overage_rate_cents_per_gb=10,
        billing_email="fixture@example.com",
    )
    args = ("tenant", "actor", ent["id"])
    first = svc.meter_and_invoice(
        *args, period_label="2026-12", delta_gb=8, idempotency_key="first"
    )
    assert first["total_cents"] == 1200 and first["invoice_status"] == "draft"
    assert first["billing_authoritative"] is False
    assert (
        svc.meter_and_invoice(
            *args, period_label="2026-12", delta_gb=8, idempotency_key="first"
        )
        == first
    )
    second = svc.meter_and_invoice(
        *args, period_label="2026-12", delta_gb=5, idempotency_key="second"
    )
    assert second["total_cents"] == 30 and second["consumed_gb"] == 13
    assert (
        svc.period_summary("tenant", ent["id"], "2026-12")["quoted_total_cents"] == 1230
    )
    # Existing period terms stay pinned, despite a plan configuration update.
    svc.update_entitlement(
        *args, expected_version=1, monthly_quota_gb=1, overage_rate_cents_per_gb=50
    )
    third = svc.meter_and_invoice(
        *args, period_label="2026-12", delta_gb=0.0001, idempotency_key="third"
    )
    assert third["total_cents"] == 1
    other = svc.meter_and_invoice(
        *args, period_label="2027-01", delta_gb=2, idempotency_key="other"
    )
    assert other["consumed_gb"] == 2 and other["total_cents"] == 1250
    assert svc.verify_invoice_receipt(first) and svc.verify_invoice_receipt(second)
    assert not svc.verify_invoice_receipt(first | {"invoice_status": "finalized"})
    assert not svc.verify_invoice_receipt(first | {"billing_authoritative": True})
    assert not svc.verify_invoice_receipt(first | {"total_cents": 1})
    assert all(svc.verify_invoice_receipt(x) for x in svc.list_invoices("tenant"))
    for invalid in (float("nan"), float("inf"), True, -1, 0.00001):
        with pytest.raises(DomainValidationError):
            svc.meter_and_invoice(
                *args,
                period_label="2026-12",
                delta_gb=invalid,
                idempotency_key="invalid",
            )


def test_draft_outbox_failure_and_concurrent_replay_are_atomic(tmp_path):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor
    import pytest

    db = Batch12SqliteDatabase(tmp_path / "billing.db")
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    ent = svc.create_entitlement(
        "tenant",
        "actor",
        plan_tier="pro",
        monthly_quota_gb=10,
        billing_email="fixture@example.com",
    )

    def meter():
        return svc.meter_and_invoice(
            "tenant",
            "actor",
            ent["id"],
            period_label="2026-12",
            delta_gb=3,
            idempotency_key="once",
        )

    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_invoice BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture rollback'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        meter()
    assert svc.list_invoices("tenant") == []
    assert svc.get_entitlement("tenant", ent["id"])["used_gb"] == 0
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b12_f20_billing_periods").fetchone()[
                0
            ]
            == 0
        )
        conn.execute("DROP TRIGGER stop_invoice")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: meter(), range(2)))
    assert results[0] == results[1]
    assert len(svc.list_invoices("tenant")) == 1
    assert svc.period_summary("tenant", ent["id"], "2026-12")["consumed_gb"] == 3
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT cost_micro_usd FROM svd_b12_usage_ledger WHERE operation='meter_draft'"
            ).fetchone()[0]
            == 0
        )


def test_legacy_billing_requires_reconciliation_and_receipts_are_retained(tmp_path):
    from contextlib import closing
    import pytest
    from core.prod_batch12.repositories import DomainValidationError

    db = Batch12SqliteDatabase(tmp_path / "billing.db")
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    ent = svc.create_entitlement(
        "tenant",
        "actor",
        plan_tier="free",
        monthly_quota_gb=10,
        billing_email="fixture@example.com",
    )
    with closing(db.connect()) as conn, conn:
        conn.execute(
            """INSERT INTO svd_b12_f20_usage_invoices
            (id,entitlement_id,tenant_id,period_label,consumed_gb,overage_gb,total_cents,invoice_status,receipt_hmac,created_at)
            VALUES('legacy',?,'tenant','2026-12',1,0,0,'finalized','fixture','fixture')""",
            (ent["id"],),
        )
    with pytest.raises(DomainValidationError, match="reconciliation"):
        svc.meter_and_invoice(
            "tenant",
            "actor",
            ent["id"],
            period_label="2027-01",
            delta_gb=1,
            idempotency_key="once",
        )
    with pytest.raises(DomainValidationError, match="retention"):
        svc.delete_entitlement("tenant", "actor", ent["id"], expected_version=1)
    assert len(svc.list_invoices("tenant")) == 1


def test_transfer_preview_reads_only_actual_checkpoint_byte_units(tmp_path):
    from datetime import UTC, datetime
    from core.prod_batch9.repositories import Batch9SqliteDatabase

    db = Batch12SqliteDatabase(tmp_path / "preview.db")
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    source = Batch9SqliteDatabase(
        db.db_path, signing_secret="s" * 32, encryption_key="e" * 32
    )
    for tenant, operation, kind, units in (
        ("tenant", "checkpoint_chunk", "bytes", 7),
        ("tenant", "checkpoint_chunk", "bytes", 3),
        ("tenant", "create_fetch", "ops", 999),
        ("other", "checkpoint_chunk", "bytes", 999),
    ):
        source.record_usage(
            tenant_id=tenant,
            actor_id="operator",
            feature_id="R13-F02",
            resource_id="fixture",
            operation=operation,
            units=units,
            unit_kind=kind,
        )
    for tenant, units in (("tenant", 13), ("other", 777)):
        source.record_usage(
            tenant_id=tenant,
            actor_id="operator",
            feature_id="R13-F01",
            resource_id="fixture",
            operation="verified_held_artifact",
            unit_kind="bytes",
            units=units,
        )
    month = datetime.now(UTC).strftime("%Y-%m")
    result = svc.preview_transfer_bytes("tenant", month)
    assert result["checkpoint_bytes"] == 10 and result["entries"] == 2
    assert result["held_artifacts"] == {
        "source_feature": "R13-F01",
        "verified_bytes": 13,
        "entries": 1,
    }
    assert (
        svc.preview_transfer_bytes("other", month)["held_artifacts"]["verified_bytes"]
        == 777
    )
    assert (
        result["billing_authoritative"] is False and result["invoice_created"] is False
    )
    assert svc.preview_transfer_bytes("other", month)["checkpoint_bytes"] == 999
    assert svc.list_invoices("tenant") == []
