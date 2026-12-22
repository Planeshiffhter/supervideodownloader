"""Authenticated local billing previews and lifecycle, with no payment action."""

from contextlib import closing
from datetime import UTC, datetime

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import AuthConfigurationError, SqliteAuthRepository
from core.prod_batch12 import f20_runtime
from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.f20_usage_routes import PREVIEW_PATH, PERIOD_PATH
from core.prod_batch12.repositories import Batch12SqliteDatabase
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


async def test_f20_admin_views_no_write_and_tenant_checks(tmp_path, monkeypatch):
    path = tmp_path / "read.db"
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SVD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        f20_runtime.configure_f20(web.Application(), path)
    assert not path.exists()
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    apply_all_migrations(path)
    db = Batch12SqliteDatabase(path)
    svc = BillingUsageMeteringService(db, signing_secret="s" * 32)
    month = datetime.now(UTC).strftime("%Y-%m")
    ent = svc.create_entitlement(
        "tenant",
        "admin",
        plan_tier="pro",
        monthly_quota_gb=2,
        billing_email="fixture@example.invalid",
    )
    svc.meter_and_invoice(
        "tenant",
        "admin",
        ent["id"],
        period_label=month,
        delta_gb=3,
        idempotency_key="fixture",
    )
    source = Batch9SqliteDatabase(
        path, signing_secret="s" * 32, encryption_key="e" * 32
    )
    for tenant, size in (("tenant", 17), ("other", 990)):
        source.record_usage(
            tenant_id=tenant,
            actor_id="fixture",
            feature_id="R13-F01",
            resource_id="private-fixture",
            operation="verified_held_artifact",
            unit_kind="bytes",
            units=size,
        )
    with closing(SqliteAuthRepository(path)) as auth:
        key_id, key = auth.issue_api_key(
            tenant_id="tenant", actor_id="admin", roles=["admin"]
        )
        _, viewer = auth.issue_api_key(
            tenant_id="tenant", actor_id="viewer", roles=["viewer"]
        )
        _, other = auth.issue_api_key(
            tenant_id="other", actor_id="owner", roles=["owner"]
        )
    tracked = []

    class TrackedAuth(SqliteAuthRepository):
        def close(self):
            tracked.append(True)
            super().close()

    monkeypatch.setattr(f20_runtime, "SqliteAuthRepository", TrackedAuth)
    query = {"period": month}
    headers = {"X-API-Key": key}
    period = PERIOD_PATH.format(entitlement_id=ent["id"])

    def counts():
        with closing(db.connect()) as conn:
            return tuple(
                conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                for t in (
                    "svd_b12_f20_usage_invoices",
                    "svd_b12_f20_billing_periods",
                    "svd_b12_usage_ledger",
                    "svd_b12_cloudevents_outbox",
                    "svd_b9_usage_ledger",
                )
            )

    before = counts()
    app = web.Application()
    f20_runtime.configure_f20(app, path)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(PREVIEW_PATH, params=query)).status == 401
        assert (
            await client.get(PREVIEW_PATH, params=query, headers={"X-API-Key": viewer})
        ).status == 403
        assert (
            await client.get(
                PREVIEW_PATH, params=query, headers=headers | {"X-Tenant-Id": "other"}
            )
        ).status == 403
        assert (
            await client.get(
                PREVIEW_PATH, params=query | {"tenant_id": "other"}, headers=headers
            )
        ).status == 400
        assert (
            await client.get(
                PREVIEW_PATH,
                params=[("period", month), ("period", month)],
                headers=headers,
            )
        ).status == 400
        assert (
            await client.get(
                PREVIEW_PATH, params={"period": "0000-01"}, headers=headers
            )
        ).status == 400
        assert (
            await client.post(PREVIEW_PATH, json=query, headers=headers)
        ).status == 405
        response = await client.get(PREVIEW_PATH, params=query, headers=headers)
        assert (
            response.status == 200 and response.headers["Cache-Control"] == "no-store"
        )
        body = await response.json()
        assert body["held_artifacts"]["verified_bytes"] == 17
        assert not body["billing_authoritative"] and not body["invoice_created"]
        foreign = await client.get(
            PREVIEW_PATH, params=query, headers={"X-API-Key": other}
        )
        assert (await foreign.json())["held_artifacts"]["verified_bytes"] == 990
        assert (
            await client.get(period, params=query, headers={"X-API-Key": other})
        ).status == 404
        response = await client.get(period, params=query, headers=headers)
        assert (
            response.status == 200 and response.headers["Cache-Control"] == "no-store"
        )
        draft = await response.json()
        assert draft["consumed_gb"] == 3 and not draft["billing_authoritative"]
        assert "fixture@example.invalid" not in str(draft)
        assert counts() == before
        with closing(SqliteAuthRepository(path)) as auth:
            auth.revoke_api_key(key_id)
        assert (
            await client.get(PREVIEW_PATH, params=query, headers=headers)
        ).status == 401
        assert not tracked
    assert tracked == [True]
