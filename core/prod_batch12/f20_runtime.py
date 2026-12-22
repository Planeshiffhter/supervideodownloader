"""Opt-in advisory billing views in the common authenticated listener."""

from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.f20_usage_routes import mount_billing_read_routes
from core.prod_batch12.repositories import Batch12SqliteDatabase


def configure_f20(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    auth = None

    async def start(application: web.Application) -> None:
        nonlocal auth
        db = Batch12SqliteDatabase(database)
        with closing(db.connect()) as conn:
            for table in (
                "svd_b9_usage_ledger",
                "svd_b12_f20_billing_periods",
                "supervideodownloader_billing_entitlements_f20",
            ):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
        service = BillingUsageMeteringService(db, signing_secret=secrets.signing_secret)
        auth_repository = SqliteAuthRepository(database)
        try:
            mount_billing_read_routes(
                application, ProdAuthGuard(auth_repository, secrets), service
            )
        except BaseException:
            auth_repository.close()
            raise
        auth = auth_repository

    async def stop(application: web.Application) -> None:
        nonlocal auth
        if auth is not None:
            auth.close()
            auth = None

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
