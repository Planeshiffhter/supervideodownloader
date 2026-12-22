"""Opt-in read-only usage API registration in the common listener."""

from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch11.f11_r07_telemetry_metering import TelemetryMeteringService
from core.prod_batch11.f11_usage_routes import mount_transfer_usage_routes
from core.prod_batch11.repositories import Batch11SqliteDatabase


def configure_f11(app: web.Application, database: Path) -> None:
    """Attach the usage reader after foundation migrations, close auth on exit."""
    secrets = load_validated_secrets()
    auth = None

    async def start(application: web.Application) -> None:
        nonlocal auth
        db = Batch11SqliteDatabase(database)
        with closing(db.connect()) as conn:
            for table in ("svd_b9_usage_ledger", "svd_b10_usage_ledger"):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
        service = TelemetryMeteringService(db, signing_secret=secrets.signing_secret)
        repository = SqliteAuthRepository(database)
        try:
            mount_transfer_usage_routes(
                application, ProdAuthGuard(repository, secrets), service
            )
        except BaseException:
            repository.close()
            raise
        auth = repository

    async def stop(application: web.Application) -> None:
        nonlocal auth
        if auth is not None:
            auth.close()
            auth = None

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
