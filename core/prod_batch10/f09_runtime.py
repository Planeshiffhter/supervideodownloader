"""Opt-in local relationship routes; validate database and auth before serving."""

from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch10.f09_r22_rebac_isolation import R22RebacIsolationService
from core.prod_batch10.f09_routes import mount_f09_routes
from core.prod_batch10.repositories import Batch10SqliteDatabase


def configure_f09(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    auth = None

    async def start(application):
        nonlocal auth
        db = Batch10SqliteDatabase(
            database,
            signing_secret=secrets.signing_secret,
            encryption_key=secrets.encryption_key,
        )
        with closing(db.connect()) as conn:
            conn.execute(
                "SELECT id FROM supervideodownloader_reliability_incidents_f09 LIMIT 1"
            )
            conn.execute("SELECT tuple_id FROM svd_b10_f09_rebac_tuples LIMIT 1")
        repository = SqliteAuthRepository(database)
        try:
            mount_f09_routes(
                application,
                ProdAuthGuard(repository, secrets),
                R22RebacIsolationService(db),
            )
        except BaseException:
            repository.close()
            raise
        auth = repository

    async def stop(application):
        nonlocal auth
        if auth is not None:
            auth.close()
            auth = None

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
