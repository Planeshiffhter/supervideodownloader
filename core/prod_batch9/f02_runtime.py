"""Lifecycle registration for the authenticated F02 queue."""

from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch9.f02_console import mount_f02_console
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.f02_routes import mount_fetch_routes
from core.prod_batch9.repositories import Batch9SqliteDatabase


def configure_f02(app: web.Application, database: Path) -> None:
    """Attach the queue after shared migrations; never launch a worker here."""
    secrets = load_validated_secrets()
    auth: SqliteAuthRepository | None = None

    async def start(application: web.Application) -> None:
        nonlocal auth
        service = ResumableBlake3FetcherService(
            Batch9SqliteDatabase(
                database,
                signing_secret=secrets.signing_secret,
                encryption_key=secrets.encryption_key,
            )
        )
        repository = SqliteAuthRepository(database)
        try:
            mount_fetch_routes(application, ProdAuthGuard(repository, secrets), service)
            mount_f02_console(application)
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
