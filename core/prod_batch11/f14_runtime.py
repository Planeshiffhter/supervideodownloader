"""Opt-in search API registration in the common production listener."""

from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch11.f14_r24_hybrid_search import HybridSearchAdapterService
from core.prod_batch11.f14_routes import mount_search_routes
from core.prod_batch11.repositories import Batch11SqliteDatabase


def configure_f14(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    auth = None

    async def start(application):
        nonlocal auth
        service = HybridSearchAdapterService(
            Batch11SqliteDatabase(database), signing_secret=secrets.signing_secret
        )
        repository = SqliteAuthRepository(database)
        try:
            mount_search_routes(
                application, ProdAuthGuard(repository, secrets), service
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
