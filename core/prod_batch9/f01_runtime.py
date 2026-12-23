"""Lifecycle registration for R13-F01's authenticated control plane."""

from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.f01_transfer_routes import mount_transfer_routes
from core.prod_batch9.repositories import Batch9SqliteDatabase


def configure_f01(app: web.Application, database: Path) -> None:
    """Attach F01 after shared startup migrations; never launch a transfer worker."""
    secrets = load_validated_secrets()
    auth: SqliteAuthRepository | None = None

    async def start(application: web.Application) -> None:
        nonlocal auth
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                database,
                signing_secret=secrets.signing_secret,
                encryption_key=secrets.encryption_key,
            )
        )
        repo = SqliteAuthRepository(database)
        try:
            mount_transfer_routes(application, ProdAuthGuard(repo, secrets), service)
        except BaseException:
            repo.close()
            raise
        auth = repo

    async def stop(application: web.Application) -> None:
        nonlocal auth
        if auth is not None:
            auth.close()
            auth = None

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
