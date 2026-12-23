"""Register opt-in tenant-shared document routes after migration."""

from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch13.f22_r11_crdt_coediting import CrdtCoEditingService
from core.prod_batch13.f22_routes import mount_f22_routes
from core.prod_batch13.repositories import Batch13SqliteDatabase


def configure_f22(app: web.Application, database: Path):
    secret = load_validated_secrets()
    auth = None

    async def start(application):
        nonlocal auth
        db = Batch13SqliteDatabase(database, signing_secret=secret.signing_secret)
        with closing(db.connect()) as conn:
            conn.execute(
                "SELECT doc_id FROM supervideodownloader_collab_crdt_snapshots_f22 LIMIT 1"
            )
            conn.execute(
                "SELECT presence_id FROM supervideodownloader_collab_presence_f22 LIMIT 1"
            )
        repo = SqliteAuthRepository(database)
        try:
            mount_f22_routes(
                application, ProdAuthGuard(repo, secret), CrdtCoEditingService(db)
            )
        except BaseException:
            repo.close()
            raise
        auth = repo

    async def stop(application):
        nonlocal auth
        if auth is not None:
            auth.close()
            auth = None

    app.on_startup.append(start)
    app.on_cleanup.append(stop)
