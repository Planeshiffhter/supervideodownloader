"""Opt-in review queue registration; migrate before accepting local exports."""

from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch12.f19_onboarding_importer_templates import (
    OnboardingImporterService,
)
from core.prod_batch12.f19_review_routes import mount_f19_review_routes
from core.prod_batch12.f19_review_console import mount_f19_review_console
from core.prod_batch12.repositories import Batch12SqliteDatabase


def configure_f19(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    auth = None

    async def start(application: web.Application) -> None:
        nonlocal auth
        db = Batch12SqliteDatabase(database)
        with closing(db.connect()) as conn:
            for table in (
                "supervideodownloader_onboarding_progress_f19",
                "svd_b12_f19_import_jobs",
                "svd_b12_f19_import_items",
            ):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
        service = OnboardingImporterService(db, signing_secret=secrets.signing_secret)
        repository = SqliteAuthRepository(database)
        try:
            mount_f19_review_routes(
                application, ProdAuthGuard(repository, secrets), service
            )
            mount_f19_review_console(application)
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
