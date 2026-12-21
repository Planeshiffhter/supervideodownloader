"""Common HTTP application lifecycle for production transfer services."""

import asyncio
from pathlib import Path

from aiohttp import web

from core.prod_platform.migrations import apply_all_migrations


async def health(request: web.Request) -> web.Response:
    """Report readiness after the application has started."""
    return web.json_response({"status": "ok"}, headers={"Cache-Control": "no-store"})


def create_application(database: Path) -> web.Application:
    """Build the app; failed migrations prevent the listener from starting."""
    app = web.Application()

    async def migrate(application: web.Application) -> None:
        await asyncio.to_thread(apply_all_migrations, database)

    app.on_startup.append(migrate)
    app.router.add_get("/healthz", health)
    return app
