"""Admin-only, tenant-wide analytics read endpoint; no bearer minting surface."""

from __future__ import annotations

import asyncio
from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch13.f23_r37_embedded_analytics import EmbeddedAnalyticsService
from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    RateLimitExceededError,
    CircuitOpenError,
)

OVERVIEW = (
    "/api/v2/supervideodownloader/r37-embedded-analytics-executive-dashboards/overview"
)


def configure_f23(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: EmbeddedAnalyticsService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: EmbeddedAnalyticsService(
                Batch13SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def read(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )
        if request.query:
            raise AuthGuardError(
                400, "INVALID_QUERY", "This overview accepts no parameters."
            )
        assert service is not None
        return service.executive_overview(principal.tenant_id)

    async def overview(request: web.Request) -> web.Response:
        try:
            snapshot = await asyncio.to_thread(read, request)
        except AuthGuardError as exc:
            return exc.to_response()
        except RateLimitExceededError:
            return web.json_response(
                {"error": {"code": "RATE_LIMIT_EXCEEDED"}},
                status=429,
                headers={"Cache-Control": "no-store"},
            )
        except CircuitOpenError:
            return web.json_response(
                {"error": {"code": "SERVICE_UNAVAILABLE"}},
                status=503,
                headers={"Cache-Control": "no-store"},
            )
        return web.json_response(snapshot, headers={"Cache-Control": "no-store"})

    app.on_startup.append(start)
    app.router.add_get(OVERVIEW, overview)
