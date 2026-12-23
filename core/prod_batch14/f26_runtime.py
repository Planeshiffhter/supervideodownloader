"""Read-only tenant-admin comms review counters, no outbound or webhook endpoint."""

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
from core.prod_batch14.f26_r25_branded_email import BrandedEmailEdgeService
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    CircuitOpenError,
    RateLimitExceededError,
)

OVERVIEW = "/api/v2/supervideodownloader/r25-branded-email-edge-inbound-reply-pipe/review-overview"


def configure_f26(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: BrandedEmailEdgeService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: BrandedEmailEdgeService(
                Batch14SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def read(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )
        if request.query:
            raise AuthGuardError(
                400, "INVALID_QUERY", "Query parameters are not accepted."
            )
        assert service is not None
        return service.review_overview(principal.tenant_id)

    async def overview(request: web.Request) -> web.Response:
        try:
            data = await asyncio.to_thread(read, request)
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
        return web.json_response(data, headers={"Cache-Control": "no-store"})

    app.on_startup.append(start)
    app.router.add_get(OVERVIEW, overview)
