"""Read-only admin context enrichment using the existing workspace search guard."""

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
from core.prod_batch14.f28_r42_lightrag_graph import LightRagGraphService
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    RateLimitExceededError,
    CircuitOpenError,
)
from core.prod_platform.runtime import FeatureUnavailableError

BASE = "/api/v2/supervideodownloader/r42-lightrag-multi-hop-context-enrichment/entities"


def configure_f28(app: web.Application, database: Path) -> None:
    try:
        # Require the actual F14 guard, never substitute an unfiltered lookup.
        from core.prod_batch11.f14_r24_hybrid_search import _held_artifact
    except ImportError as exc:
        raise FeatureUnavailableError(
            "The F28 context API requires the F14 workspace search guard."
        ) from exc
    if not callable(_held_artifact):
        raise FeatureUnavailableError(
            "The F28 context API requires the F14 workspace search guard."
        )
    secrets = load_validated_secrets()
    service: LightRagGraphService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: LightRagGraphService(
                Batch14SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def read(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )
        if set(request.query) - {"max_hops"} or len(request.query) > 1:
            raise AuthGuardError(400, "INVALID_QUERY", "Only max_hops is accepted.")
        hops = request.query.get("max_hops", "2")
        if hops not in ("1", "2", "3", "4"):
            raise AuthGuardError(400, "INVALID_HOPS", "max_hops must be 1–4.")
        assert service is not None
        return service.query_workspace_context(
            tenant_id=principal.tenant_id,
            seed_entity_id=request.match_info["entity_id"],
            max_hops=int(hops),
        )

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def context(request: web.Request) -> web.Response:
        try:
            result = await asyncio.to_thread(read, request)
        except AuthGuardError as exc:
            return exc.to_response()
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except DomainValidationError:
            return error(400, "INVALID_CONTEXT_REQUEST")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        return web.json_response(result, headers={"Cache-Control": "no-store"})

    app.on_startup.append(start)
    app.router.add_get(BASE + "/{entity_id}/context", context)
