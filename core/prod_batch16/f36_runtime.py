"""Admin-only local topology planning and advisory routing review."""

import asyncio
import json
from contextlib import closing

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch16.f36_geo_replication import GeoReplicationService
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = (
    "/api/v2/supervideodownloader/active-active-multi-region-geo-replication/topologies"
)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def configure_f36(app, database):
    secrets = load_validated_secrets()
    svc = None

    async def start(_):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: GeoReplicationService(
                Batch16SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def auth(request):
        with closing(SqliteAuthRepository(database)) as repo:
            key = request.headers.get("X-API-Key", "").strip()
            if (
                request.headers.get("Authorization")
                or not key
                or repo.lookup_api_key(key) is None
            ):
                raise AuthGuardError(
                    401, "UNAUTHENTICATED", "Explicit API key required."
                )
            return ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
            )

    def reply(doc, status=200):
        return web.json_response(
            doc,
            status=status,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    async def handle(request):
        try:
            p = await asyncio.to_thread(auth, request)
            assert svc is not None
            if request.query:
                raise ValueError("Unexpected query")
            identity = {"tenant_id": p.tenant_id, "actor_id": p.actor_id}
            if request.method == "GET":
                return reply(
                    await asyncio.to_thread(
                        svc.routing_review,
                        **identity,
                        topology_id=request.match_info["topology_id"],
                    )
                )
            key = request.headers.get("Idempotency-Key", "")
            if (
                not 1 <= len(key) <= 128
                or request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 4096
            ):
                raise ValueError("Invalid body")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=unique,
            )
            if not isinstance(body, dict) or not {
                "home_region",
                "replica_regions",
            } <= set(body) <= {
                "home_region",
                "replica_regions",
                "conflict_strategy",
                "rpo_seconds",
            }:
                raise ValueError("Invalid fields")
            status, doc = await asyncio.to_thread(
                svc.create_topology, **identity, **body, idempotency_key=key
            )
            return reply(doc, status)
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return reply({"error": {"code": "INVALID_TOPOLOGY"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)
        except CircuitOpenError:
            return reply({"error": {"code": "SERVICE_UNAVAILABLE"}}, 503)

    app.on_startup.append(start)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{topology_id}/routing-review", handle)
