"""Local authenticated integration review; no peer calls or token forwarding."""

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
from core.prod_batch16.f40_final_platform_integration import (
    FinalPlatformIntegrationService,
)
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/final-platform-integration/reviews"
# Fixed paths; an installed schema or registered handler is not evidence of feature acceptance.
ROUTES = {
    "health": ("GET", "/healthz"),
    "F36": (
        "POST",
        "/api/v2/supervideodownloader/active-active-multi-region-geo-replication/topologies",
    ),
    "F37": (
        "POST",
        "/api/v2/supervideodownloader/cross-org-federated-sharing-data-marketplace/listings",
    ),
    "F38": ("GET", "/workspace/batch-16/f38/queue"),
    "F40": ("POST", BASE),
}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field.")
        result[key] = value
    return result


def configure_f40(app, database):
    secrets = load_validated_secrets()
    svc = None

    async def start(_):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: FinalPlatformIntegrationService(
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
            ident = request.match_info.get("cert_id")
            if request.method == "GET":
                doc = await asyncio.to_thread(
                    svc.local_review, **identity, cert_id=ident
                )
                inventory = {
                    (route.method, route.resource.canonical)
                    for route in app.router.routes()
                    if route.resource is not None
                }
                return reply(
                    doc
                    | {
                        "local_routes_registered": {
                            code: target in inventory for code, target in ROUTES.items()
                        },
                        "route_registration_is_acceptance": False,
                    }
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
            if not isinstance(body, dict) or not {"platform_version"} <= set(body) <= {
                "platform_version",
                "reported_batches",
                "reported_features",
                "reported_tests",
            }:
                raise ValueError("Invalid claims")
            status, doc = await asyncio.to_thread(
                svc.certify_platform,
                **identity,
                platform_version=body["platform_version"],
                batches_verified=body.get("reported_batches", 0),
                features_verified=body.get("reported_features", 0),
                tests_passed=body.get("reported_tests", 0),
                idempotency_key=key,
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
            return reply({"error": {"code": "INVALID_REVIEW"}}, 400)
        except ResourceNotFoundError:
            return reply({"error": {"code": "NOT_FOUND"}}, 404)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)
        except CircuitOpenError:
            return reply({"error": {"code": "SERVICE_UNAVAILABLE"}}, 503)

    app.on_startup.append(start)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{cert_id}", handle)
