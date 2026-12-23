"""Authenticated private listing draft and proposal review API."""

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
from core.prod_batch16.f37_federated_sharing import (
    FederatedSharingMarketplaceService,
    unique,
)
from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = (
    "/api/v2/supervideodownloader/cross-org-federated-sharing-data-marketplace/listings"
)


def configure_f37(app, database):
    secrets = load_validated_secrets()
    svc = None

    async def start(_):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: FederatedSharingMarketplaceService(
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
            ident = request.match_info.get("listing_id")
            name = request.match_info.route.name
            if name == "f37_get":
                return reply(
                    await asyncio.to_thread(
                        svc.get_listing, listing_id=ident, **identity
                    )
                )
            key = request.headers.get("Idempotency-Key", "")
            if (
                request.content_type != "application/json"
                or request.headers.get("Content-Encoding", "identity").lower()
                != "identity"
                or not 1 <= (request.content_length or 0) <= 32768
            ):
                raise ValueError("Invalid body")
            body = json.loads(
                await asyncio.wait_for(request.read(), timeout=5),
                object_pairs_hook=unique,
            )
            if not isinstance(body, dict):
                raise ValueError("Invalid body")
            if (
                name == "f37_create"
                and 1 <= len(key) <= 128
                and {"dataset_slug", "title"}
                <= set(body)
                <= {
                    "dataset_slug",
                    "title",
                    "price_usd",
                    "license_code",
                    "manifest_text",
                }
            ):
                status, doc = await asyncio.to_thread(
                    svc.create_listing, **identity, **body, idempotency_key=key
                )
                return reply(doc, status)
            if (
                name == "f37_propose"
                and 1 <= len(key) <= 128
                and {"grantee_org", "expires_at"}
                <= set(body)
                <= {"grantee_org", "expires_at", "scope"}
            ):
                doc = await asyncio.to_thread(
                    svc.grant_access,
                    **identity,
                    listing_id=ident,
                    **body,
                    idempotency_key=key,
                )
                return reply(doc, 201)
            if name == "f37_retire" and set(body) == {"expected_version"}:
                return reply(
                    await asyncio.to_thread(
                        svc.delete_listing, **identity, listing_id=ident, **body
                    )
                )
            raise ValueError("Invalid request")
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
        except OptimisticLockError:
            return reply({"error": {"code": "VERSION_CONFLICT"}}, 409)
        except RateLimitExceededError:
            return reply({"error": {"code": "RATE_LIMIT_EXCEEDED"}}, 429)
        except CircuitOpenError:
            return reply({"error": {"code": "SERVICE_UNAVAILABLE"}}, 503)

    app.on_startup.append(start)
    app.router.add_post(BASE, handle, name="f37_create")
    app.router.add_get(BASE + "/{listing_id}", handle, name="f37_get")
    app.router.add_post(
        BASE + "/{listing_id}/propose-grant", handle, name="f37_propose"
    )
    app.router.add_post(BASE + "/{listing_id}/retire", handle, name="f37_retire")
