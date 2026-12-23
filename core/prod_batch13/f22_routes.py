"""Tenant-shared LWW document API, with explicit editor credentials."""

import asyncio
import json
import re
import sqlite3

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch13.f22_r11_crdt_coediting import CrdtCoEditingService
from core.prod_batch13.repositories import (
    Batch13Error,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
    CircuitOpenError,
)

COLLECTION = (
    "/api/v2/supervideodownloader/r11-crdt-multiplayer-co-editing-presence/documents"
)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DomainValidationError("Duplicate JSON key.")
        result[key] = value
    return result


async def payload(request, fields):
    if (
        request.content_type != "application/json"
        or request.headers.get("Content-Encoding", "identity").lower() != "identity"
    ):
        raise DomainValidationError("Expected JSON.")
    raw = bytearray()
    async with asyncio.timeout(10):
        async for chunk in request.content.iter_chunked(16384):
            raw.extend(chunk)
            if len(raw) > 262144:
                raise web.HTTPRequestEntityTooLarge(
                    max_size=262144, actual_size=len(raw)
                )
    data = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(data, dict) or set(data) != fields:
        raise DomainValidationError("Unexpected request fields.")
    return data


def key(request):
    values = request.headers.getall("Idempotency-Key", [])
    if len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", values[0]):
        raise DomainValidationError("A bounded Idempotency-Key is required.")
    return values[0]


def mount_f22_routes(
    app: web.Application, guard: ProdAuthGuard, service: CrdtCoEditingService
):
    async def dispatch(request):
        try:
            write = request.method == "POST"
            identity = guard.authenticate_request(
                request, required_role="operator" if write else "viewer"
            )
            if write and identity.auth_method != "api_key":
                raise AuthGuardError(
                    403, "API_KEY_REQUIRED", "Writes require an explicit API key."
                )
            if request.query:
                raise DomainValidationError("Unexpected query.")
            mode = request.match_info.route.name
            scope = {"tenant_id": identity.tenant_id, "actor_id": identity.actor_id}
            if mode == "f22-create":
                data = await payload(
                    request,
                    {"room_slug", "title", "initial_state", "max_concurrent_editors"},
                )
                code, row = await asyncio.to_thread(
                    service.create_doc, **scope, **data, idempotency_key=key(request)
                )
                return no_store_json(row, status=code)
            doc = request.match_info["doc_id"]
            if mode == "f22-read":
                row = await asyncio.to_thread(service.get_doc, identity.tenant_id, doc)
                return no_store_json(row)
            if mode == "f22-delta":
                data = await payload(request, {"operations", "expected_version"})
                code, row = await asyncio.to_thread(
                    service.merge_delta,
                    **scope,
                    doc_id=doc,
                    **data,
                    idempotency_key=key(request),
                )
                return no_store_json(row, status=code)
            data = await payload(request, {"cursor", "lamport_clock"})
            row = await asyncio.to_thread(
                service.heartbeat_presence, **scope, doc_id=doc, **data
            )
            return no_store_json(row)
        except AuthGuardError as error:
            return error.to_response()
        except web.HTTPRequestEntityTooLarge:
            return no_store_json({"code": "BODY_TOO_LARGE"}, status=413)
        except TimeoutError:
            return no_store_json({"code": "BODY_TIMEOUT"}, status=408)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            return no_store_json({"code": "INVALID_BODY"}, status=400)
        except ResourceNotFoundError as error:
            return no_store_json({"code": error.code}, status=404)
        except OptimisticLockError as error:
            return no_store_json(
                {"code": error.code, "current_version": error.current_version},
                status=409,
            )
        except (RateLimitExceededError, CircuitOpenError) as error:
            return no_store_json(
                {"code": error.code},
                status=429 if isinstance(error, RateLimitExceededError) else 503,
            )
        except Batch13Error as error:
            return no_store_json(
                {"code": error.code},
                status=409
                if error.code
                in {
                    "DUPLICATE_ROOM_SLUG",
                    "IDEMPOTENCY_CONFLICT",
                    "MAX_CONCURRENT_EDITORS_EXCEEDED",
                }
                else 400,
            )
        except sqlite3.Error:
            return no_store_json({"code": "COLLAB_UNAVAILABLE"}, status=503)

    app.router.add_post(COLLECTION, dispatch, name="f22-create")
    app.router.add_get(
        COLLECTION + "/{doc_id}", dispatch, name="f22-read", allow_head=False
    )
    app.router.add_post(COLLECTION + "/{doc_id}/delta", dispatch, name="f22-delta")
    app.router.add_post(
        COLLECTION + "/{doc_id}/presence", dispatch, name="f22-presence"
    )
