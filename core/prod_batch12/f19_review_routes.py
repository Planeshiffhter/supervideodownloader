"""Authenticated local-export review queue. No download or remote import execution."""

import asyncio
import json
import re
import sqlite3

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch12.f19_local_import import MAX_IMPORT_BYTES
from core.prod_batch12.f19_onboarding_importer_templates import (
    OnboardingImporterService,
)
from core.prod_batch12.repositories import (
    Batch12Error,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE_PATH = "/api/v2/supervideodownloader/zero-friction-importer-interactive-templates"
ONBOARDINGS = BASE_PATH + "/onboardings"
IMPORTS = ONBOARDINGS + "/{onboarding_id}/imports"
ITEMS = BASE_PATH + "/imports/{job_id}/items"


def _public_summary(row):
    return {
        k: v
        for k, v in row.items()
        if k not in {"audit_checksum", "attestation_hmac", "source_url", "tenant_id"}
    }


def _key(request):
    values = request.headers.getall("Idempotency-Key", [])
    if len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", values[0]):
        raise DomainValidationError("A bounded Idempotency-Key is required.")
    return values[0]


def _page(request):
    if set(request.query) - {"limit", "offset"} or any(
        len(request.query.getall(k)) != 1 for k in request.query
    ):
        raise DomainValidationError("Invalid pagination.")
    limit = request.query.get("limit", "100")
    offset = request.query.get("offset", "0")
    if (
        not re.fullmatch(r"[0-9]{1,3}", limit)
        or not re.fullmatch(r"[0-9]{1,7}", offset)
        or not 1 <= int(limit) <= 100
    ):
        raise DomainValidationError("Invalid pagination.")
    return {"limit": int(limit), "offset": int(offset)}


async def _bounded_body(request, max_bytes, content_type):
    if (
        request.content_type != content_type
        or request.headers.get("Content-Encoding", "identity").lower() != "identity"
    ):
        raise DomainValidationError("Invalid export content type or encoding.")
    if request.content_length is not None and request.content_length > max_bytes:
        raise web.HTTPRequestEntityTooLarge(
            max_size=max_bytes, actual_size=request.content_length
        )
    body = bytearray()
    async with asyncio.timeout(10):
        async for chunk in request.content.iter_chunked(16384):
            body.extend(chunk)
            if len(body) > max_bytes:
                raise web.HTTPRequestEntityTooLarge(
                    max_size=max_bytes, actual_size=len(body)
                )
    if not body:
        raise DomainValidationError("Empty request.")
    return bytes(body)


def _unique_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise DomainValidationError("Duplicate JSON key.")
        result[k] = v
    return result


def mount_f19_review_routes(
    app: web.Application, guard: ProdAuthGuard, service: OnboardingImporterService
) -> None:
    def principal(request):
        identity = guard.authenticate_request(request, required_role="operator")
        if request.method == "POST" and identity.auth_method != "api_key":
            raise AuthGuardError(
                403, "API_KEY_REQUIRED", "Writes require an explicit API key."
            )
        return identity

    async def dispatch(request):
        try:
            identity = principal(request)
            tid, actor = identity.tenant_id, identity.actor_id
            mode = request.match_info.route.name
            if mode == "f19-create":
                if request.query:
                    raise DomainValidationError("Unexpected query.")
                key = _key(request)
                payload = json.loads(
                    await _bounded_body(request, 16384, "application/json"),
                    object_pairs_hook=_unique_object,
                )
                if (
                    not isinstance(payload, dict)
                    or set(payload) != {"workspace_name", "template_slug"}
                    or any(
                        not isinstance(v, str)
                        or not 1 <= len(v.strip()) <= 128
                        or any(ord(c) < 32 for c in v)
                        for v in payload.values()
                    )
                ):
                    raise DomainValidationError(
                        "Workspace name and template slug required."
                    )
                row = await asyncio.to_thread(
                    service.create_onboarding,
                    tid,
                    actor,
                    **payload,
                    idempotency_key=key,
                )
                return no_store_json(_public_summary(row), status=201)
            if mode == "f19-upload":
                if (
                    set(request.query) != {"format"}
                    or len(request.query.getall("format")) != 1
                ):
                    raise DomainValidationError("One export format required.")
                key = _key(request)
                raw = await _bounded_body(
                    request, MAX_IMPORT_BYTES, "application/octet-stream"
                )
                row = await asyncio.to_thread(
                    service.import_local_export,
                    tid,
                    actor,
                    request.match_info["onboarding_id"],
                    source_format=request.query["format"],
                    raw=raw,
                    idempotency_key=key,
                )
                return no_store_json(_public_summary(row), status=201)
            if mode == "f19-list":
                rows = await asyncio.to_thread(
                    service.list_onboardings, tid, **_page(request)
                )
                return no_store_json({"items": [_public_summary(row) for row in rows]})
            if mode == "f19-detail":
                if request.query:
                    raise DomainValidationError("Unexpected query.")
                row = await asyncio.to_thread(
                    service.get_onboarding, tid, request.match_info["onboarding_id"]
                )
                return no_store_json(_public_summary(row))
            if mode == "f19-jobs":
                page = _page(request)
                oid = request.match_info["onboarding_id"]
                await asyncio.to_thread(service.get_onboarding, tid, oid)
                rows = await asyncio.to_thread(
                    service.list_import_jobs, tid, oid, **page
                )
                return no_store_json({"items": [_public_summary(row) for row in rows]})
            if request.query:
                raise DomainValidationError("Unexpected query.")
            rows = await asyncio.to_thread(
                service.list_import_items, tid, request.match_info["job_id"]
            )
            return no_store_json(
                {
                    "items": rows,
                    "queue_status": "review_required",
                    "download_started": False,
                }
            )
        except AuthGuardError as error:
            return error.to_response()
        except web.HTTPRequestEntityTooLarge:
            return no_store_json({"code": "BODY_TOO_LARGE"}, status=413)
        except TimeoutError:
            return no_store_json({"code": "BODY_TIMEOUT"}, status=408)
        except (ValueError, UnicodeError, RecursionError):
            return no_store_json({"code": "INVALID_EXPORT"}, status=400)
        except (RateLimitExceededError, CircuitOpenError) as error:
            response = no_store_json(
                {"code": error.code},
                status=429 if isinstance(error, RateLimitExceededError) else 503,
            )
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        except ResourceNotFoundError as error:
            return no_store_json({"code": error.code}, status=404)
        except OptimisticLockError as error:
            return no_store_json({"code": error.code}, status=409)
        except Batch12Error as error:
            return no_store_json(
                {"code": error.code},
                status=409 if error.code == "IDEMPOTENCY_PAYLOAD_MISMATCH" else 400,
            )
        except sqlite3.Error:
            return no_store_json({"code": "IMPORT_UNAVAILABLE"}, status=503)

    app.router.add_post(ONBOARDINGS, dispatch, name="f19-create")
    app.router.add_get(ONBOARDINGS, dispatch, name="f19-list", allow_head=False)
    app.router.add_get(
        ONBOARDINGS + "/{onboarding_id}", dispatch, name="f19-detail", allow_head=False
    )
    app.router.add_post(IMPORTS, dispatch, name="f19-upload")
    app.router.add_get(IMPORTS, dispatch, name="f19-jobs", allow_head=False)
    app.router.add_get(ITEMS, dispatch, name="f19-items", allow_head=False)
