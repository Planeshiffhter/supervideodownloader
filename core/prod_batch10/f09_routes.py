"""Local tenant relationship administration and authenticated self-checks."""

import asyncio
import json
import re
import sqlite3

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch10.f09_r22_rebac_isolation import R22RebacIsolationService
from core.prod_batch10.repositories import (
    Batch10Error,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    RateLimitExceededError,
    CircuitOpenError,
)

BASE = "/api/v2/supervideodownloader/r22-authzed-rebac-tenant-isolation/policies"
TUPLES = BASE + "/{policy_id}/relationships"
CHECK = BASE + "/{policy_id}/self-check"
ACTOR = re.compile(r"[A-Za-z0-9_./-]{1,128}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DomainValidationError("Duplicate JSON key.")
        result[key] = value
    return result


async def body(request, fields):
    if (
        request.content_type != "application/json"
        or request.headers.get("Content-Encoding", "identity").lower() != "identity"
    ):
        raise DomainValidationError("Expected JSON.")
    raw = bytearray()
    async with asyncio.timeout(10):
        async for chunk in request.content.iter_chunked(4096):
            raw.extend(chunk)
            if len(raw) > 16384:
                raise web.HTTPRequestEntityTooLarge(
                    max_size=16384, actual_size=len(raw)
                )
    value = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(value, dict) or set(value) != fields:
        raise DomainValidationError("Unexpected request fields.")
    return value


def text_field(value, limit=256):
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= limit
        or value != value.strip()
        or any(ord(c) < 32 for c in value)
    ):
        raise DomainValidationError("Invalid text field.")
    return value


def mount_f09_routes(
    app: web.Application, guard: ProdAuthGuard, service: R22RebacIsolationService
):
    async def dispatch(request):
        try:
            write = request.method == "POST"
            principal = guard.authenticate_request(
                request, required_role="admin" if write else "viewer"
            )
            if write and principal.auth_method != "api_key":
                raise AuthGuardError(
                    403, "API_KEY_REQUIRED", "Writes require an explicit API key."
                )
            tenant, actor = principal.tenant_id, principal.actor_id
            if not ACTOR.fullmatch(actor):
                raise DomainValidationError("Unsupported local actor identifier.")
            if write:
                if request.query:
                    raise DomainValidationError("Unexpected query.")
                if request.match_info.route.name == "f09-create":
                    payload = await body(request, {"namespace"})
                    keys = request.headers.getall("Idempotency-Key", [])
                    if len(keys) != 1 or not re.fullmatch(
                        r"[A-Za-z0-9._:-]{1,128}", keys[0]
                    ):
                        raise DomainValidationError(
                            "A bounded Idempotency-Key is required."
                        )
                    code, row = await asyncio.to_thread(
                        service.create_policy,
                        tenant_id=tenant,
                        actor_id="user:" + actor,
                        namespace=text_field(payload["namespace"], 128),
                        idempotency_key=keys[0],
                    )
                    return no_store_json(
                        {
                            k: row[k]
                            for k in (
                                "id",
                                "namespace",
                                "version",
                                "zed_token",
                                "fail_closed",
                            )
                        },
                        status=code,
                    )
                payload = await body(
                    request,
                    {
                        "object_ref",
                        "relation",
                        "subject_ref",
                        "expected_version",
                        "active",
                    },
                )
                if not re.fullmatch(
                    r"user:[A-Za-z0-9_./-]{1,128}", text_field(payload["subject_ref"])
                ):
                    raise DomainValidationError(
                        "Only explicit local user subjects are supported."
                    )
                row = await asyncio.to_thread(
                    service.write_tuple,
                    tenant_id=tenant,
                    actor_id="user:" + actor,
                    policy_id=request.match_info["policy_id"],
                    object_ref=text_field(payload["object_ref"]),
                    relation=text_field(payload["relation"], 128),
                    subject_ref=payload["subject_ref"],
                    expected_version=payload["expected_version"],
                    active=payload["active"],
                )
                return no_store_json(
                    {k: row[k] for k in ("tuple_id", "active", "version", "zed_token")}
                )
            if set(request.query) != {"object_ref", "relation", "min_revision"} or any(
                len(request.query.getall(k)) != 1 for k in request.query
            ):
                raise DomainValidationError("Invalid self-check query.")
            revision = request.query["min_revision"]
            if not re.fullmatch(r"[0-9]{1,15}", revision):
                raise DomainValidationError("Invalid minimum revision.")
            row = await asyncio.to_thread(
                service.check_permission,
                tenant_id=tenant,
                policy_id=request.match_info["policy_id"],
                object_ref=text_field(request.query["object_ref"]),
                relation=text_field(request.query["relation"], 128),
                subject_ref="user:" + actor,
                min_zed_token=int(revision),
            )
            return no_store_json(
                row
                | {
                    "decision_source": "local_relationship",
                    "external_authzed_verified": False,
                    "resource_access_authorized": False,
                }
            )
        except AuthGuardError as error:
            return error.to_response()
        except web.HTTPRequestEntityTooLarge:
            return no_store_json({"code": "BODY_TOO_LARGE"}, status=413)
        except TimeoutError:
            return no_store_json({"code": "BODY_TIMEOUT"}, status=408)
        except (ValueError, UnicodeError, RecursionError):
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
        except Batch10Error as error:
            return no_store_json(
                {"code": error.code},
                status=409 if error.code == "IDEMPOTENCY_CONFLICT" else 400,
            )
        except sqlite3.Error:
            return no_store_json({"code": "POLICY_UNAVAILABLE"}, status=503)

    app.router.add_post(BASE, dispatch, name="f09-create")
    app.router.add_post(TUPLES, dispatch, name="f09-mutate")
    app.router.add_get(CHECK, dispatch, name="f09-check", allow_head=False)
