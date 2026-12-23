"""Authenticated self-evaluation and tenant-admin rollout configuration."""

from __future__ import annotations

import asyncio
import json
from contextlib import closing
from pathlib import Path

from aiohttp import web

from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)
from core.prod_batch13.f25_r16_feature_flags import FeatureFlagsRolloutService
from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/r16-feature-flags-controlled-rollout-sdk/flags"
MAX_BODY = 16384


def configure_f25(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: FeatureFlagsRolloutService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: FeatureFlagsRolloutService(
                Batch13SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def authenticate(request, role):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role=role
            )
        if principal.auth_method != "api_key" or not (
            request.headers.get("X-API-Key")
            or request.headers.get("Authorization", "").startswith("Bearer ")
        ):
            raise AuthGuardError(403, "API_KEY_REQUIRED", "Explicit API key required.")
        if request.query:
            raise AuthGuardError(
                400, "INVALID_QUERY", "Query parameters are not accepted."
            )
        return principal

    def respond(payload, status=200):
        return web.json_response(
            payload, status=status, headers={"Cache-Control": "no-store"}
        )

    def failure(status, code):
        return respond({"error": {"code": code}}, status)

    async def payload(request):
        if request.content_type != "application/json":
            raise AuthGuardError(415, "INVALID_CONTENT_TYPE", "Expected JSON.")
        if request.content_length is not None and request.content_length > MAX_BODY:
            raise AuthGuardError(413, "BODY_LIMIT", "Request too large.")
        raw = bytearray()
        async for chunk in request.content.iter_chunked(4096):
            raw.extend(chunk)
            if len(raw) > MAX_BODY:
                raise AuthGuardError(413, "BODY_LIMIT", "Request too large.")

        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("Duplicate key")
                result[key] = value
            return result

        try:
            body = json.loads(raw, object_pairs_hook=pairs)
            if not isinstance(body, dict):
                raise ValueError("Expected object")
            return body
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise AuthGuardError(
                400, "INVALID_JSON", "Expected one JSON object."
            ) from exc

    async def handle(request: web.Request) -> web.Response:
        evaluate = request.path.endswith("/evaluate")
        try:
            principal = await asyncio.to_thread(
                authenticate, request, "viewer" if evaluate else "admin"
            )
            assert service is not None
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            if request.method == "GET":
                item = await asyncio.to_thread(
                    service.get_flag, principal.tenant_id, request.match_info["flag_id"]
                )
                return respond(
                    {
                        k: v
                        for k, v in item.items()
                        if k not in ("salt", "tenant_id", "actor_id")
                    }
                )
            body = await payload(request)
            if evaluate:
                if body:
                    return failure(400, "INVALID_FIELDS")
                item = await asyncio.to_thread(
                    service.evaluate_flag,
                    **identity,
                    flag_id=request.match_info["flag_id"],
                    subject_id=principal.actor_id,
                )
                return respond(item)
            if request.path == BASE:
                allowed = {
                    "flag_key",
                    "description",
                    "enabled",
                    "kill_switch",
                    "rollout_pct",
                    "variants",
                    "prerequisites",
                }
                required = {"flag_key", "enabled", "rollout_pct"}
                idem = request.headers.get("Idempotency-Key", "")
                if not idem.strip() or len(idem) > 128:
                    return failure(400, "IDEMPOTENCY_KEY_REQUIRED")
                if set(body) - allowed or not required <= set(body):
                    return failure(400, "INVALID_FIELDS")
                status, item = await asyncio.to_thread(
                    service.create_flag, **identity, idempotency_key=idem, **body
                )
            else:
                allowed = {
                    "expected_version",
                    "enabled",
                    "kill_switch",
                    "rollout_pct",
                    "prerequisites",
                }
                if (
                    set(body) - allowed
                    or "expected_version" not in body
                    or len(body) < 2
                ):
                    return failure(400, "INVALID_FIELDS")
                status = 200
                item = await asyncio.to_thread(
                    service.update_flag,
                    **identity,
                    flag_id=request.match_info["flag_id"],
                    **body,
                )
            return respond(
                {
                    k: v
                    for k, v in item.items()
                    if k not in ("salt", "tenant_id", "actor_id", "cloudevent")
                },
                status,
            )
        except AuthGuardError as exc:
            return exc.to_response()
        except ResourceNotFoundError:
            return failure(404, "NOT_FOUND")
        except OptimisticLockError:
            return failure(409, "VERSION_CONFLICT")
        except DomainValidationError as exc:
            return failure(409 if "IDEMPOTENCY" in exc.code else 400, exc.code)
        except RateLimitExceededError:
            return failure(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return failure(503, "SERVICE_UNAVAILABLE")

    app.on_startup.append(start)
    app.router.add_post(BASE, handle)
    app.router.add_get(BASE + "/{flag_id}", handle)
    app.router.add_post(BASE + "/{flag_id}/update", handle)
    app.router.add_post(BASE + "/{flag_id}/evaluate", handle)
