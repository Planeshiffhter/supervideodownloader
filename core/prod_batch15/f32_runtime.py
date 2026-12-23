"""Explicit admin review and built-in filename preview API; no executable plugins."""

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
from core.prod_batch15.f32_plugin_runtime import SandboxedPluginRuntimeService, _unique
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

BASE = "/api/v2/supervideodownloader/sandboxed-plugin-marketplace-hook-runtime/plugins"


def configure_f32(app: web.Application, database: Path):
    secrets = load_validated_secrets()
    svc = None

    async def start(_: web.Application):
        nonlocal svc
        svc = await asyncio.to_thread(
            lambda: SandboxedPluginRuntimeService(
                Batch15SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def authenticate(request):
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

    def error(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    async def handle(request):
        try:
            principal = await asyncio.to_thread(authenticate, request)
            if request.query:
                return error(400, "INVALID_QUERY")
            assert svc is not None
            identity = {
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
            }
            plugin_id = request.match_info.get("plugin_id")
            action = request.match_info.route.name
            if action == "f32_get":
                doc = await asyncio.to_thread(
                    svc.get_plugin, principal.tenant_id, plugin_id
                )
                if doc["actor_id"] != principal.actor_id:
                    return error(404, "NOT_FOUND")
                status = 200
            else:
                if (
                    request.content_type != "application/json"
                    or request.headers.get("Content-Encoding", "identity").lower()
                    != "identity"
                ):
                    return error(400, "INVALID_BODY")
                if (
                    request.content_length is None
                    or not 1 <= request.content_length <= 8192
                ):
                    return error(413, "INVALID_LENGTH")
                raw = await asyncio.wait_for(request.read(), timeout=5)
                body = json.loads(raw, object_pairs_hook=_unique)
                if not isinstance(body, dict):
                    return error(400, "INVALID_BODY")
                status = 200
                if action == "f32_install":
                    if set(body) != {
                        "plugin_slug",
                        "semver",
                        "capabilities",
                        "dependencies",
                        "package_sha256",
                    }:
                        return error(400, "INVALID_BODY")
                    key = request.headers.get("Idempotency-Key")
                    if not key:
                        return error(400, "IDEMPOTENCY_REQUIRED")
                    status, doc = await asyncio.to_thread(
                        svc.install_plugin, **identity, **body, idempotency_key=key
                    )
                elif action == "f32_approve":
                    if set(body) != {"manifest", "expected_version"} or not isinstance(
                        body["manifest"], str
                    ):
                        return error(400, "INVALID_BODY")
                    doc = await asyncio.to_thread(
                        svc.approve_manifest,
                        **identity,
                        plugin_id=plugin_id,
                        manifest_bytes=body["manifest"].encode("utf-8"),
                        expected_version=body["expected_version"],
                    )
                elif action == "f32_preview":
                    if set(body) != {"filename"}:
                        return error(400, "INVALID_BODY")
                    key = request.headers.get("Idempotency-Key")
                    if not key:
                        return error(400, "IDEMPOTENCY_REQUIRED")
                    doc = await asyncio.to_thread(
                        svc.invoke_hook,
                        **identity,
                        plugin_id=plugin_id,
                        hook_name="filename_preview",
                        requested_capability="transform_filename",
                        payload=body,
                        idempotency_key=key,
                    )
                elif action == "f32_disable":
                    if set(body) != {"expected_version"}:
                        return error(400, "INVALID_BODY")
                    doc = await asyncio.to_thread(
                        svc.disable_plugin,
                        **identity,
                        plugin_id=plugin_id,
                        expected_version=body["expected_version"],
                    )
                else:
                    return error(404, "NOT_FOUND")
        except AuthGuardError as exc:
            return exc.to_response()
        except (
            ValueError,
            UnicodeError,
            RecursionError,
            TimeoutError,
            DomainValidationError,
        ):
            return error(400, "INVALID_PLUGIN_REQUEST")
        except ResourceNotFoundError:
            return error(404, "NOT_FOUND")
        except OptimisticLockError:
            return error(409, "VERSION_CONFLICT")
        except RateLimitExceededError:
            return error(429, "RATE_LIMIT_EXCEEDED")
        except CircuitOpenError:
            return error(503, "SERVICE_UNAVAILABLE")
        return web.json_response(
            {k: v for k, v in doc.items() if k != "cloudevent"},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    app.on_startup.append(start)
    app.router.add_post(BASE, handle, name="f32_install")
    app.router.add_get(BASE + "/{plugin_id}", handle, name="f32_get")
    app.router.add_post(BASE + "/{plugin_id}/review", handle, name="f32_approve")
    app.router.add_post(
        BASE + "/{plugin_id}/filename-preview", handle, name="f32_preview"
    )
    app.router.add_post(BASE + "/{plugin_id}/disable", handle, name="f32_disable")
