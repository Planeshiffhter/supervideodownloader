"""Authenticated, bounded local JSON-RPC status endpoint.

Only the actually implemented status operation is exposed here. Policy
acceptance for other methods is not execution of a download or command.
"""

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
from core.prod_batch9.f05_headless_json_rpc import HeadlessJsonRpcDaemonService
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

RPC_PATH = "/api/v2/supervideodownloader/headless-json-rpc-daemon-sdk/{daemon_id}/rpc"
MAX_BODY = 4096


def configure_f05(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: HeadlessJsonRpcDaemonService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: HeadlessJsonRpcDaemonService(
                Batch9SqliteDatabase(
                    database,
                    signing_secret=secrets.signing_secret,
                    encryption_key=secrets.encryption_key,
                )
            )
        )

    def respond(payload, status=200):
        return web.json_response(
            payload, status=status, headers={"Cache-Control": "no-store"}
        )

    def error(code, message, request_id=None, status=400):
        return respond(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": message},
            },
            status,
        )

    def authenticate(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="operator"
            )
        if principal.auth_method != "api_key" or not (
            request.headers.get("X-API-Key")
            or request.headers.get("Authorization", "").startswith("Bearer ")
        ):
            raise AuthGuardError(
                403, "API_KEY_REQUIRED", "An explicit API key is required."
            )
        return principal

    async def rpc(request: web.Request) -> web.Response:
        try:
            principal = await asyncio.to_thread(authenticate, request)
        except AuthGuardError as exc:
            return exc.to_response()
        if request.content_type != "application/json":
            return error(-32600, "Expected application/json.", status=415)
        if request.content_length is not None and request.content_length > MAX_BODY:
            return error(-32600, "Request too large.", status=413)
        try:
            data = bytearray()
            async for chunk in request.content.iter_chunked(1024):
                data.extend(chunk)
                if len(data) > MAX_BODY:
                    return error(-32600, "Request too large.", status=413)

            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("Duplicate key")
                    result[key] = value
                return result

            body = json.loads(data, object_pairs_hook=unique_pairs)
        except (ValueError, UnicodeError, RecursionError):
            return error(-32700, "Invalid JSON.")
        if not isinstance(body, dict) or set(body) - {
            "jsonrpc",
            "method",
            "params",
            "id",
        }:
            return error(-32600, "Invalid request.")
        request_id = body.get("id")
        if (
            body.get("jsonrpc") != "2.0"
            or not isinstance(request_id, str)
            or not request_id.strip()
            or len(request_id) > 128
            or not isinstance(body.get("method"), str)
        ):
            return error(-32600, "Invalid request.")
        if body["method"] != "svd.status":
            return error(
                -32601, "Method is not implemented on this endpoint.", request_id, 404
            )
        if body.get("params", {}) != {}:
            return error(-32602, "Status accepts no parameters.", request_id)
        assert service is not None
        try:
            response = await asyncio.to_thread(
                service.dispatch_rpc,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                daemon_id=request.match_info["daemon_id"],
                jsonrpc="2.0",
                method="svd.status",
                params={},
                request_id=request_id,
            )
        except ResourceNotFoundError:
            return error(-32004, "Daemon not found.", request_id, 404)
        except DomainValidationError:
            return error(
                -32003,
                "Request denied by daemon policy or receipt conflict.",
                request_id,
                409,
            )
        except RateLimitExceededError:
            return error(-32029, "Rate limit exceeded.", request_id, 429)
        except CircuitOpenError:
            return error(-32053, "Service temporarily unavailable.", request_id, 503)
        result = response["result"]
        return respond(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "daemon_status": result["daemon_status"],
                    "daemon_version": result["daemon_version"],
                    "audit_entry_id": result["audit_entry_id"],
                    "executed": result["executed"],
                },
            }
        )

    app.on_startup.append(start)
    app.router.add_post(RPC_PATH, rpc)
