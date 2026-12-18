from __future__ import annotations

import json
import uuid
from typing import Any

from aiohttp import web

from core.headless.headless_json_rpc_daemon_sdk_schema import (
    CLOUDEVENT_TYPE,
    ENDPOINT_PREFIX,
    SCHEMA_VERSION,
    HeadlessSDKError,
    JsonRpcError,
    JsonRpcResponse,
    SchemaValidationError,
    VerificationCheckRequest,
    parse_signature_envelope,
)
from core.headless.headless_json_rpc_daemon_sdk_service import HeadlessJsonRpcDaemonService


def _error_response(exc: HeadlessSDKError, request_id: str | int | None = None) -> web.Response:
    rpc_error = JsonRpcError(
        code=exc.rpc_code,
        message=exc.message,
        data={"error_code": exc.error_code, **exc.details},
    )
    body = JsonRpcResponse(jsonrpc="2.0", request_id=request_id, error=rpc_error).to_dict()
    return web.json_response(body, status=exc.http_status)


def _extract_headers(request: web.Request) -> tuple[str, str, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "")
    principal = request.headers.get("X-Principal", "")
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-Id") or f"corr-{uuid.uuid4().hex[:12]}"
    return tenant_id, principal, zed_token, correlation_id


def register_headless_routes(app: web.Application, service: HeadlessJsonRpcDaemonService) -> None:
    """Register R13-F05 Admin REST, JSON-RPC 2.0, verification, audit, and SSE routes on an aiohttp Application."""

    async def handle_rpc(request: web.Request) -> web.Response:
        tenant_id, principal, zed_token, correlation_id = _extract_headers(request)
        idempotency_key = request.headers.get("Idempotency-Key", "")
        request_id: str | int | None = None
        try:
            raw_body: Any = await request.json()
            if isinstance(raw_body, dict) and not isinstance(raw_body.get("id"), bool):
                raw_id = raw_body.get("id")
                if isinstance(raw_id, (str, int)):
                    request_id = raw_id
        except json.JSONDecodeError:
            return _error_response(SchemaValidationError("Request body must be valid JSON"), request_id=None)

        try:
            status_code, rpc_body, cloud_event = await service.execute_rpc(
                raw_body=raw_body,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                principal=principal,
                correlation_id=correlation_id,
                zed_token=zed_token,
            )
            return web.json_response(
                {**rpc_body, "cloudevent": cloud_event.to_dict()},
                status=status_code,
                headers={
                    "X-Correlation-Id": correlation_id,
                    "X-CloudEvent-Type": CLOUDEVENT_TYPE,
                    "X-Schema-Version": SCHEMA_VERSION,
                },
            )
        except HeadlessSDKError as exc:
            return _error_response(exc, request_id=request_id)

    async def handle_verify(request: web.Request) -> web.Response:
        tenant_id, principal, zed_token, correlation_id = _extract_headers(request)
        try:
            raw_body: Any = await request.json()
            if not isinstance(raw_body, dict):
                raise SchemaValidationError("Verification body must be a JSON object")
            method = raw_body.get("method")
            params = raw_body.get("params")
            if not isinstance(method, str) or not isinstance(params, dict):
                raise SchemaValidationError("Verification body requires string 'method' and object 'params'")
            sig_env = parse_signature_envelope(raw_body.get("signature_envelope"))
            check_req = VerificationCheckRequest(
                tenant_id=tenant_id or str(raw_body.get("tenant_id", "")),
                method=method,
                params=params,
                signature_envelope=sig_env,
                schema_version=str(raw_body.get("schema_version", "")),
                correlation_id=correlation_id,
            )
            result = service.verify_request(check_req, principal=principal, zed_token=zed_token)
            return web.json_response(
                result.to_dict(),
                status=200 if result.verified else 403,
                headers={"X-Correlation-Id": correlation_id},
            )
        except json.JSONDecodeError:
            return _error_response(SchemaValidationError("Request body must be valid JSON"))
        except HeadlessSDKError as exc:
            return _error_response(exc)

    async def handle_get_record(request: web.Request) -> web.Response:
        tenant_id, principal, zed_token, correlation_id = _extract_headers(request)
        record_id = request.match_info["record_id"]
        try:
            record = service.get_record(
                tenant_id=tenant_id,
                record_id=record_id,
                principal=principal,
                zed_token=zed_token,
            )
            return web.json_response(
                record.to_dict(),
                status=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except HeadlessSDKError as exc:
            return _error_response(exc)

    async def handle_stream_events(request: web.Request) -> web.StreamResponse:
        tenant_id, principal, zed_token, correlation_id = _extract_headers(request)
        record_id = request.match_info["record_id"]
        try:
            # Materialize initial generator step to enforce RBAC/IDOR before sending 200 SSE headers
            stream = service.stream_progress(
                tenant_id=tenant_id,
                record_id=record_id,
                principal=principal,
                zed_token=zed_token,
            )
            first_event = await anext(stream)
        except StopAsyncIteration:
            return web.json_response({"events": []}, status=200)
        except HeadlessSDKError as exc:
            return _error_response(exc)

        response = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Correlation-Id": correlation_id,
            },
        )
        await response.prepare(request)
        await response.write(first_event.format_sse().encode("utf-8"))
        async for event in stream:
            await response.write(event.format_sse().encode("utf-8"))
        await response.write_eof()
        return response

    async def handle_audit_verify(request: web.Request) -> web.Response:
        tenant_id, principal, zed_token, correlation_id = _extract_headers(request)
        limit_param = request.query.get("limit")
        limit: int | None = None
        if limit_param is not None:
            try:
                limit = int(limit_param)
                if limit <= 0:
                    raise ValueError
            except ValueError:
                return _error_response(SchemaValidationError("Query parameter 'limit' must be a positive integer"))
        try:
            report = service.verify_audit_chain(
                tenant_id=tenant_id,
                principal=principal,
                limit=limit,
                zed_token=zed_token,
            )
            return web.json_response(
                report,
                status=200 if report["valid"] else 409,
                headers={"X-Correlation-Id": correlation_id},
            )
        except HeadlessSDKError as exc:
            return _error_response(exc)

    async def handle_health_get(_request: web.Request) -> web.Response:
        return web.json_response(service.health_summary(), status=200)

    async def handle_health_head(_request: web.Request) -> web.Response:
        return web.Response(status=200, headers={"X-Schema-Version": SCHEMA_VERSION})

    app.router.add_post(f"{ENDPOINT_PREFIX}/rpc", handle_rpc)
    app.router.add_post(f"{ENDPOINT_PREFIX}/verify", handle_verify)
    app.router.add_get(f"{ENDPOINT_PREFIX}/records/{{record_id}}", handle_get_record, allow_head=False)
    app.router.add_get(f"{ENDPOINT_PREFIX}/records/{{record_id}}/events", handle_stream_events, allow_head=False)
    app.router.add_get(f"{ENDPOINT_PREFIX}/audit/verify", handle_audit_verify, allow_head=False)
    app.router.add_get(f"{ENDPOINT_PREFIX}/health", handle_health_get, allow_head=False)
    app.router.add_head(f"{ENDPOINT_PREFIX}/health", handle_health_head)


def create_headless_app(service: HeadlessJsonRpcDaemonService) -> web.Application:
    """Create a standalone aiohttp Application wired to the injected HeadlessJsonRpcDaemonService."""
    app = web.Application()
    register_headless_routes(app, service)

    async def _cleanup(_app: web.Application) -> None:
        service.close()

    app.on_cleanup.append(_cleanup)
    return app
