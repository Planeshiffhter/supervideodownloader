from __future__ import annotations

import json
import uuid
from typing import Any

from aiohttp import web

from core.authenticated.authenticated_browser_cookie_bridge_schema import (
    ENDPOINT_PATH,
    BridgeError,
    BridgeValidationError,
    StructuredErrorEnvelope,
)
from core.authenticated.authenticated_browser_cookie_bridge_service import (
    AccessPrincipal,
    AuthenticatedBrowserCookieBridgeService,
)

SERVICE_APP_KEY: web.AppKey[AuthenticatedBrowserCookieBridgeService] = web.AppKey(
    "r13_f04_cookie_bridge_service",
    AuthenticatedBrowserCookieBridgeService,
)


def _extract_principal(request: web.Request) -> tuple[str, AccessPrincipal | None]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    if not tenant_id or not subject_id:
        return tenant_id, None

    raw_roles = request.headers.get("X-Roles", "")
    roles = frozenset(r.strip().lower() for r in raw_roles.split(",") if r.strip())

    raw_relations = request.headers.get("X-Relations", "")
    relations: list[tuple[str, str]] = []
    for item in raw_relations.split(","):
        cleaned = item.strip()
        if ":" in cleaned:
            rel, res = cleaned.split(":", 1)
            if rel.strip() and res.strip():
                relations.append((rel.strip().lower(), res.strip()))

    principal = AccessPrincipal(
        tenant_id=tenant_id,
        subject_id=subject_id,
        roles=roles,
        relations=tuple(relations),
    )
    return tenant_id, principal


def _error_response(exc: BridgeError, correlation_id: str) -> web.Response:
    envelope = StructuredErrorEnvelope.create(
        code=exc.code,
        retryable=exc.retryable,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"message": exc.message, **exc.details},
    )
    return web.json_response(
        envelope.to_dict(),
        status=exc.http_status,
        headers={"X-Correlation-Id": correlation_id},
    )


def _format_sse_event(event_name: str, event_id: int, data: dict[str, Any]) -> bytes:
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return f"id: {event_id}\nevent: {event_name}\ndata: {payload}\n\n".encode("utf-8")


async def _handle_create_bridge(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id, principal = _extract_principal(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()

    try:
        raw_body = await request.json()
    except Exception:
        return _error_response(
            BridgeValidationError("Request body must be valid JSON"),
            correlation_id,
        )

    accept = request.headers.get("Accept", "")
    wants_sse = (
        "text/event-stream" in accept.lower()
        or request.query.get("stream", "").lower() == "true"
    )

    if wants_sse and service.feature_flags.is_enabled("sse_streaming_enabled", default=True):
        queued_events: list[dict[str, Any]] = []

        async def _capture(event: dict[str, Any]) -> None:
            queued_events.append(event)

        try:
            status_code, record = await service.create_bridge(
                principal=principal,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                raw_payload=raw_body,
                correlation_id=correlation_id,
                on_progress=_capture,
            )
        except BridgeError as exc:
            return _error_response(exc, correlation_id)

        stream_resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "X-Correlation-Id": record.correlation_id,
                "X-Audit-Checksum": record.audit_checksum,
                "X-Idempotency-Replay": "true" if status_code == 200 else "false",
                "X-Zed-Token": service.rbac.current_zed_token(tenant_id),
            },
        )
        await stream_resp.prepare(request)
        for seq, event_data in enumerate(queued_events, start=1):
            event_name = str(event_data.get("stage", "progress"))
            await stream_resp.write(_format_sse_event(event_name, seq, event_data))
        await stream_resp.write_eof()
        return stream_resp

    try:
        status_code, record = await service.create_bridge(
            principal=principal,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            raw_payload=raw_body,
            correlation_id=correlation_id,
        )
    except BridgeError as exc:
        return _error_response(exc, correlation_id)

    return web.json_response(
        record.to_response_dict(),
        status=status_code,
        headers={
            "X-Correlation-Id": record.correlation_id,
            "X-Audit-Checksum": record.audit_checksum,
            "X-Idempotency-Replay": "true" if status_code == 200 else "false",
            "X-Zed-Token": service.rbac.current_zed_token(tenant_id),
        },
    )


async def _handle_get_bridge(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id, principal = _extract_principal(request)
    bridge_id = request.match_info["bridge_id"]
    zed_token = request.headers.get("X-Zed-Token")

    try:
        record, decision = service.get_bridge(
            principal=principal,
            tenant_id=tenant_id,
            bridge_id=bridge_id,
            zed_token=zed_token,
        )
    except BridgeError as exc:
        return _error_response(exc, correlation_id)

    return web.json_response(
        record.to_response_dict(),
        status=200,
        headers={
            "X-Correlation-Id": correlation_id,
            "X-Audit-Checksum": record.audit_checksum,
            "X-Zed-Token": decision.zed_token,
            "X-Zed-Cache-Hit": "true" if decision.cached else "false",
        },
    )


async def _handle_list_bridges(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id, principal = _extract_principal(request)
    zed_token = request.headers.get("X-Zed-Token")

    try:
        limit = int(request.query.get("limit", "50"))
    except ValueError:
        return _error_response(
            BridgeValidationError("limit query parameter must be an integer", field="limit"),
            correlation_id,
        )

    try:
        records, decision = service.list_bridges(
            principal=principal,
            tenant_id=tenant_id,
            zed_token=zed_token,
            limit=limit,
        )
    except BridgeError as exc:
        return _error_response(exc, correlation_id)

    return web.json_response(
        {
            "tenant_id": tenant_id,
            "count": len(records),
            "items": [r.to_response_dict() for r in records],
        },
        status=200,
        headers={
            "X-Correlation-Id": correlation_id,
            "X-Zed-Token": decision.zed_token,
            "X-Zed-Cache-Hit": "true" if decision.cached else "false",
        },
    )


async def _handle_stream_bridge_events(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    tenant_id, principal = _extract_principal(request)
    bridge_id = request.match_info["bridge_id"]
    zed_token = request.headers.get("X-Zed-Token")

    events: list[dict[str, Any]] = []
    try:
        async for event in service.stream_existing_bridge_events(
            principal=principal,
            tenant_id=tenant_id,
            bridge_id=bridge_id,
            zed_token=zed_token,
        ):
            events.append(event)
    except BridgeError as exc:
        return _error_response(exc, correlation_id)

    stream_resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "X-Correlation-Id": correlation_id,
        },
    )
    await stream_resp.prepare(request)
    for seq, event_data in enumerate(events, start=1):
        event_name = str(event_data.get("stage", "progress"))
        await stream_resp.write(_format_sse_event(event_name, seq, event_data))
    await stream_resp.write_eof()
    return stream_resp


def register_cookie_bridge_routes(
    app: web.Application,
    service: AuthenticatedBrowserCookieBridgeService,
) -> None:
    app[SERVICE_APP_KEY] = service
    app.router.add_post(ENDPOINT_PATH, _handle_create_bridge)
    app.router.add_get(ENDPOINT_PATH, _handle_list_bridges)
    app.router.add_get(f"{ENDPOINT_PATH}/{{bridge_id}}", _handle_get_bridge)
    app.router.add_get(f"{ENDPOINT_PATH}/{{bridge_id}}/events", _handle_stream_bridge_events)


def create_cookie_bridge_app(
    service: AuthenticatedBrowserCookieBridgeService,
) -> web.Application:
    app = web.Application()
    register_cookie_bridge_routes(app, service)
    return app
