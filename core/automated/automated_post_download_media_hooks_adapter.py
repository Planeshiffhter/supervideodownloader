"""HTTP/SSE adapter and aiohttp CloudEvents 1.0 webhook transport for R13-F07."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from typing import Any

import aiohttp
from aiohttp import web

from core.automated.automated_post_download_media_hooks_schema import (
    ENDPOINT_PATH,
    MediaHookError,
    SchemaValidationError,
    StructuredErrorEnvelope,
    canonical_json,
)
from core.automated.automated_post_download_media_hooks_service import (
    AutomatedPostDownloadMediaHooksService,
    WebhookDeliveryResponse,
)


class AiohttpWebhookTransport:
    """Async HTTP CloudEvents 1.0 webhook transport backed by `aiohttp.ClientSession`."""

    def __init__(self, session: aiohttp.ClientSession | None = None) -> None:
        self._session = session
        self._owns_session = session is None

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        return self._session

    async def deliver(
        self,
        *,
        url: str,
        envelope: Mapping[str, Any],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> WebhookDeliveryResponse:
        session = await self._ensure_session()
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        payload_bytes = canonical_json(envelope).encode("utf-8")
        async with session.post(
            url,
            data=payload_bytes,
            headers=dict(headers),
            timeout=timeout,
            allow_redirects=False,
        ) as resp:
            text = await resp.text()
            return WebhookDeliveryResponse(
                status_code=resp.status,
                body=text,
                headers=dict(resp.headers),
            )

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()

    async def __aenter__(self) -> AiohttpWebhookTransport:
        await self._ensure_session()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


class AutomatedPostDownloadMediaHooksHTTPAdapter:
    """aiohttp web adapter exposing R13-F07 REST, CloudEvents 1.0, DLQ, and SSE endpoints."""

    def __init__(
        self,
        service: AutomatedPostDownloadMediaHooksService,
        *,
        base_path: str = ENDPOINT_PATH,
    ) -> None:
        self._service = service
        self._base_path = base_path.rstrip("/")

    def register_routes(self, app: web.Application) -> None:
        """Attach all R13-F07 routes to an `aiohttp.web.Application`."""
        base = self._base_path
        app.router.add_post(base, self.handle_execute_hook)
        app.router.add_get(f"{base}/dlq", self.handle_list_dlq)
        app.router.add_post(f"{base}/dlq/{{delivery_id}}/replay", self.handle_replay_dlq)
        app.router.add_get(f"{base}/{{hook_id}}", self.handle_get_hook)
        app.router.add_get(f"{base}/{{hook_id}}/events", self.handle_stream_events)
        app.router.add_get(f"{base}/{{hook_id}}/audit", self.handle_verify_audit)

    def create_app(self) -> web.Application:
        """Create a standalone `aiohttp.web.Application` with R13-F07 routes mounted."""
        app = web.Application()
        self.register_routes(app)
        return app

    async def handle_execute_hook(self, request: web.Request) -> web.Response:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        try:
            tenant_id = request.headers.get("X-Tenant-Id", "")
            idempotency_key = request.headers.get("Idempotency-Key", "")
            principal_id = request.headers.get("X-Principal-Id", "")
            zed_token = request.headers.get("X-Zed-Token")
            defer = request.query.get("defer", "false").lower() in ("1", "true", "yes")
            try:
                body = await request.json()
            except (json.JSONDecodeError, ValueError) as exc:
                raise SchemaValidationError("Request body must be valid JSON") from exc

            result = await self._service.execute_hook(
                body,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                principal_id=principal_id,
                correlation_id=corr_id,
                zed_token=zed_token,
                defer_delivery=defer,
            )
            return web.json_response(
                result.to_dict(),
                status=result.http_status,
                headers={"X-Correlation-Id": result.correlation_id},
            )
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

    async def handle_get_hook(self, request: web.Request) -> web.Response:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        try:
            hook_id = request.match_info["hook_id"]
            tenant_id = request.headers.get("X-Tenant-Id", "")
            principal_id = request.headers.get("X-Principal-Id", "")
            zed_token = request.headers.get("X-Zed-Token")
            state = self._service.get_hook_state(
                hook_id=hook_id,
                tenant_id=tenant_id,
                principal_id=principal_id,
                zed_token=zed_token,
            )
            return web.json_response(
                state.to_dict(),
                status=200,
                headers={"X-Correlation-Id": corr_id},
            )
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

    async def handle_verify_audit(self, request: web.Request) -> web.Response:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        try:
            hook_id = request.match_info["hook_id"]
            tenant_id = request.headers.get("X-Tenant-Id", "")
            principal_id = request.headers.get("X-Principal-Id", "")
            zed_token = request.headers.get("X-Zed-Token")
            links = self._service.verify_hook_audit(
                hook_id=hook_id,
                tenant_id=tenant_id,
                principal_id=principal_id,
                zed_token=zed_token,
            )
            return web.json_response(
                {"hook_id": hook_id, "verified": True, "chain": links},
                status=200,
                headers={"X-Correlation-Id": corr_id},
            )
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

    async def handle_list_dlq(self, request: web.Request) -> web.Response:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        try:
            tenant_id = request.headers.get("X-Tenant-Id", "")
            principal_id = request.headers.get("X-Principal-Id", "")
            zed_token = request.headers.get("X-Zed-Token")
            limit = int(request.query.get("limit", "100"))
            items = self._service.list_dead_letters(
                tenant_id=tenant_id,
                principal_id=principal_id,
                zed_token=zed_token,
                limit=max(1, min(limit, 500)),
            )
            return web.json_response(
                {"items": [item.to_dict() for item in items], "count": len(items)},
                status=200,
                headers={"X-Correlation-Id": corr_id},
            )
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

    async def handle_replay_dlq(self, request: web.Request) -> web.Response:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        try:
            delivery_id = request.match_info["delivery_id"]
            tenant_id = request.headers.get("X-Tenant-Id", "")
            principal_id = request.headers.get("X-Principal-Id", "")
            zed_token = request.headers.get("X-Zed-Token")
            result = await self._service.replay_dead_letter(
                delivery_id=delivery_id,
                tenant_id=tenant_id,
                principal_id=principal_id,
                zed_token=zed_token,
            )
            return web.json_response(
                result.to_dict(),
                status=200,
                headers={"X-Correlation-Id": result.correlation_id},
            )
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

    async def handle_stream_events(self, request: web.Request) -> web.StreamResponse:
        corr_id = request.headers.get("X-Correlation-Id") or f"corr_{uuid.uuid4().hex}"
        hook_id = request.match_info["hook_id"]
        tenant_id = request.headers.get("X-Tenant-Id", "")
        principal_id = request.headers.get("X-Principal-Id", "")
        zed_token = request.headers.get("X-Zed-Token")
        timeout_seconds = float(request.query.get("timeout", "2.0"))

        try:
            gen = self._service.stream_hook_progress(
                hook_id=hook_id,
                tenant_id=tenant_id,
                principal_id=principal_id,
                zed_token=zed_token,
                timeout_seconds=timeout_seconds,
            )
            first_frame = await anext(gen)
        except StopAsyncIteration:
            return web.Response(status=204)
        except MediaHookError as exc:
            return self._error_response(exc, corr_id)

        response = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Correlation-Id": corr_id,
            },
        )
        await response.prepare(request)
        try:
            await response.write(first_frame.encode("utf-8"))
            async for frame in gen:
                await response.write(frame.encode("utf-8"))
        finally:
            await gen.aclose()
            await response.write_eof()
        return response

    @staticmethod
    def _error_response(exc: MediaHookError, correlation_id: str) -> web.Response:
        envelope = StructuredErrorEnvelope(
            code=exc.code,
            retryable=exc.retryable,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details={"message": exc.message, **exc.details},
        )
        return web.json_response(
            {"error": envelope.to_dict()},
            status=exc.http_status,
            headers={"X-Correlation-Id": correlation_id},
        )
