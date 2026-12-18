from __future__ import annotations

import json
import uuid
from typing import Any

from aiohttp import web

from core.bandwidth.bandwidth_shaping_proxy_mesh_r28_schema import (
    ENDPOINT_PATH,
    BandwidthMeshError,
    ProxyMeshQueryRequest,
    SchemaValidationError,
)
from core.bandwidth.bandwidth_shaping_proxy_mesh_r28_service import (
    BandwidthShapingProxyMeshService,
)


def _error_response(exc: BandwidthMeshError, *, correlation_id: str) -> web.Response:
    return web.json_response(
        {
            "error": {
                "code": exc.code,
                "message": str(exc),
                "correlation_id": correlation_id,
            }
        },
        status=exc.status_code,
    )


class BandwidthShapingProxyMeshAdapter:
    """aiohttp REST Cursor API + async SSE adapter for /api/v2/supervideodownloader/bandwidth-shaping-proxy-mesh-r28."""

    def __init__(self, service: BandwidthShapingProxyMeshService) -> None:
        self._service = service

    def register_routes(self, app: web.Application) -> None:
        app.router.add_post(ENDPOINT_PATH, self.handle_create_or_query)
        app.router.add_get(ENDPOINT_PATH, self.handle_list_records)
        app.router.add_get(f"{ENDPOINT_PATH}/{{record_id}}", self.handle_get_record)
        app.router.add_post(f"{ENDPOINT_PATH}/stream", self.handle_stream_sse)

    def _extract_headers(self, request: web.Request) -> tuple[str, str, str, str | None]:
        tenant_id = request.headers.get("X-Tenant-Id", "").strip()
        subject = request.headers.get("X-Subject-Id", "").strip()
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
        zed_token = request.headers.get("X-Zed-Token")
        if not tenant_id:
            raise SchemaValidationError("X-Tenant-Id header is required")
        if not subject:
            raise SchemaValidationError("X-Subject-Id header is required")
        return tenant_id, subject, correlation_id, zed_token

    async def handle_create_or_query(self, request: web.Request) -> web.StreamResponse:
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
        try:
            tenant_id, subject, correlation_id, _ = self._extract_headers(request)
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if not idempotency_key:
                raise SchemaValidationError("Idempotency-Key header is required")
            try:
                body: dict[str, Any] = await request.json()
            except (json.JSONDecodeError, ValueError) as exc:
                raise SchemaValidationError("Request body must be valid JSON") from exc

            query_req = ProxyMeshQueryRequest.from_dict(
                body,
                tenant_id=tenant_id,
                correlation_id=correlation_id,
            )

            accept = request.headers.get("Accept", "")
            if "text/event-stream" in accept:
                return await self._write_sse_stream(
                    request=request,
                    query_req=query_req,
                    idempotency_key=idempotency_key,
                    subject=subject,
                )

            result = await self._service.execute_shaping_query(
                query_req,
                idempotency_key=idempotency_key,
                subject=subject,
            )
            return web.json_response(
                result.to_dict(),
                status=result.http_status,
                headers={"X-Correlation-Id": correlation_id},
            )
        except BandwidthMeshError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def handle_stream_sse(self, request: web.Request) -> web.StreamResponse:
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
        try:
            tenant_id, subject, correlation_id, _ = self._extract_headers(request)
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if not idempotency_key:
                raise SchemaValidationError("Idempotency-Key header is required")
            try:
                body: dict[str, Any] = await request.json()
            except (json.JSONDecodeError, ValueError) as exc:
                raise SchemaValidationError("Request body must be valid JSON") from exc

            query_req = ProxyMeshQueryRequest.from_dict(
                body,
                tenant_id=tenant_id,
                correlation_id=correlation_id,
            )
            return await self._write_sse_stream(
                request=request,
                query_req=query_req,
                idempotency_key=idempotency_key,
                subject=subject,
            )
        except BandwidthMeshError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def _write_sse_stream(
        self,
        *,
        request: web.Request,
        query_req: ProxyMeshQueryRequest,
        idempotency_key: str,
        subject: str,
    ) -> web.StreamResponse:
        response = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Correlation-Id": query_req.correlation_id,
            },
        )
        await response.prepare(request)
        async for event in self._service.stream_shaping_progress(
            query_req,
            idempotency_key=idempotency_key,
            subject=subject,
        ):
            await response.write(event.format_sse().encode("utf-8"))
        await response.write_eof()
        return response

    async def handle_get_record(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
        try:
            tenant_id, subject, correlation_id, zed_token = self._extract_headers(request)
            record_id = request.match_info["record_id"]
            record = self._service.get_record(
                record_id=record_id,
                tenant_id=tenant_id,
                subject=subject,
                zed_token=zed_token,
            )
            return web.json_response(
                record.to_dict(),
                status=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except BandwidthMeshError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def handle_list_records(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
        try:
            tenant_id, subject, correlation_id, zed_token = self._extract_headers(request)
            limit_raw = request.query.get("limit", "20")
            try:
                limit = int(limit_raw)
            except ValueError as exc:
                raise SchemaValidationError("limit query parameter must be an integer") from exc
            cursor = request.query.get("cursor")
            listing = self._service.list_records(
                tenant_id=tenant_id,
                subject=subject,
                limit=limit,
                cursor=cursor,
                zed_token=zed_token,
            )
            return web.json_response(
                listing,
                status=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except BandwidthMeshError as exc:
            return _error_response(exc, correlation_id=correlation_id)


def create_bandwidth_mesh_app(service: BandwidthShapingProxyMeshService) -> web.Application:
    app = web.Application()
    adapter = BandwidthShapingProxyMeshAdapter(service)
    adapter.register_routes(app)
    return app
