"""HTTP REST, SSE, and WebSocket Binary Frame adapter for R13-F03.

Endpoints:
- POST /api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler
- GET  /api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/{job_id}
- POST /api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/{job_id}/deltas
- GET  /api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/{job_id}/events (SSE)
- GET  /api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/ws/{job_id} (WS binary)
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

from aiohttp import WSMsgType, web


def _load_sibling_module(module_basename: str) -> ModuleType:
    for mod_name in (f"core.hls_dash.{module_basename}", module_basename):
        existing = sys.modules.get(mod_name)
        if existing is not None:
            return existing

    file_path = Path(__file__).resolve().parent / f"{module_basename}.py"
    spec = importlib.util.spec_from_file_location(module_basename, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load sibling module from {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_basename] = module
    spec.loader.exec_module(module)
    return module


_schema = _load_sibling_module("hls_dash_encrypted_stream_assembler_schema")
_service_mod = _load_sibling_module("hls_dash_encrypted_stream_assembler_service")

REST_ENDPOINT = _schema.REST_ENDPOINT
WS_ENDPOINT_TEMPLATE = _schema.WS_ENDPOINT_TEMPLATE

AssembleStreamRequest = _schema.AssembleStreamRequest
AssemblerError = _schema.AssemblerError
BinaryFrame = _schema.BinaryFrame
BinaryFrameType = _schema.BinaryFrameType
StreamDelta = _schema.StreamDelta
UnauthorizedError = _schema.UnauthorizedError
ValidationError = _schema.ValidationError

HlsDashEncryptedStreamAssemblerService = _service_mod.HlsDashEncryptedStreamAssemblerService


def _extract_auth_headers(request: web.Request) -> tuple[str, str, str | None, str]:
    correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip()
    zed_token = request.headers.get("X-Zed-Token")
    if not tenant_id:
        raise UnauthorizedError("Missing X-Tenant-Id header", correlation_id=correlation_id)
    if not subject:
        raise UnauthorizedError("Missing X-Subject header", correlation_id=correlation_id)
    return tenant_id, subject, zed_token, correlation_id


def _error_response(exc: AssemblerError, *, correlation_id: str) -> web.Response:
    envelope = exc.to_envelope(correlation_id=correlation_id)
    return web.json_response(
        {"error": envelope.to_dict()},
        status=exc.status_code,
        headers={"X-Correlation-Id": envelope.correlation_id},
    )


def _parse_int_query(request: web.Request, name: str) -> int | None:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ValidationError(f"Query parameter '{name}' must be an integer") from exc


class HlsDashStreamAssemblerAdapter:
    """aiohttp adapter exposing REST Snapshot, SSE, and WebSocket Binary Frame APIs."""

    def __init__(self, service: HlsDashEncryptedStreamAssemblerService) -> None:
        self._service = service

    async def handle_assemble(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        try:
            tenant_id, subject, zed_token, correlation_id = _extract_auth_headers(request)
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if not idempotency_key:
                raise ValidationError(
                    "Missing Idempotency-Key header",
                    correlation_id=correlation_id,
                )

            try:
                body: dict[str, Any] = await request.json()
            except Exception as exc:
                raise ValidationError(
                    "Request body must be valid JSON",
                    correlation_id=correlation_id,
                ) from exc

            if not isinstance(body, dict):
                raise ValidationError(
                    "Request body must be a JSON object",
                    correlation_id=correlation_id,
                )

            allow_fallback = bool(body.get("allow_fallback", True))
            assemble_req = AssembleStreamRequest.from_dict(
                body,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            )
            result = await self._service.assemble_stream(
                assemble_req,
                subject=subject,
                zed_token=zed_token,
                allow_fallback=allow_fallback,
            )
            response_body: dict[str, Any] = {
                "job_id": result.snapshot.job_id,
                "idempotent_replay": result.idempotent_replay,
                "snapshot": result.snapshot.to_dict(),
                "deltas": [d.to_dict() for d in result.deltas],
                "cloudevent": result.cloud_event.to_dict(),
            }
            if result.error_envelope is not None:
                response_body["error_envelope"] = result.error_envelope.to_dict()

            return web.json_response(
                response_body,
                status=result.http_status,
                headers={"X-Correlation-Id": correlation_id},
            )
        except AssemblerError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def handle_get_snapshot(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        try:
            tenant_id, subject, zed_token, correlation_id = _extract_auth_headers(request)
            job_id = request.match_info["job_id"]
            since_lamport = _parse_int_query(request, "since_lamport")

            snapshot = self._service.get_snapshot(
                tenant_id,
                job_id,
                subject=subject,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
            body: dict[str, Any] = {"snapshot": snapshot.to_dict()}
            if since_lamport is not None:
                deltas = self._service.get_deltas_since(
                    tenant_id,
                    job_id,
                    since_lamport=since_lamport,
                    subject=subject,
                    zed_token=zed_token,
                    correlation_id=correlation_id,
                )
                body["deltas"] = [d.to_dict() for d in deltas]

            return web.json_response(
                body,
                status=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except AssemblerError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def handle_apply_delta(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        try:
            tenant_id, subject, zed_token, correlation_id = _extract_auth_headers(request)
            job_id = request.match_info["job_id"]
            try:
                body = await request.json()
            except Exception as exc:
                raise ValidationError(
                    "Delta payload must be valid JSON",
                    correlation_id=correlation_id,
                ) from exc
            if not isinstance(body, dict):
                raise ValidationError(
                    "Delta payload must be a JSON object",
                    correlation_id=correlation_id,
                )
            delta_data = dict(body)
            delta_data.setdefault("job_id", job_id)
            delta_data.setdefault("tenant_id", tenant_id)
            delta = StreamDelta.from_dict(delta_data)
            snapshot = self._service.apply_remote_delta(
                tenant_id,
                job_id,
                delta,
                subject=subject,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
            return web.json_response(
                {"snapshot": snapshot.to_dict()},
                status=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except AssemblerError as exc:
            return _error_response(exc, correlation_id=correlation_id)

    async def handle_sse_events(self, request: web.Request) -> web.StreamResponse:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        try:
            tenant_id, subject, zed_token, correlation_id = _extract_auth_headers(request)
            job_id = request.match_info["job_id"]

            if not self._service.feature_flags.is_enabled(
                "r13_f03_sse_streaming", tenant_id=tenant_id
            ):
                raise ValidationError(
                    "SSE streaming is disabled",
                    correlation_id=correlation_id,
                )

            since_lamport = _parse_int_query(request, "since_lamport")
            if since_lamport is None and request.headers.get("Last-Event-ID"):
                try:
                    since_lamport = int(request.headers["Last-Event-ID"])
                except ValueError as exc:
                    raise ValidationError(
                        "Last-Event-ID must be an integer Lamport timestamp",
                        correlation_id=correlation_id,
                    ) from exc

            max_events = _parse_int_query(request, "max_events")
            idle_timeout_ms = _parse_int_query(request, "idle_timeout_ms")
            idle_timeout_s = (
                (idle_timeout_ms / 1000.0) if idle_timeout_ms is not None else 0.1
            )

            # Authorize & verify job exists before starting SSE headers
            snapshot = self._service.get_snapshot(
                tenant_id,
                job_id,
                subject=subject,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
        except AssemblerError as exc:
            return _error_response(exc, correlation_id=correlation_id)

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

        # Emit initial snapshot event
        snap_payload = json.dumps(snapshot.to_dict(), sort_keys=True, separators=(",", ":"))
        await response.write(
            f"id: {snapshot.lamport_ts}\nevent: snapshot\ndata: {snap_payload}\n\n".encode("utf-8")
        )

        # Stream catch-up + live deltas
        effective_since = since_lamport if since_lamport is not None else 0
        async for delta in self._service.subscribe_events(
            tenant_id,
            job_id,
            subject=subject,
            since_lamport=effective_since,
            zed_token=zed_token,
            max_events=max_events,
            idle_timeout_seconds=idle_timeout_s,
        ):
            delta_payload = json.dumps(delta.to_dict(), sort_keys=True, separators=(",", ":"))
            await response.write(
                f"id: {delta.lamport_ts}\nevent: delta\ndata: {delta_payload}\n\n".encode("utf-8")
            )

        await response.write_eof()
        return response

    async def handle_ws_binary(self, request: web.Request) -> web.StreamResponse:
        correlation_id = request.headers.get("X-Correlation-Id") or str(uuid.uuid4())
        try:
            tenant_id, subject, zed_token, correlation_id = _extract_auth_headers(request)
            job_id = request.match_info["job_id"]

            if not self._service.feature_flags.is_enabled(
                "r13_f03_ws_binary_frames", tenant_id=tenant_id
            ):
                raise ValidationError(
                    "WebSocket binary frames are disabled",
                    correlation_id=correlation_id,
                )

            since_lamport = _parse_int_query(request, "since_lamport")
            max_events = _parse_int_query(request, "max_events")
            idle_timeout_ms = _parse_int_query(request, "idle_timeout_ms")
            idle_timeout_s = (
                (idle_timeout_ms / 1000.0) if idle_timeout_ms is not None else None
            )

            snapshot = self._service.get_snapshot(
                tenant_id,
                job_id,
                subject=subject,
                zed_token=zed_token,
                correlation_id=correlation_id,
            )
        except AssemblerError as exc:
            return _error_response(exc, correlation_id=correlation_id)

        ws = web.WebSocketResponse()
        await ws.prepare(request)

        # Send initial binary snapshot frame
        snapshot_frame = BinaryFrame.from_json_payload(
            BinaryFrameType.SNAPSHOT,
            snapshot.lamport_ts,
            snapshot.to_dict(),
        )
        await ws.send_bytes(snapshot_frame.encode())

        async def _stream_deltas() -> None:
            async for delta in self._service.subscribe_events(
                tenant_id,
                job_id,
                subject=subject,
                since_lamport=since_lamport,
                zed_token=zed_token,
                max_events=max_events,
                idle_timeout_seconds=idle_timeout_s,
            ):
                if ws.closed:
                    break
                frame = BinaryFrame.from_json_payload(
                    BinaryFrameType.DELTA,
                    delta.lamport_ts,
                    delta.to_dict(),
                )
                await ws.send_bytes(frame.encode())

        stream_task = asyncio.create_task(_stream_deltas())
        try:
            async for msg in ws:
                if msg.type == WSMsgType.BINARY:
                    try:
                        incoming = BinaryFrame.decode(msg.data)
                        if incoming.frame_type == BinaryFrameType.HEARTBEAT:
                            ack = BinaryFrame(
                                frame_type=BinaryFrameType.HEARTBEAT,
                                lamport_ts=incoming.lamport_ts,
                                payload=b"pong",
                            )
                            await ws.send_bytes(ack.encode())
                    except AssemblerError as err:
                        err_frame = BinaryFrame.from_json_payload(
                            BinaryFrameType.ERROR,
                            0,
                            err.to_envelope(correlation_id=correlation_id).to_dict(),
                        )
                        await ws.send_bytes(err_frame.encode())
                elif msg.type in {WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR}:
                    break
        finally:
            if not stream_task.done():
                stream_task.cancel()
                try:
                    await stream_task
                except asyncio.CancelledError:
                    pass
            if not ws.closed:
                await ws.close()

        return ws


def create_hls_dash_app(service: HlsDashEncryptedStreamAssemblerService) -> web.Application:
    """Create and wire an aiohttp Application for R13-F03 endpoints."""
    adapter = HlsDashStreamAssemblerAdapter(service)
    app = web.Application()
    app.router.add_post(REST_ENDPOINT, adapter.handle_assemble)
    app.router.add_get(f"{REST_ENDPOINT}/{{job_id}}", adapter.handle_get_snapshot)
    app.router.add_post(f"{REST_ENDPOINT}/{{job_id}}/deltas", adapter.handle_apply_delta)
    app.router.add_get(f"{REST_ENDPOINT}/{{job_id}}/events", adapter.handle_sse_events)
    app.router.add_get(WS_ENDPOINT_TEMPLATE, adapter.handle_ws_binary)
    return app
