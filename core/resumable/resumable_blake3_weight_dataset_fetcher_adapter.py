"""HTTP/REST, async SSE, and gRPC-style bidirectional frame adapter for R13-F02.

Endpoint: /api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

from aiohttp import web

from .resumable_blake3_weight_dataset_fetcher_schema import (
    CONTRACT_OWNER,
    ENDPOINT_PATH,
    AuthorizationError,
    FetcherError,
    FetchRequest,
    ValidationError,
)
from .resumable_blake3_weight_dataset_fetcher_service import (
    Principal,
    ResumableBlake3FetcherService,
)

SERVICE_APP_KEY = web.AppKey("resumable_blake3_fetcher_service", ResumableBlake3FetcherService)


def _extract_principal(request: web.Request) -> tuple[Principal, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    raw_roles = request.headers.get("X-Roles", "operator").strip()
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())

    if not tenant_id:
        raise ValidationError("Missing required header 'X-Tenant-Id'")
    if not subject_id:
        raise AuthorizationError("Missing required header 'X-Subject-Id'")
    roles = frozenset(r.strip().lower() for r in raw_roles.split(",") if r.strip())
    return Principal(subject_id=subject_id, tenant_id=tenant_id, roles=roles), zed_token, correlation_id


def _error_response(exc: FetcherError, correlation_id: str) -> web.Response:
    envelope = exc.to_envelope(correlation_id)
    return web.json_response(
        {"error": envelope.to_dict()},
        status=exc.status_code,
        headers={
            "X-Correlation-Id": correlation_id,
            "X-Contract-Owner": CONTRACT_OWNER,
        },
    )


async def handle_submit_fetch(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    try:
        principal, zed_token, correlation_id = _extract_principal(request)
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key:
            raise ValidationError("Missing required header 'Idempotency-Key'")
        try:
            body = await request.json()
        except Exception as exc:
            raise ValidationError(f"Invalid JSON request body: {exc}") from exc

        fetch_req = FetchRequest.from_dict(
            body,
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )
        record, status_code, cloudevent = await service.submit_fetch(
            fetch_req,
            principal,
            zed_token=zed_token,
        )
        return web.json_response(
            {
                "job": record.to_dict(),
                "cloudevent": cloudevent.to_dict(),
            },
            status=status_code,
            headers={
                "X-Correlation-Id": correlation_id,
                "X-Audit-Checksum": record.audit_checksum,
                "X-Contract-Owner": CONTRACT_OWNER,
            },
        )
    except FetcherError as exc:
        return _error_response(exc, correlation_id)


async def handle_get_job(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    try:
        principal, zed_token, correlation_id = _extract_principal(request)
        job_id = request.match_info["job_id"]
        record = service.get_job(job_id, principal, zed_token=zed_token)
        return web.json_response(
            {"job": record.to_dict()},
            status=200,
            headers={
                "X-Correlation-Id": correlation_id,
                "X-Audit-Checksum": record.audit_checksum,
                "X-Contract-Owner": CONTRACT_OWNER,
            },
        )
    except FetcherError as exc:
        return _error_response(exc, correlation_id)


async def handle_stream_job_sse(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    try:
        principal, zed_token, correlation_id = _extract_principal(request)
        job_id = request.match_info["job_id"]
        frames: list[str] = []
        async for frame in service.stream_job_frames(job_id, principal, zed_token=zed_token):
            frames.append(frame.to_sse())
    except FetcherError as exc:
        return _error_response(exc, correlation_id)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": correlation_id,
            "X-Contract-Owner": CONTRACT_OWNER,
        },
    )
    await response.prepare(request)
    for sse_chunk in frames:
        await response.write(sse_chunk.encode("utf-8"))
    await response.write_eof()
    return response


async def handle_grpc_bidirectional_stream(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    try:
        principal, zed_token, correlation_id = _extract_principal(request)
        raw_body = await request.read()
        if not raw_body:
            raise ValidationError("Empty gRPC frame stream body")

        async def _single_iter() -> AsyncIterator[bytes]:
            yield raw_body

        output = bytearray()
        async for out_frame in service.bidirectional_stream(_single_iter(), principal, zed_token=zed_token):
            output.extend(out_frame)
        return web.Response(
            body=bytes(output),
            status=200,
            headers={
                "Content-Type": "application/grpc+json",
                "X-Correlation-Id": correlation_id,
                "X-Contract-Owner": CONTRACT_OWNER,
            },
        )
    except FetcherError as exc:
        return _error_response(exc, correlation_id)


async def handle_health(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    snapshot: dict[str, Any] = service.health_snapshot()
    return web.json_response(
        snapshot,
        status=200,
        headers={"X-Contract-Owner": CONTRACT_OWNER},
    )


def create_resumable_fetcher_app(
    service: ResumableBlake3FetcherService,
    *,
    close_service_on_cleanup: bool = False,
) -> web.Application:
    """Create an aiohttp web.Application wired to R13-F02 routes."""
    app = web.Application()
    app[SERVICE_APP_KEY] = service
    app.router.add_post(ENDPOINT_PATH, handle_submit_fetch)
    app.router.add_get(f"{ENDPOINT_PATH}/jobs/{{job_id}}", handle_get_job)
    app.router.add_get(f"{ENDPOINT_PATH}/jobs/{{job_id}}/stream", handle_stream_job_sse)
    app.router.add_post(f"{ENDPOINT_PATH}/rpc/stream", handle_grpc_bidirectional_stream)
    app.router.add_get(f"{ENDPOINT_PATH}/health", handle_health)

    if close_service_on_cleanup:
        async def _on_cleanup(application: web.Application) -> None:
            await application[SERVICE_APP_KEY].aclose()

        app.on_cleanup.append(_on_cleanup)

    return app


def encode_grpc_request_frame(payload: dict[str, Any]) -> bytes:
    """Encode a JSON command dict into a 5-byte length-prefixed gRPC frame."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return b"\x00" + len(encoded).to_bytes(4, "big") + encoded
