"""Authenticated queue and status routes for R13-F02; no artifact access."""

import asyncio
import json
import re
from typing import Any

from aiohttp import web

from app.services.prod_auth_guard import AuthGuardError, ProdAuthGuard, no_store_json
from core.prod_batch9.f02_https_range import MAX_RANGE_BYTES, validate_exact_asset_url
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.repositories import (
    Batch9Error,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
)

FETCH_COLLECTION = "/api/v2/supervideodownloader/resumable-dataset-fetcher/fetches"
CANONICAL_COLLECTION = (
    "/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher"
)
FETCH_STATUS = FETCH_COLLECTION + "/{fetch_id}"
FETCH_CANCEL = FETCH_STATUS + "/cancel"
FETCH_EVENTS = FETCH_STATUS + "/events"
MAX_JOB_CHUNKS = 65_536
_LIST_LIMIT = 100
_STREAM_LIMIT = 32
_STREAM_SECONDS = 30
_POLL_SECONDS = 0.5


def _public_status(job: dict[str, Any]) -> dict[str, Any]:
    return {
        key: job[key]
        for key in (
            "id",
            "dataset_name",
            "total_bytes",
            "bytes_verified",
            "status",
            "version",
        )
    }


def _failure(error: AuthGuardError | Batch9Error) -> web.Response:
    if isinstance(error, AuthGuardError):
        response = error.to_response()
        response.headers["Cache-Control"] = "no-store"
        return response
    if isinstance(error, (RateLimitExceededError, CircuitOpenError)):
        response = no_store_json(
            {"code": error.code},
            status=429 if isinstance(error, RateLimitExceededError) else 503,
        )
        response.headers["Retry-After"] = str(error.retry_after_seconds)
        return response
    if isinstance(error, ResourceNotFoundError):
        return no_store_json({"code": "FETCH_NOT_FOUND"}, status=404)
    if isinstance(error, OptimisticLockError):
        return no_store_json(
            {"code": error.code, "current_version": error.current_version}, status=409
        )
    if error.code == "JSON_REQUIRED":
        return no_store_json({"code": error.code}, status=415)
    status = (
        409 if error.code in {"IDEMPOTENCY_CONFLICT", "FETCH_NOT_WRITABLE"} else 400
    )
    return no_store_json({"code": error.code}, status=status)


async def _json_payload(request: web.Request) -> dict[str, Any]:
    if request.content_type != "application/json":
        raise DomainValidationError("JSON is required.", code="JSON_REQUIRED")
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeError, LookupError) as error:
        raise DomainValidationError("Invalid JSON.", code="INVALID_JSON") from error
    if not isinstance(body, dict):
        raise DomainValidationError("Invalid JSON object.", code="INVALID_PAYLOAD")
    return body


def mount_fetch_routes(
    app: web.Application, guard: ProdAuthGuard, service: ResumableBlake3FetcherService
) -> None:
    active_streams = 0

    async def queue(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="operator")
            key = request.headers.get("Idempotency-Key", "").strip()
            if not key or len(key) > 128:
                raise DomainValidationError(
                    "Invalid request key.", code="INVALID_IDEMPOTENCY_KEY"
                )
            body = await _json_payload(request)
            if body.keys() - {
                "source_url",
                "dataset_name",
                "total_bytes",
                "chunk_size_bytes",
                "expected_blake2b_256",
                "expected_blake3",
            }:
                raise DomainValidationError(
                    "Unknown job fields.", code="INVALID_PAYLOAD"
                )
            url = body.get("source_url")
            name = body.get("dataset_name")
            total = body.get("total_bytes")
            chunk_size = body.get("chunk_size_bytes", 1024**2)
            digest_fields = body.keys() & {"expected_blake2b_256", "expected_blake3"}
            digest = (
                body[next(iter(digest_fields))] if len(digest_fields) == 1 else None
            )
            if (
                not isinstance(url, str)
                or not 1 <= len(url) <= 4096
                or not isinstance(name, str)
                or not 1 <= len(name.strip()) <= 256
                or type(total) is not int
                or not 1 <= total <= 2**63 - 1
                or type(chunk_size) is not int
                or not 1 <= chunk_size <= MAX_RANGE_BYTES
                or (total + chunk_size - 1) // chunk_size > MAX_JOB_CHUNKS
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None
            ):
                raise DomainValidationError(
                    "Invalid job fields.", code="INVALID_PAYLOAD"
                )
            validate_exact_asset_url(url)
            status, job = await asyncio.to_thread(
                service.create_fetch,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                source_url=url,
                dataset_name=name,
                total_bytes=total,
                chunk_size_bytes=chunk_size,
                **{next(iter(digest_fields)): digest},
                worker_concurrency=1,
                idempotency_key=key,
            )
        except (AuthGuardError, Batch9Error) as error:
            return _failure(error)
        response = no_store_json(_public_status(job), status=status)
        response.headers["Location"] = request.path + "/" + job["id"]
        return response

    async def list_jobs(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request)
            jobs = await asyncio.to_thread(
                service.list_fetches, tenant_id=principal.tenant_id, limit=_LIST_LIMIT
            )
        except (AuthGuardError, Batch9Error) as error:
            return _failure(error)
        return no_store_json(
            {"items": [_public_status(job) for job in jobs], "limit": _LIST_LIMIT}
        )

    async def status(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request)
            job = await asyncio.to_thread(
                service.get_fetch_status,
                tenant_id=principal.tenant_id,
                fetch_id=request.match_info["fetch_id"],
            )
        except (AuthGuardError, Batch9Error) as error:
            return _failure(error)
        return no_store_json(_public_status(job))

    async def events(request: web.Request) -> web.StreamResponse:
        """Bounded, reconnectable current-state snapshots, not an event history."""
        nonlocal active_streams
        try:
            principal = guard.authenticate_request(request)
            fetch_id = request.match_info["fetch_id"]
            job = await asyncio.to_thread(
                service.get_fetch_status,
                tenant_id=principal.tenant_id,
                fetch_id=fetch_id,
            )
        except (AuthGuardError, Batch9Error) as error:
            return _failure(error)
        if active_streams >= _STREAM_LIMIT:
            response = no_store_json({"code": "STREAM_LIMIT"}, status=429)
            response.headers["Retry-After"] = "5"
            return response
        active_streams += 1
        response = web.StreamResponse(
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "X-Content-Type-Options": "nosniff",
            }
        )
        try:
            await response.prepare(request)
            previous_version = None
            async with asyncio.timeout(_STREAM_SECONDS):
                while True:
                    # Recheck persisted credentials at every snapshot: an open
                    # connection must not keep access after key/session revocation.
                    guard.authenticate_request(
                        request, target_tenant_id=principal.tenant_id
                    )
                    if previous_version != job["version"]:
                        data = json.dumps(_public_status(job), separators=(",", ":"))
                        await response.write(
                            f"id: {job['version']}\nevent: snapshot\ndata: {data}\n\n".encode()
                        )
                        previous_version = job["version"]
                    else:
                        await response.write(b": heartbeat\n\n")
                    if job["status"] in {"completed", "cancelled"}:
                        break
                    await asyncio.sleep(_POLL_SECONDS)
                    job = await asyncio.to_thread(
                        service.get_fetch_status,
                        tenant_id=principal.tenant_id,
                        fetch_id=fetch_id,
                    )
        except (AuthGuardError, Batch9Error, ConnectionError, TimeoutError):
            # Once headers have been sent, terminate rather than disclose a
            # private error or retry on behalf of a revoked principal.
            pass
        finally:
            active_streams -= 1
        return response

    async def cancel(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="operator")
            body = await _json_payload(request)
            version = body.get("expected_version")
            if (
                set(body) != {"expected_version"}
                or type(version) is not int
                or version <= 0
            ):
                raise DomainValidationError(
                    "Invalid expected version.", code="INVALID_PAYLOAD"
                )
            job = await asyncio.to_thread(
                service.update_backpressure,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                fetch_id=request.match_info["fetch_id"],
                expected_version=version,
                status="cancelled",
            )
        except (AuthGuardError, Batch9Error) as error:
            return _failure(error)
        return no_store_json(_public_status(job))

    # The roadmap's versioned resource is canonical. Preserve the existing
    # collection for clients already using it, with the same idempotency scope.
    for collection in (CANONICAL_COLLECTION, FETCH_COLLECTION):
        detail = collection + "/{fetch_id}"
        app.router.add_post(collection, queue)
        app.router.add_get(collection, list_jobs)
        app.router.add_get(detail, status)
        app.router.add_post(detail + "/cancel", cancel)
        app.router.add_get(detail + "/events", events, allow_head=False)
