"""Bounded, tenant-admin PDF export and receipt download."""

from __future__ import annotations

import asyncio
import base64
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
from core.prod_batch13.f24_r01_pdf_report_export import DeterministicPdfExportService
from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    RateLimitExceededError,
    ResourceNotFoundError,
    sha256_hex,
)

BASE = "/api/v2/supervideodownloader/r01-deterministic-pdf-branded-report-export"
MAX_BODY = 256 * 1024
MAX_PDF = 2 * 1024 * 1024


def configure_f24(app: web.Application, database: Path) -> None:
    secrets = load_validated_secrets()
    service: DeterministicPdfExportService | None = None

    async def start(_: web.Application) -> None:
        nonlocal service
        service = await asyncio.to_thread(
            lambda: DeterministicPdfExportService(
                Batch13SqliteDatabase(database, signing_secret=secrets.signing_secret)
            )
        )

    def authenticate(request):
        with closing(SqliteAuthRepository(database)) as repo:
            principal = ProdAuthGuard(repo, secrets).authenticate_request(
                request, required_role="admin"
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

    def failure(status, code):
        return web.json_response(
            {"error": {"code": code}},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    def domain(exc):
        if isinstance(exc, AuthGuardError):
            return exc.to_response()
        if isinstance(exc, ResourceNotFoundError):
            return failure(404, "NOT_FOUND")
        if isinstance(exc, DomainValidationError):
            return failure(409 if "IDEMPOTENCY" in exc.code else 400, exc.code)
        if isinstance(exc, RateLimitExceededError):
            return failure(429, "RATE_LIMIT_EXCEEDED")
        if isinstance(exc, CircuitOpenError):
            return failure(503, "SERVICE_UNAVAILABLE")
        raise exc

    async def payload(request):
        if request.content_type != "application/json":
            raise AuthGuardError(415, "CONTENT_TYPE", "Expected JSON.")
        if request.content_length is not None and request.content_length > MAX_BODY:
            raise AuthGuardError(413, "BODY_LIMIT", "Request is too large.")
        raw = bytearray()
        async for chunk in request.content.iter_chunked(8192):
            raw.extend(chunk)
            if len(raw) > MAX_BODY:
                raise AuthGuardError(413, "BODY_LIMIT", "Request is too large.")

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
                raise ValueError("Object required")
        except (ValueError, RecursionError, UnicodeError) as exc:
            raise AuthGuardError(
                400, "INVALID_JSON", "Expected one JSON object."
            ) from exc
        return body

    async def write(request: web.Request) -> web.Response:
        try:
            principal = await asyncio.to_thread(authenticate, request)
            key = request.headers.get("Idempotency-Key", "")
            if not key.strip() or len(key) > 128:
                return failure(400, "IDEMPOTENCY_KEY_REQUIRED")
            body = await payload(request)
            template = request.path == BASE + "/templates"
            allowed = (
                {
                    "name",
                    "brand_primary_hex",
                    "header_text",
                    "footer_text",
                    "watermark_text",
                }
                if template
                else {"template_id", "title", "sections"}
            )
            required = {"name"} if template else {"template_id", "title", "sections"}
            if set(body) - allowed or not required <= set(body):
                return failure(400, "INVALID_FIELDS")
            if not template and (
                not isinstance(body["template_id"], str)
                or len(body["template_id"]) > 128
            ):
                return failure(400, "INVALID_TEMPLATE")
            assert service is not None
            method = service.create_template if template else service.render_report
            status, result = await asyncio.to_thread(
                method,
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                idempotency_key=key,
                **body,
            )
            fields = (
                (
                    "template_id",
                    "schema_version",
                    "version",
                    "pdfa_conformance_verified",
                )
                if template
                else (
                    "job_id",
                    "template_id",
                    "pdf_sha256",
                    "pdf_byte_size",
                    "pdfa_conformance_verified",
                )
            )
            return web.json_response(
                {k: result[k] for k in fields},
                status=status,
                headers={"Cache-Control": "no-store"},
            )
        except (
            AuthGuardError,
            DomainValidationError,
            ResourceNotFoundError,
            RateLimitExceededError,
            CircuitOpenError,
        ) as exc:
            return domain(exc)

    async def download(request: web.Request) -> web.Response:
        try:
            principal = await asyncio.to_thread(authenticate, request)
            assert service is not None
            doc = await asyncio.to_thread(
                service.get_job, principal.tenant_id, request.match_info["job_id"]
            )
        except (
            AuthGuardError,
            DomainValidationError,
            ResourceNotFoundError,
            RateLimitExceededError,
            CircuitOpenError,
        ) as exc:
            return domain(exc)
        try:
            if (
                doc["pdf_byte_size"] > MAX_PDF
                or len(doc["pdf_base64"]) > (MAX_PDF + 2) // 3 * 4
            ):
                return failure(409, "INVALID_ARTIFACT")
            data = base64.b64decode(doc["pdf_base64"], validate=True)
            if (
                len(data) != doc["pdf_byte_size"]
                or sha256_hex(data) != doc["pdf_sha256"]
                or not data.startswith(b"%PDF-1.4\n")
            ):
                return failure(409, "INVALID_ARTIFACT")
        except (ValueError, TypeError):
            return failure(409, "INVALID_ARTIFACT")
        return web.Response(
            body=data,
            content_type="application/pdf",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": 'attachment; filename="report.pdf"',
            },
        )

    app.on_startup.append(start)
    app.router.add_post(BASE + "/templates", write)
    app.router.add_post(BASE + "/reports", write)
    app.router.add_get(BASE + "/reports/{job_id}/pdf", download)
