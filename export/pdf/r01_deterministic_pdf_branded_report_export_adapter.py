"""R13-F24: R01 Deterministic PDF & Branded Report Export Adapter (OWN-01).

Thin-adapter implementation for ``contracts.pdf.render.http.v1`` providing:
- Template-to-HTML/AST serialization with strict XSS/HTML-injection sanitization
- Deterministic pure-Python PDF/A-1b fallback renderer (<50ms, byte-for-byte reproducible)
- SQLite persistence (``supervideodownloader_document_export_jobs_f24``) with
  tenant isolation, ``Idempotency-Key`` deduplication (201/200/409), and cross-tenant IDOR (404)
- SSRF protection on upstream R01 renderer URLs and report logo/asset URLs
- Standalone RBAC with 60s ``ZedToken`` read cache and fail-closed writes
- Circuit breaker (5 failures / 30s) and 3 jittered retries on 429/5xx
- Structured error envelope (``OWN01_PROVIDER_UNAVAILABLE``)
- Non-blocking OTel span emitter (1000-event ring buffer) and static feature flags
- aiohttp REST + SSE progress streaming API
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import ipaddress
import json
import random
import re
import sqlite3
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F24"
CONTRACT_ID = "contracts.pdf.render.http.v1"
OWNER_ID = "OWN-01"
CLOUDEVENT_TYPE = "com.aether.r13.r01_deterministic_pdf_branded_report_export.v1"
ENDPOINT_PATH = "/api/v2/supervideodownloader/r01-deterministic-pdf-branded-report-export"
TABLE_NAME = "supervideodownloader_document_export_jobs_f24"
ERROR_CODE_PROVIDER_UNAVAILABLE = "OWN01_PROVIDER_UNAVAILABLE"
PDF_STANDARD = "PDF/A-1b"
FIXED_PDF_CREATION_DATE = "D:20250101000000Z"
FIXED_XMP_TIMESTAMP = "2025-01-01T00:00:00Z"
SLA_RENDER_P95_MS = 900.0
SLA_FALLBACK_MS = 500.0

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_FONT_FAMILY_RE = re.compile(r"^[A-Za-z0-9 \-]{1,64}$")
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]{1,64})\s*\}\}")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NUMERIC_OR_OBFUSCATED_IP_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|\d+|(?:0\d+|0x[0-9a-fA-F]+)(?:\.(?:0\d+|0x[0-9a-fA-F]+|\d+)){1,3})$"
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"export:read"}),
    "editor": frozenset({"export:read", "export:write"}),
    "admin": frozenset({"export:read", "export:write"}),
    "service": frozenset({"export:read", "export:write"}),
}


# ---------------------------------------------------------------------------
# Feature Flags & Configuration [SES-3]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags controlling R13-F24 execution paths."""

    enable_upstream_r01_renderer: bool = True
    enable_local_pdfa_fallback: bool = True
    enable_sse_progress_stream: bool = True
    enable_strict_ssrf_guard: bool = True
    enable_zedtoken_read_cache: bool = True
    enable_otel_telemetry: bool = True
    fail_closed_writes: bool = True

    def as_dict(self) -> dict[str, bool]:
        return {
            "enable_upstream_r01_renderer": self.enable_upstream_r01_renderer,
            "enable_local_pdfa_fallback": self.enable_local_pdfa_fallback,
            "enable_sse_progress_stream": self.enable_sse_progress_stream,
            "enable_strict_ssrf_guard": self.enable_strict_ssrf_guard,
            "enable_zedtoken_read_cache": self.enable_zedtoken_read_cache,
            "enable_otel_telemetry": self.enable_otel_telemetry,
            "fail_closed_writes": self.fail_closed_writes,
        }


@dataclass(frozen=True, slots=True)
class DeterministicPdfExportConfig:
    """Configuration for the R13-F24 deterministic PDF export adapter."""

    r01_renderer_url: str | None = None
    upstream_timeout_seconds: float = 0.75
    max_retries: int = 3
    retry_base_delay_seconds: float = 0.02
    retry_max_jitter_seconds: float = 0.015
    circuit_failure_threshold: int = 5
    circuit_recovery_seconds: float = 30.0
    zedtoken_cache_ttl_seconds: float = 60.0
    otel_ring_buffer_size: int = 1000
    allow_http_hosts: frozenset[str] = frozenset()
    feature_flags: FeatureFlags = field(default_factory=FeatureFlags)


# ---------------------------------------------------------------------------
# Structured Error Envelope & Exception Hierarchy [SES-2]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """Structured error envelope for OWN-01 responses."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


class ExportAdapterError(Exception):
    """Base error for R13-F24 export adapter."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status: int = 400,
        retryable: bool = False,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.retryable = retryable
        self.details: dict[str, Any] = dict(details) if details is not None else {"message": message}

    def to_envelope(
        self,
        *,
        correlation_id: str,
        degraded_fallback_used: bool = False,
    ) -> ErrorEnvelope:
        return ErrorEnvelope(
            code=self.code,
            retryable=self.retryable,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=self.details,
        )


class ValidationError(ExportAdapterError):
    """Raised when request payload or AST schema validation fails."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="INVALID_REQUEST",
            status=400,
            retryable=False,
            details=details or {"message": message},
        )


class SSRFValidationError(ExportAdapterError):
    """Raised when an outbound renderer or asset URL violates SSRF policy."""

    def __init__(self, message: str, *, url: str) -> None:
        super().__init__(
            message,
            code="SSRF_BLOCKED",
            status=400,
            retryable=False,
            details={"message": message, "blocked_url": url},
        )


class AuthorizationError(ExportAdapterError):
    """Raised when RBAC or tenant authorization fails."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="FORBIDDEN",
            status=403,
            retryable=False,
            details=details or {"message": message},
        )


class IdempotencyConflictError(ExportAdapterError):
    """Raised when an Idempotency-Key is reused with a different payload."""

    def __init__(self, tenant_id: str, idempotency_key: str) -> None:
        super().__init__(
            "Idempotency-Key already used with a different request payload",
            code="IDEMPOTENCY_CONFLICT",
            status=409,
            retryable=False,
            details={"tenant_id": tenant_id, "idempotency_key": idempotency_key},
        )


class JobNotFoundError(ExportAdapterError):
    """Raised when a job does not exist or belongs to a different tenant."""

    def __init__(self, job_id: str) -> None:
        super().__init__(
            "Export job not found",
            code="NOT_FOUND",
            status=404,
            retryable=False,
            details={"job_id": job_id},
        )


class UpstreamProviderError(ExportAdapterError):
    """Raised when the upstream R01 Chromium/LibreOffice renderer is unavailable."""

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            status=503,
            retryable=True,
            details=details or {"message": message},
        )


# ---------------------------------------------------------------------------
# SSRF Protection [SES-1]
# ---------------------------------------------------------------------------


def _assert_public_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    url: str,
) -> None:
    """Reject loopback, private, link-local, metadata, multicast, reserved, or unspecified IPs."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        _assert_public_ip(ip.ipv4_mapped, url)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise SSRFValidationError(f"Non-public IP address blocked: {ip}", url=url)


def validate_outbound_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...] = ("https",),
    allow_http_hosts: frozenset[str] = frozenset(),
) -> str:
    """Validate an outbound URL against SSRF rules.

    Blocks non-HTTPS schemes (unless explicitly allowlisted in ``allow_http_hosts``),
    embedded credentials, localhost/metadata hostnames, private/link-local/loopback
    IP literals, IPv4-mapped IPv6 addresses, and obfuscated numeric IP forms.
    """
    if not isinstance(url, str):
        raise SSRFValidationError("URL must be a string", url=str(url))

    cleaned = url.strip()
    if not cleaned:
        raise SSRFValidationError("URL must not be empty", url=url)

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SSRFValidationError("URL contains illegal whitespace or control characters", url=url)

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")

    if not hostname:
        raise SSRFValidationError("URL must include a valid hostname", url=cleaned)

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("URL must not contain embedded credentials", url=cleaned)

    allowed_http = scheme == "http" and hostname in {h.lower() for h in allow_http_hosts}
    if scheme not in allowed_schemes and not allowed_http:
        raise SSRFValidationError(f"URL scheme '{scheme}' is not permitted", url=cleaned)

    if not allowed_http:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_HOST_SUFFIXES):
            raise SSRFValidationError(f"Blocked internal hostname: {hostname}", url=cleaned)

    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(hostname)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if not allowed_http:
            _assert_public_ip(parsed_ip, cleaned)
        return cleaned

    if not allowed_http and _NUMERIC_OR_OBFUSCATED_IP_RE.match(hostname):
        raise SSRFValidationError(f"Obfuscated numeric IP hostname blocked: {hostname}", url=cleaned)

    return cleaned


# ---------------------------------------------------------------------------
# Template-to-HTML/AST Serializer & XSS Sanitizer
# ---------------------------------------------------------------------------


def sanitize_html_text(value: str) -> str:
    """Strictly escape untrusted text to prevent XSS and HTML injection."""
    stripped = _CONTROL_CHARS_RE.sub("", str(value))
    return html.escape(stripped, quote=True)


def _sanitize_plain_text(value: str) -> str:
    """Clean control characters for deterministic plain text / AST storage."""
    return _CONTROL_CHARS_RE.sub("", str(value))


def _interpolate_variables(text: str, variables: Mapping[str, str]) -> str:
    """Deterministically interpolate ``{{var_name}}`` placeholders."""
    if not variables or "{{" not in text:
        return _sanitize_plain_text(text)

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in variables:
            return _sanitize_plain_text(variables[key])
        return match.group(0)

    return _TEMPLATE_VAR_RE.sub(_replace, _sanitize_plain_text(text))


@dataclass(frozen=True, slots=True)
class BrandTheme:
    """Validated branding configuration for deterministic report rendering."""

    brand_name: str = "SuperVideoDownloader"
    primary_color: str = "#0F172A"
    accent_color: str = "#2563EB"
    background_color: str = "#FFFFFF"
    text_color: str = "#111827"
    font_family: str = "Helvetica"
    logo_url: str | None = None
    footer_text: str = "Confidential Branded Report"

    def to_dict(self) -> dict[str, Any]:
        return {
            "accent_color": self.accent_color,
            "background_color": self.background_color,
            "brand_name": self.brand_name,
            "font_family": self.font_family,
            "footer_text": self.footer_text,
            "logo_url": self.logo_url,
            "primary_color": self.primary_color,
            "text_color": self.text_color,
        }


@dataclass(frozen=True, slots=True)
class KpiCard:
    """Key performance indicator card rendered in branded reports."""

    label: str
    value: str
    delta: str = ""
    unit: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "delta": self.delta,
            "label": self.label,
            "unit": self.unit,
            "value": self.value,
        }


@dataclass(frozen=True, slots=True)
class ReportSection:
    """Structured narrative section inside a branded report AST."""

    heading: str
    body: str
    bullets: tuple[str, ...] = ()
    image_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "body": self.body,
            "bullets": list(self.bullets),
            "heading": self.heading,
            "image_url": self.image_url,
        }


@dataclass(frozen=True, slots=True)
class TableSpec:
    """Structured tabular data block inside a branded report AST."""

    caption: str
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "caption": self.caption,
            "headers": list(self.headers),
            "rows": [list(row) for row in self.rows],
        }


@dataclass(frozen=True, slots=True)
class ReportAST:
    """Normalized, immutable AST for deterministic HTML & PDF/A-1b rendering."""

    title: str
    subtitle: str = ""
    template_name: str = "executive_report_v1"
    brand_theme: BrandTheme = field(default_factory=BrandTheme)
    kpi_cards: tuple[KpiCard, ...] = ()
    sections: tuple[ReportSection, ...] = ()
    tables: tuple[TableSpec, ...] = ()
    variables: tuple[tuple[str, str], ...] = ()
    asset_urls: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "asset_urls": list(self.asset_urls),
            "brand_theme": self.brand_theme.to_dict(),
            "kpi_cards": [card.to_dict() for card in self.kpi_cards],
            "sections": [sec.to_dict() for sec in self.sections],
            "subtitle": self.subtitle,
            "tables": [tbl.to_dict() for tbl in self.tables],
            "template_name": self.template_name,
            "title": self.title,
            "variables": dict(self.variables),
        }


@dataclass(frozen=True, slots=True)
class CompiledReport:
    """Deterministic compilation output from a ``ReportAST``."""

    ast_json: str
    ast_sha256: str
    html: str
    html_sha256: str
    title: str
    template_name: str
    plain_lines: tuple[str, ...]


def _validate_hex_color(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX_COLOR_RE.match(value):
        raise ValidationError(f"Invalid hex color for {field_name}: {value!r}")
    return value.upper()


def _validate_font_family(value: Any) -> str:
    if not isinstance(value, str) or not _FONT_FAMILY_RE.match(value.strip()):
        raise ValidationError(f"Invalid font_family: {value!r}")
    return value.strip()


class TemplateReportSerializer:
    """Parses, validates, sanitizes, and deterministically compiles report ASTs."""

    def __init__(
        self,
        *,
        strict_ssrf_guard: bool = True,
        allow_http_hosts: frozenset[str] = frozenset(),
    ) -> None:
        self._strict_ssrf_guard = strict_ssrf_guard
        self._allow_http_hosts = allow_http_hosts

    def _check_asset_url(self, url: str | None) -> str | None:
        if url is None:
            return None
        if not isinstance(url, str) or not url.strip():
            raise ValidationError("Asset URL must be a non-empty string or null")
        if self._strict_ssrf_guard:
            return validate_outbound_url(url, allow_http_hosts=self._allow_http_hosts)
        return url.strip()

    def parse_ast(self, payload: Mapping[str, Any]) -> ReportAST:
        """Validate raw JSON payload into an immutable ``ReportAST``."""
        if not isinstance(payload, Mapping):
            raise ValidationError("Request payload must be a JSON object")

        raw_title = payload.get("title")
        if not isinstance(raw_title, str) or not raw_title.strip():
            raise ValidationError("Field 'title' is required and must be a non-empty string")

        raw_subtitle = payload.get("subtitle", "")
        if not isinstance(raw_subtitle, str):
            raise ValidationError("Field 'subtitle' must be a string")

        raw_template = payload.get("template_name", "executive_report_v1")
        if not isinstance(raw_template, str) or not raw_template.strip():
            raise ValidationError("Field 'template_name' must be a non-empty string")

        raw_vars = payload.get("variables", {})
        if not isinstance(raw_vars, Mapping):
            raise ValidationError("Field 'variables' must be a JSON object of string values")
        variables: list[tuple[str, str]] = []
        for k, v in sorted(raw_vars.items(), key=lambda item: str(item[0])):
            if not isinstance(k, str) or not k.strip():
                raise ValidationError("Variable keys must be non-empty strings")
            variables.append((k.strip(), _sanitize_plain_text(str(v))))

        raw_theme = payload.get("brand_theme", {})
        if not isinstance(raw_theme, Mapping):
            raise ValidationError("Field 'brand_theme' must be a JSON object")
        brand_theme = BrandTheme(
            brand_name=_sanitize_plain_text(str(raw_theme.get("brand_name", "SuperVideoDownloader"))),
            primary_color=_validate_hex_color(
                raw_theme.get("primary_color", "#0F172A"), "brand_theme.primary_color"
            ),
            accent_color=_validate_hex_color(
                raw_theme.get("accent_color", "#2563EB"), "brand_theme.accent_color"
            ),
            background_color=_validate_hex_color(
                raw_theme.get("background_color", "#FFFFFF"), "brand_theme.background_color"
            ),
            text_color=_validate_hex_color(
                raw_theme.get("text_color", "#111827"), "brand_theme.text_color"
            ),
            font_family=_validate_font_family(raw_theme.get("font_family", "Helvetica")),
            logo_url=self._check_asset_url(raw_theme.get("logo_url")),
            footer_text=_sanitize_plain_text(str(raw_theme.get("footer_text", "Confidential Branded Report"))),
        )

        raw_kpis = payload.get("kpi_cards", [])
        if not isinstance(raw_kpis, Sequence) or isinstance(raw_kpis, (str, bytes)):
            raise ValidationError("Field 'kpi_cards' must be an array")
        kpi_cards: list[KpiCard] = []
        for idx, item in enumerate(raw_kpis):
            if not isinstance(item, Mapping):
                raise ValidationError(f"kpi_cards[{idx}] must be an object")
            label = item.get("label")
            value = item.get("value")
            if not isinstance(label, str) or not label.strip():
                raise ValidationError(f"kpi_cards[{idx}].label must be a non-empty string")
            if value is None or (isinstance(value, str) and not value.strip()):
                raise ValidationError(f"kpi_cards[{idx}].value is required")
            kpi_cards.append(
                KpiCard(
                    label=_sanitize_plain_text(label),
                    value=_sanitize_plain_text(str(value)),
                    delta=_sanitize_plain_text(str(item.get("delta", ""))),
                    unit=_sanitize_plain_text(str(item.get("unit", ""))),
                )
            )

        raw_sections = payload.get("sections", [])
        if not isinstance(raw_sections, Sequence) or isinstance(raw_sections, (str, bytes)):
            raise ValidationError("Field 'sections' must be an array")
        sections: list[ReportSection] = []
        for idx, item in enumerate(raw_sections):
            if not isinstance(item, Mapping):
                raise ValidationError(f"sections[{idx}] must be an object")
            heading = item.get("heading")
            body = item.get("body", "")
            if not isinstance(heading, str) or not heading.strip():
                raise ValidationError(f"sections[{idx}].heading must be a non-empty string")
            if not isinstance(body, str):
                raise ValidationError(f"sections[{idx}].body must be a string")
            raw_bullets = item.get("bullets", [])
            if not isinstance(raw_bullets, Sequence) or isinstance(raw_bullets, (str, bytes)):
                raise ValidationError(f"sections[{idx}].bullets must be an array")
            bullets = tuple(_sanitize_plain_text(str(b)) for b in raw_bullets)
            image_url = self._check_asset_url(item.get("image_url"))
            sections.append(
                ReportSection(
                    heading=_sanitize_plain_text(heading),
                    body=_sanitize_plain_text(body),
                    bullets=bullets,
                    image_url=image_url,
                )
            )

        raw_tables = payload.get("tables", [])
        if not isinstance(raw_tables, Sequence) or isinstance(raw_tables, (str, bytes)):
            raise ValidationError("Field 'tables' must be an array")
        tables: list[TableSpec] = []
        for idx, item in enumerate(raw_tables):
            if not isinstance(item, Mapping):
                raise ValidationError(f"tables[{idx}] must be an object")
            caption = item.get("caption")
            headers = item.get("headers")
            rows = item.get("rows", [])
            if not isinstance(caption, str) or not caption.strip():
                raise ValidationError(f"tables[{idx}].caption must be a non-empty string")
            if not isinstance(headers, Sequence) or isinstance(headers, (str, bytes)) or not headers:
                raise ValidationError(f"tables[{idx}].headers must be a non-empty array")
            if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
                raise ValidationError(f"tables[{idx}].rows must be an array")
            norm_headers = tuple(_sanitize_plain_text(str(h)) for h in headers)
            norm_rows: list[tuple[str, ...]] = []
            for r_idx, row in enumerate(rows):
                if not isinstance(row, Sequence) or isinstance(row, (str, bytes)):
                    raise ValidationError(f"tables[{idx}].rows[{r_idx}] must be an array")
                norm_rows.append(tuple(_sanitize_plain_text(str(cell)) for cell in row))
            tables.append(TableSpec(caption=_sanitize_plain_text(caption), headers=norm_headers, rows=tuple(norm_rows)))

        raw_assets = payload.get("asset_urls", [])
        if not isinstance(raw_assets, Sequence) or isinstance(raw_assets, (str, bytes)):
            raise ValidationError("Field 'asset_urls' must be an array")
        checked_assets: list[str] = []
        for asset in raw_assets:
            checked = self._check_asset_url(asset)
            if checked is not None:
                checked_assets.append(checked)

        return ReportAST(
            title=_sanitize_plain_text(raw_title.strip()),
            subtitle=_sanitize_plain_text(raw_subtitle.strip()),
            template_name=_sanitize_plain_text(raw_template.strip()),
            brand_theme=brand_theme,
            kpi_cards=tuple(kpi_cards),
            sections=tuple(sections),
            tables=tuple(tables),
            variables=tuple(variables),
            asset_urls=tuple(checked_assets),
        )

    def compile(self, ast: ReportAST) -> CompiledReport:
        """Compile a ``ReportAST`` into deterministic canonical AST JSON, HTML, and plain lines."""
        var_map = dict(ast.variables)
        title = _interpolate_variables(ast.title, var_map)
        subtitle = _interpolate_variables(ast.subtitle, var_map)
        brand_name = _interpolate_variables(ast.brand_theme.brand_name, var_map)
        footer_text = _interpolate_variables(ast.brand_theme.footer_text, var_map)

        resolved_kpis = tuple(
            KpiCard(
                label=_interpolate_variables(card.label, var_map),
                value=_interpolate_variables(card.value, var_map),
                delta=_interpolate_variables(card.delta, var_map),
                unit=_interpolate_variables(card.unit, var_map),
            )
            for card in ast.kpi_cards
        )
        resolved_sections = tuple(
            ReportSection(
                heading=_interpolate_variables(sec.heading, var_map),
                body=_interpolate_variables(sec.body, var_map),
                bullets=tuple(_interpolate_variables(b, var_map) for b in sec.bullets),
                image_url=sec.image_url,
            )
            for sec in ast.sections
        )
        resolved_tables = tuple(
            TableSpec(
                caption=_interpolate_variables(tbl.caption, var_map),
                headers=tuple(_interpolate_variables(h, var_map) for h in tbl.headers),
                rows=tuple(tuple(_interpolate_variables(c, var_map) for c in row) for row in tbl.rows),
            )
            for tbl in ast.tables
        )

        resolved_ast = ReportAST(
            title=title,
            subtitle=subtitle,
            template_name=ast.template_name,
            brand_theme=BrandTheme(
                brand_name=brand_name,
                primary_color=ast.brand_theme.primary_color,
                accent_color=ast.brand_theme.accent_color,
                background_color=ast.brand_theme.background_color,
                text_color=ast.brand_theme.text_color,
                font_family=ast.brand_theme.font_family,
                logo_url=ast.brand_theme.logo_url,
                footer_text=footer_text,
            ),
            kpi_cards=resolved_kpis,
            sections=resolved_sections,
            tables=resolved_tables,
            variables=ast.variables,
            asset_urls=ast.asset_urls,
        )

        ast_json = json.dumps(
            resolved_ast.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        ast_sha256 = hashlib.sha256(ast_json.encode("utf-8")).hexdigest()

        html_parts: list[str] = [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            f"<title>{sanitize_html_text(title)}</title>",
            (
                "<style>"
                f"body{{font-family:'{sanitize_html_text(resolved_ast.brand_theme.font_family)}',sans-serif;"
                f"background:{resolved_ast.brand_theme.background_color};"
                f"color:{resolved_ast.brand_theme.text_color};margin:24px;}}"
                f"header{{border-bottom:3px solid {resolved_ast.brand_theme.primary_color};padding-bottom:12px;}}"
                f"h1,h2{{color:{resolved_ast.brand_theme.primary_color};}}"
                f".kpi-grid{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0;}}"
                f".kpi-card{{border:1px solid {resolved_ast.brand_theme.accent_color};padding:10px 14px;border-radius:6px;}}"
                "table{border-collapse:collapse;width:100%;margin:16px 0;}"
                "th,td{border:1px solid #CBD5E1;padding:6px 10px;text-align:left;}"
                "</style>"
            ),
            "</head>",
            "<body>",
            "<header>",
        ]
        if resolved_ast.brand_theme.logo_url is not None:
            html_parts.append(
                f'<img class="brand-logo" src="{sanitize_html_text(resolved_ast.brand_theme.logo_url)}" '
                f'alt="{sanitize_html_text(brand_name)}">'
            )
        html_parts.append(f'<div class="brand-name">{sanitize_html_text(brand_name)}</div>')
        html_parts.append(f"<h1>{sanitize_html_text(title)}</h1>")
        if subtitle:
            html_parts.append(f'<p class="subtitle">{sanitize_html_text(subtitle)}</p>')
        html_parts.append("</header>")

        if resolved_kpis:
            html_parts.append('<section class="kpi-grid">')
            for card in resolved_kpis:
                unit_html = f" {sanitize_html_text(card.unit)}" if card.unit else ""
                delta_html = f'<div class="kpi-delta">{sanitize_html_text(card.delta)}</div>' if card.delta else ""
                html_parts.append(
                    '<div class="kpi-card">'
                    f'<div class="kpi-label">{sanitize_html_text(card.label)}</div>'
                    f'<div class="kpi-value">{sanitize_html_text(card.value)}{unit_html}</div>'
                    f"{delta_html}"
                    "</div>"
                )
            html_parts.append("</section>")

        for sec in resolved_sections:
            html_parts.append('<section class="report-section">')
            html_parts.append(f"<h2>{sanitize_html_text(sec.heading)}</h2>")
            if sec.body:
                html_parts.append(f"<p>{sanitize_html_text(sec.body)}</p>")
            if sec.bullets:
                html_parts.append("<ul>")
                for bullet in sec.bullets:
                    html_parts.append(f"<li>{sanitize_html_text(bullet)}</li>")
                html_parts.append("</ul>")
            if sec.image_url is not None:
                html_parts.append(
                    f'<img class="section-image" src="{sanitize_html_text(sec.image_url)}" '
                    f'alt="{sanitize_html_text(sec.heading)}">'
                )
            html_parts.append("</section>")

        for tbl in resolved_tables:
            html_parts.append("<table>")
            html_parts.append(f"<caption>{sanitize_html_text(tbl.caption)}</caption>")
            html_parts.append("<thead><tr>")
            for header in tbl.headers:
                html_parts.append(f"<th>{sanitize_html_text(header)}</th>")
            html_parts.append("</tr></thead><tbody>")
            for row in tbl.rows:
                html_parts.append("<tr>")
                for cell in row:
                    html_parts.append(f"<td>{sanitize_html_text(cell)}</td>")
                html_parts.append("</tr>")
            html_parts.append("</tbody></table>")

        html_parts.append(f"<footer>{sanitize_html_text(footer_text)}</footer>")
        html_parts.append("</body></html>")

        compiled_html = "\n".join(html_parts)
        html_sha256 = hashlib.sha256(compiled_html.encode("utf-8")).hexdigest()

        plain_lines: list[str] = [
            f"{brand_name} | {resolved_ast.template_name}",
            title,
        ]
        if subtitle:
            plain_lines.append(subtitle)
        plain_lines.append("-" * 64)
        if resolved_kpis:
            plain_lines.append("KPI SUMMARY")
            for card in resolved_kpis:
                unit_suffix = f" {card.unit}" if card.unit else ""
                delta_suffix = f" ({card.delta})" if card.delta else ""
                plain_lines.append(f"  * {card.label}: {card.value}{unit_suffix}{delta_suffix}")
            plain_lines.append("")
        for sec in resolved_sections:
            plain_lines.append(sec.heading.upper())
            if sec.body:
                plain_lines.append(sec.body)
            for bullet in sec.bullets:
                plain_lines.append(f"  - {bullet}")
            plain_lines.append("")
        for tbl in resolved_tables:
            plain_lines.append(f"TABLE: {tbl.caption}")
            plain_lines.append(" | ".join(tbl.headers))
            for row in tbl.rows:
                plain_lines.append(" | ".join(row))
            plain_lines.append("")
        plain_lines.append(f"{footer_text} | AST:{ast_sha256[:16]}")

        return CompiledReport(
            ast_json=ast_json,
            ast_sha256=ast_sha256,
            html=compiled_html,
            html_sha256=html_sha256,
            title=title,
            template_name=resolved_ast.template_name,
            plain_lines=tuple(plain_lines),
        )


# ---------------------------------------------------------------------------
# Deterministic Pure-Python PDF/A-1b Fallback Renderer
# ---------------------------------------------------------------------------


def _pdf_escape_literal(text: str) -> bytes:
    """Escape text for a PDF literal string using WinAnsi-safe ASCII characters."""
    safe_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\\", "(", ")"):
            safe_chars.append("\\" + ch)
        elif 32 <= code <= 126:
            safe_chars.append(ch)
        else:
            safe_chars.append("?")
    return "".join(safe_chars).encode("ascii")


def _wrap_pdf_lines(lines: Sequence[str], max_chars: int = 86) -> list[str]:
    """Deterministically wrap report lines to fit A4 page width."""
    wrapped: list[str] = []
    for raw_line in lines:
        for sub_line in raw_line.splitlines() or [""]:
            if len(sub_line) <= max_chars:
                wrapped.append(sub_line)
                continue
            remaining = sub_line
            while len(remaining) > max_chars:
                split_at = remaining.rfind(" ", 0, max_chars + 1)
                if split_at <= 0:
                    split_at = max_chars
                wrapped.append(remaining[:split_at].rstrip())
                remaining = remaining[split_at:].lstrip()
            if remaining:
                wrapped.append(remaining)
    return wrapped or ["(empty report)"]


class DeterministicPdfARenderer:
    """Pure-Python, zero-dependency, byte-for-byte deterministic PDF/A-1b renderer.

    Produces a valid ``%PDF-1.4`` binary with PDF/A-1b XMP metadata, fixed
    creation/modification timestamps, ``/Catalog``, ``/Pages``, ``/Page``,
    ``/Font /Helvetica``, escaped text streams, valid ``xref`` table,
    deterministic ``/ID``, and ``%%EOF`` trailer.
    """

    LINES_PER_PAGE = 46

    def render(self, compiled: CompiledReport) -> bytes:
        """Render a ``CompiledReport`` into deterministic PDF/A-1b bytes."""
        wrapped_lines = _wrap_pdf_lines(compiled.plain_lines)
        pages_lines: list[list[str]] = [
            wrapped_lines[i : i + self.LINES_PER_PAGE]
            for i in range(0, len(wrapped_lines), self.LINES_PER_PAGE)
        ]

        # Object IDs:
        # 1: /Catalog
        # 2: /Pages
        # 3: /Font (/Helvetica)
        # 4: /Metadata (XMP PDF/A-1b)
        # 5: /Info (fixed timestamp)
        # 6, 7, ...: pairs of (/Page, content stream)
        page_obj_ids: list[int] = []
        dynamic_objects: list[bytes] = []
        next_obj_id = 6

        for page_index, page_lines in enumerate(pages_lines, start=1):
            page_id = next_obj_id
            content_id = next_obj_id + 1
            next_obj_id += 2
            page_obj_ids.append(page_id)

            stream_cmds: list[bytes] = [
                b"BT",
                b"/F1 10 Tf",
                b"14 TL",
                b"48 790 Td",
            ]
            for idx, line in enumerate(page_lines):
                escaped = _pdf_escape_literal(line)
                if idx == 0:
                    stream_cmds.append(b"(" + escaped + b") Tj")
                else:
                    stream_cmds.append(b"T* (" + escaped + b") Tj")
            footer_line = _pdf_escape_literal(
                f"Page {page_index} of {len(pages_lines)} | {PDF_STANDARD} | {compiled.ast_sha256[:12]}"
            )
            stream_cmds.append(b"0 -20 Td (" + footer_line + b") Tj")
            stream_cmds.append(b"ET")
            stream_bytes = b"\n".join(stream_cmds) + b"\n"

            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            dynamic_objects.append(page_dict)
            dynamic_objects.append(content_obj)

        kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        xmp_xml = (
            '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/">\n'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
            '<rdf:Description rdf:about="" '
            'xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" '
            'xmlns:xmp="http://ns.adobe.com/xap/1.0/">\n'
            "<pdfaid:part>1</pdfaid:part>\n"
            "<pdfaid:conformance>B</pdfaid:conformance>\n"
            f"<xmp:CreateDate>{FIXED_XMP_TIMESTAMP}</xmp:CreateDate>\n"
            f"<xmp:ModifyDate>{FIXED_XMP_TIMESTAMP}</xmp:ModifyDate>\n"
            "</rdf:Description>\n"
            "</rdf:RDF>\n"
            "</x:xmpmeta>\n"
            '<?xpacket end="w"?>\n'
        ).encode("utf-8")

        objects: list[bytes] = [
            # 1: Catalog
            b"<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>",
            # 2: Pages
            f"<< /Type /Pages /Kids [{kids_ref}] /Count {len(page_obj_ids)} >>".encode("ascii"),
            # 3: Font
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            # 4: XMP Metadata
            (
                f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_xml)} >>\nstream\n".encode("ascii")
                + xmp_xml
                + b"endstream"
            ),
            # 5: Info dictionary with fixed timestamp
            (
                b"<< /Title ("
                + _pdf_escape_literal(compiled.title)
                + b") /Producer (SuperVideoDownloader R01 Deterministic PDF/A-1b Renderer)"
                + f" /CreationDate ({FIXED_PDF_CREATION_DATE}) /ModDate ({FIXED_PDF_CREATION_DATE}) >>".encode(
                    "ascii"
                )
            ),
            *dynamic_objects,
        ]

        buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = []
        for obj_num, obj_body in enumerate(objects, start=1):
            offsets.append(len(buf))
            buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            buf.extend(obj_body)
            buf.extend(b"\nendobj\n")

        xref_offset = len(buf)
        total_entries = len(offsets) + 1
        buf.extend(f"xref\n0 {total_entries}\n".encode("ascii"))
        buf.extend(b"0000000000 65535 f \n")
        for off in offsets:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        doc_id_hex = compiled.ast_sha256[:32]
        buf.extend(
            (
                f"trailer\n<< /Size {total_entries} /Root 1 0 R /Info 5 0 R "
                f"/ID [<{doc_id_hex}> <{doc_id_hex}>] >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(buf)


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Authenticated caller identity extracted from request headers."""

    subject: str
    tenant_id: str
    roles: frozenset[str]
    zed_token: str | None = None


PolicyEvaluator = Callable[[AuthPrincipal, str], bool]


def _default_policy_evaluator(principal: AuthPrincipal, permission: str) -> bool:
    if not principal.tenant_id or not principal.subject:
        return False
    for role in principal.roles:
        allowed = _ROLE_PERMISSIONS.get(role.lower())
        if allowed is not None and permission in allowed:
            return True
    return False


class RbacAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        read_cache_ttl_seconds: float = 60.0,
        enable_read_cache: bool = True,
        fail_closed_writes: bool = True,
        policy_evaluator: PolicyEvaluator | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._read_cache_ttl = read_cache_ttl_seconds
        self._enable_read_cache = enable_read_cache
        self._fail_closed_writes = fail_closed_writes
        self._policy_evaluator = policy_evaluator or _default_policy_evaluator
        self._clock = monotonic_clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}

    def authorize_read(self, principal: AuthPrincipal) -> None:
        """Authorize ``export:read``, using the 60s ZedToken cache when available."""
        if not principal.tenant_id:
            raise AuthorizationError("Missing tenant_id for read authorization")

        now = self._clock()
        cache_key: tuple[str, str, str, str] | None = None
        if self._enable_read_cache and principal.zed_token:
            cache_key = (principal.tenant_id, principal.subject, "export:read", principal.zed_token)
            cached = self._read_cache.get(cache_key)
            if cached is not None:
                allowed, expires_at = cached
                if now < expires_at:
                    if not allowed:
                        raise AuthorizationError("Read permission denied (cached ZedToken)")
                    return
                del self._read_cache[cache_key]

        try:
            allowed = bool(self._policy_evaluator(principal, "export:read"))
        except Exception as exc:
            raise AuthorizationError(
                "Authorization policy evaluation failed (fail-closed)",
                details={"reason": str(exc)},
            ) from exc

        if cache_key is not None:
            self._read_cache[cache_key] = (allowed, now + self._read_cache_ttl)

        if not allowed:
            raise AuthorizationError("Principal lacks export:read permission")

    def authorize_write(self, principal: AuthPrincipal) -> None:
        """Authorize ``export:write`` strictly fail-closed with zero cache reuse."""
        if not principal.tenant_id:
            raise AuthorizationError("Missing tenant_id for write authorization")

        try:
            allowed = bool(self._policy_evaluator(principal, "export:write"))
        except Exception as exc:
            if self._fail_closed_writes:
                raise AuthorizationError(
                    "Write authorization failed closed due to policy error",
                    details={"reason": str(exc)},
                ) from exc
            raise

        if not allowed:
            raise AuthorizationError("Principal lacks export:write permission")

    @property
    def cached_read_entries(self) -> int:
        return len(self._read_cache)


# ---------------------------------------------------------------------------
# Circuit Breaker (5 fails / 30s) & Upstream R01 Client [SES-2]
# ---------------------------------------------------------------------------


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Deterministic circuit breaker (5 consecutive failures / 30s open window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = monotonic_clock
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        return self.state in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()


class R01UpstreamClient:
    """Async HTTP client for upstream R01 Chromium/LibreOffice renderer.

    Enforces SSRF validation on the upstream endpoint, circuit breaking
    (5 failures / 30s), and 3 jittered retries on HTTP 429/5xx or network faults.
    """

    def __init__(
        self,
        *,
        renderer_url: str | None,
        circuit_breaker: CircuitBreaker,
        timeout_seconds: float = 0.75,
        max_retries: int = 3,
        retry_base_delay_seconds: float = 0.02,
        retry_max_jitter_seconds: float = 0.015,
        strict_ssrf_guard: bool = True,
        allow_http_hosts: frozenset[str] = frozenset(),
        session: aiohttp.ClientSession | None = None,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._renderer_url = renderer_url
        self._circuit_breaker = circuit_breaker
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._retry_max_jitter = retry_max_jitter_seconds
        self._strict_ssrf_guard = strict_ssrf_guard
        self._allow_http_hosts = allow_http_hosts
        self._session = session
        self._owns_session = session is None
        self._jitter_fn = jitter_fn

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
            self._session = aiohttp.ClientSession(timeout=timeout)
            self._owns_session = True
        return self._session

    async def aclose(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def render_pdf(
        self,
        *,
        compiled: CompiledReport,
        tenant_id: str,
        correlation_id: str,
    ) -> bytes:
        """Send compiled HTML/AST to upstream R01 renderer and return PDF bytes."""
        if not self._renderer_url:
            raise UpstreamProviderError(
                "Upstream R01 renderer URL is not configured",
                details={"reason": "renderer_url_unconfigured"},
            )

        validated_url = (
            validate_outbound_url(self._renderer_url, allow_http_hosts=self._allow_http_hosts)
            if self._strict_ssrf_guard
            else self._renderer_url
        )

        if not self._circuit_breaker.allow_request():
            raise UpstreamProviderError(
                "Upstream R01 renderer circuit breaker is OPEN",
                details={
                    "circuit_state": str(self._circuit_breaker.state),
                    "failure_count": self._circuit_breaker.failure_count,
                },
            )

        session = await self._get_session()
        request_body = {
            "contract": CONTRACT_ID,
            "pdf_standard": PDF_STANDARD,
            "ast_sha256": compiled.ast_sha256,
            "html_sha256": compiled.html_sha256,
            "html": compiled.html,
        }
        headers = {
            "Content-Type": "application/json",
            "X-Tenant-Id": tenant_id,
            "X-Correlation-Id": correlation_id,
        }

        last_error_details: dict[str, Any] = {}
        total_attempts = 1 + self._max_retries

        for attempt in range(total_attempts):
            try:
                async with session.post(validated_url, json=request_body, headers=headers) as resp:
                    if resp.status == 200:
                        pdf_bytes = await resp.read()
                        if pdf_bytes.startswith(b"%PDF-"):
                            self._circuit_breaker.record_success()
                            return pdf_bytes
                        last_error_details = {
                            "status": resp.status,
                            "reason": "invalid_pdf_signature",
                            "attempts": attempt + 1,
                        }
                    elif resp.status == 429 or 500 <= resp.status <= 599:
                        last_error_details = {
                            "status": resp.status,
                            "reason": "upstream_transient_http_error",
                            "attempts": attempt + 1,
                        }
                    else:
                        self._circuit_breaker.record_failure()
                        raise UpstreamProviderError(
                            f"Upstream R01 renderer returned non-retryable HTTP {resp.status}",
                            details={"status": resp.status, "attempts": attempt + 1},
                        )
            except (aiohttp.ClientError, TimeoutError) as exc:
                last_error_details = {
                    "reason": type(exc).__name__,
                    "message": str(exc),
                    "attempts": attempt + 1,
                }

            self._circuit_breaker.record_failure()
            if not self._circuit_breaker.allow_request():
                last_error_details["circuit_state"] = str(self._circuit_breaker.state)
                break

            if attempt < self._max_retries:
                backoff = self._retry_base_delay * (2**attempt)
                jitter = self._jitter_fn(0.0, self._retry_max_jitter)
                await asyncio.sleep(max(0.0, backoff + jitter))

        raise UpstreamProviderError(
            "Upstream R01 renderer unavailable after retries",
            details=last_error_details,
        )


# ---------------------------------------------------------------------------
# Non-Blocking OTel Span Emitter (1000-event Ring Buffer) [SES-3]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Lightweight OpenTelemetry-compatible span stored in memory."""

    trace_id: str
    span_id: str
    name: str
    start_time_utc: str
    duration_ms: float
    status: str
    attributes: tuple[tuple[str, str], ...]


class OtelSpanEmitter:
    """Non-blocking OTel span emitter backed by a bounded ring buffer."""

    def __init__(self, *, capacity: int = 1000, enabled: bool = True) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._enabled = enabled
        self._buffer: deque[OtelSpan] = deque(maxlen=capacity)

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def count(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        *,
        name: str,
        duration_ms: float,
        status: str = "OK",
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OtelSpan | None:
        if not self._enabled:
            return None
        attrs = tuple(
            (str(k), str(v))
            for k, v in sorted((attributes or {}).items(), key=lambda item: str(item[0]))
        )
        span = OtelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_utc=datetime.now(UTC).isoformat(),
            duration_ms=round(float(duration_ms), 3),
            status=status,
            attributes=attrs,
        )
        self._buffer.append(span)
        return span

    def snapshot(self) -> tuple[OtelSpan, ...]:
        return tuple(self._buffer)


# ---------------------------------------------------------------------------
# SQLite Repository (supervideodownloader_document_export_jobs_f24)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExportJobRecord:
    """Persisted row in ``supervideodownloader_document_export_jobs_f24``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def parsed_payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json)


def compute_audit_checksum(
    *,
    job_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    """Compute a deterministic SHA-256 audit checksum for a persisted export job."""
    canonical = json.dumps(
        {
            "id": job_id,
            "idempotency_key": idempotency_key,
            "payload_json": payload_json,
            "status": status,
            "tenant_id": tenant_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_record_audit_checksum(record: ExportJobRecord) -> bool:
    """Verify a job record's audit checksum using ``app.checksum`` helpers."""
    computed = compute_audit_checksum(
        job_id=record.id,
        tenant_id=record.tenant_id,
        idempotency_key=record.idempotency_key,
        status=record.status,
        payload_json=record.payload_json,
    )
    expected = parseChecksum(record.audit_checksum)
    return matchChecksum({"sha256": computed}, expected) == "sha256"


class SQLiteExportJobRepository:
    """SQLite persistence layer for ``supervideodownloader_document_export_jobs_f24``."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLiteExportJobRepository connection is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(tenant_id, idempotency_key)
            )
            """
        )
        conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_{TABLE_NAME}_tenant_id
            ON {TABLE_NAME} (tenant_id, id)
            """
        )
        conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> SQLiteExportJobRepository:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ExportJobRecord:
        return ExportJobRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
    ) -> ExportJobRecord | None:
        conn = self._require_conn()
        row = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_job(
        self,
        *,
        job_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
    ) -> ExportJobRecord:
        conn = self._require_conn()
        now_iso = datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        audit_checksum = compute_audit_checksum(
            job_id=job_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
        )
        conn.execute(
            f"""
            INSERT INTO {TABLE_NAME} (
                id, tenant_id, idempotency_key, status,
                payload_json, audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                audit_checksum,
                now_iso,
                now_iso,
            ),
        )
        conn.commit()
        return ExportJobRecord(
            id=job_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )

    def get_by_id(self, *, job_id: str, tenant_id: str) -> ExportJobRecord | None:
        """Fetch a job strictly scoped to ``tenant_id`` (prevents cross-tenant IDOR)."""
        conn = self._require_conn()
        row = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
            (job_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(self, *, tenant_id: str, limit: int = 50) -> list[ExportJobRecord]:
        conn = self._require_conn()
        rows = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit),
        ).fetchall()
        return [self._row_to_record(row) for row in rows]


# ---------------------------------------------------------------------------
# CloudEvent Builder & Stdlib JSON Schema Validator
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    record: ExportJobRecord,
    correlation_id: str,
    error_envelope: ErrorEnvelope | None = None,
) -> dict[str, Any]:
    """Construct an OWN-01 CloudEvent v1 payload for a completed export job."""
    payload = record.parsed_payload()
    data: dict[str, Any] = {
        "job_id": record.id,
        "tenant_id": record.tenant_id,
        "idempotency_key": record.idempotency_key,
        "status": record.status,
        "template_name": str(payload["template_name"]),
        "pdf_standard": PDF_STANDARD,
        "ast_sha256": str(payload["ast_sha256"]),
        "html_sha256": str(payload["html_sha256"]),
        "pdf_sha256": str(payload["pdf_sha256"]),
        "pdf_size_bytes": int(payload["pdf_size_bytes"]),
        "render_duration_ms": float(payload["render_duration_ms"]),
        "degraded_fallback_used": bool(payload["degraded_fallback_used"]),
        "renderer_mode": str(payload["renderer_mode"]),
        "audit_checksum": record.audit_checksum,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
    }
    if error_envelope is not None:
        data["error"] = error_envelope.to_dict()

    return {
        "specversion": "1.0",
        "id": f"evt-{record.id}",
        "source": ENDPOINT_PATH,
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "time": record.updated_at,
        "subject": record.id,
        "tenantid": record.tenant_id,
        "correlationid": correlation_id,
        "contract": CONTRACT_ID,
        "owner": OWNER_ID,
        "data": data,
    }


def _resolve_json_ref(root_schema: Mapping[str, Any], ref: str) -> Mapping[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported $ref: {ref}")
    target: Any = root_schema
    for part in ref[2:].split("/"):
        target = target[part]
    return target


def _check_json_type(value: Any, expected_type: str | list[str]) -> bool:
    if isinstance(expected_type, list):
        return any(_check_json_type(value, t) for t in expected_type)
    if expected_type == "object":
        return isinstance(value, Mapping)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "null":
        return value is None
    return False


def validate_cloudevent_against_schema(
    instance: Any,
    schema: Mapping[str, Any],
    *,
    root_schema: Mapping[str, Any] | None = None,
    path: str = "$",
) -> list[str]:
    """Validate a JSON object against the OWN-01 JSON Schema using pure stdlib."""
    root = root_schema if root_schema is not None else schema
    errors: list[str] = []

    if "$ref" in schema:
        resolved = _resolve_json_ref(root, str(schema["$ref"]))
        return validate_cloudevent_against_schema(instance, resolved, root_schema=root, path=path)

    if "type" in schema and not _check_json_type(instance, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(instance).__name__}")
        return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > int(schema["maxLength"]):
            errors.append(f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.match(str(schema["pattern"]), instance):
            errors.append(f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")

    if isinstance(instance, Mapping):
        for req_key in schema.get("required", ()):
            if req_key not in instance:
                errors.append(f"{path}: missing required key '{req_key}'")
        props = schema.get("properties", {})
        additional_allowed = schema.get("additionalProperties", True)
        for key, val in instance.items():
            if key in props:
                errors.extend(
                    validate_cloudevent_against_schema(
                        val, props[key], root_schema=root, path=f"{path}.{key}"
                    )
                )
            elif additional_allowed is False:
                errors.append(f"{path}: unexpected additional property '{key}'")
            elif isinstance(additional_allowed, Mapping):
                errors.extend(
                    validate_cloudevent_against_schema(
                        val, additional_allowed, root_schema=root, path=f"{path}.{key}"
                    )
                )

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < int(schema["minItems"]):
            errors.append(f"{path}: list length {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(instance):
                errors.extend(
                    validate_cloudevent_against_schema(
                        item, schema["items"], root_schema=root, path=f"{path}[{idx}]"
                    )
                )

    return errors


# ---------------------------------------------------------------------------
# Core Service Orchestrator
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Result of executing an export job (new or idempotent replay)."""

    record: ExportJobRecord
    http_status: int
    replayed: bool
    pdf_bytes: bytes
    html: str
    cloudevent: dict[str, Any]
    degraded_fallback_used: bool
    error_envelope: ErrorEnvelope | None = None


class DeterministicPdfExportService:
    """Explicitly dependency-injected orchestrator for R13-F24 PDF export jobs."""

    def __init__(
        self,
        *,
        config: DeterministicPdfExportConfig | None = None,
        repository: SQLiteExportJobRepository | None = None,
        serializer: TemplateReportSerializer | None = None,
        fallback_renderer: DeterministicPdfARenderer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        upstream_client: R01UpstreamClient | None = None,
        authorizer: RbacAuthorizer | None = None,
        otel_emitter: OtelSpanEmitter | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or DeterministicPdfExportConfig()
        flags = self._config.feature_flags
        self._repository = repository or SQLiteExportJobRepository(":memory:")
        self._serializer = serializer or TemplateReportSerializer(
            strict_ssrf_guard=flags.enable_strict_ssrf_guard,
            allow_http_hosts=self._config.allow_http_hosts,
        )
        self._fallback_renderer = fallback_renderer or DeterministicPdfARenderer()
        self._circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=self._config.circuit_failure_threshold,
            recovery_timeout_seconds=self._config.circuit_recovery_seconds,
            monotonic_clock=monotonic_clock,
        )
        self._upstream_client = upstream_client or R01UpstreamClient(
            renderer_url=self._config.r01_renderer_url,
            circuit_breaker=self._circuit_breaker,
            timeout_seconds=self._config.upstream_timeout_seconds,
            max_retries=self._config.max_retries,
            retry_base_delay_seconds=self._config.retry_base_delay_seconds,
            retry_max_jitter_seconds=self._config.retry_max_jitter_seconds,
            strict_ssrf_guard=flags.enable_strict_ssrf_guard,
            allow_http_hosts=self._config.allow_http_hosts,
        )
        self._authorizer = authorizer or RbacAuthorizer(
            read_cache_ttl_seconds=self._config.zedtoken_cache_ttl_seconds,
            enable_read_cache=flags.enable_zedtoken_read_cache,
            fail_closed_writes=flags.fail_closed_writes,
            monotonic_clock=monotonic_clock,
        )
        self._otel = otel_emitter or OtelSpanEmitter(
            capacity=self._config.otel_ring_buffer_size,
            enabled=flags.enable_otel_telemetry,
        )
        self._clock = monotonic_clock
        self._pdf_store: dict[tuple[str, str], bytes] = {}
        self._html_store: dict[tuple[str, str], str] = {}

    @property
    def config(self) -> DeterministicPdfExportConfig:
        return self._config

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def otel_emitter(self) -> OtelSpanEmitter:
        return self._otel

    @property
    def authorizer(self) -> RbacAuthorizer:
        return self._authorizer

    @property
    def repository(self) -> SQLiteExportJobRepository:
        return self._repository

    async def aclose(self) -> None:
        await self._upstream_client.aclose()
        self._repository.close()

    async def create_export_job(
        self,
        *,
        principal: AuthPrincipal,
        idempotency_key: str,
        payload: Mapping[str, Any],
        correlation_id: str | None = None,
    ) -> ExportResult:
        """Authorize, compile AST/HTML, deduplicate, render PDF/A-1b, and persist job."""
        start_time = self._clock()
        corr_id = correlation_id or uuid.uuid4().hex
        span_status = "OK"

        try:
            self._authorizer.authorize_write(principal)

            if not isinstance(idempotency_key, str) or not idempotency_key.strip():
                raise ValidationError("Idempotency-Key header is required and must be non-empty")
            norm_key = idempotency_key.strip()

            ast = self._serializer.parse_ast(payload)
            compiled = self._serializer.compile(ast)

            existing = self._repository.get_by_idempotency_key(
                tenant_id=principal.tenant_id,
                idempotency_key=norm_key,
            )
            if existing is not None:
                existing_payload = existing.parsed_payload()
                if existing_payload.get("ast_sha256") != compiled.ast_sha256:
                    raise IdempotencyConflictError(principal.tenant_id, norm_key)

                pdf_bytes = self._pdf_store.get((principal.tenant_id, existing.id))
                if pdf_bytes is None:
                    pdf_bytes = self._fallback_renderer.render(compiled)
                    self._pdf_store[(principal.tenant_id, existing.id)] = pdf_bytes
                html_out = self._html_store.get((principal.tenant_id, existing.id), compiled.html)
                raw_err = existing_payload.get("error")
                err_env = (
                    ErrorEnvelope(
                        code=str(raw_err["code"]),
                        retryable=bool(raw_err["retryable"]),
                        degraded_fallback_used=bool(raw_err["degraded_fallback_used"]),
                        correlation_id=str(raw_err["correlation_id"]),
                        details=dict(raw_err["details"]),
                    )
                    if isinstance(raw_err, Mapping)
                    else None
                )
                event = build_cloudevent(
                    record=existing,
                    correlation_id=corr_id,
                    error_envelope=err_env,
                )
                return ExportResult(
                    record=existing,
                    http_status=200,
                    replayed=True,
                    pdf_bytes=pdf_bytes,
                    html=html_out,
                    cloudevent=event,
                    degraded_fallback_used=bool(existing_payload.get("degraded_fallback_used", False)),
                    error_envelope=err_env,
                )

            degraded_fallback_used = False
            renderer_mode = "r01_upstream"
            error_envelope: ErrorEnvelope | None = None
            pdf_bytes: bytes

            flags = self._config.feature_flags
            if flags.enable_upstream_r01_renderer and self._config.r01_renderer_url:
                try:
                    pdf_bytes = await self._upstream_client.render_pdf(
                        compiled=compiled,
                        tenant_id=principal.tenant_id,
                        correlation_id=corr_id,
                    )
                except UpstreamProviderError as exc:
                    if not flags.enable_local_pdfa_fallback:
                        span_status = "ERROR"
                        raise
                    degraded_fallback_used = True
                    renderer_mode = "local_deterministic_pdfa1b"
                    pdf_bytes = self._fallback_renderer.render(compiled)
                    error_envelope = exc.to_envelope(
                        correlation_id=corr_id,
                        degraded_fallback_used=True,
                    )
            else:
                if not flags.enable_local_pdfa_fallback:
                    span_status = "ERROR"
                    raise UpstreamProviderError(
                        "Upstream R01 renderer disabled and local fallback disabled",
                        details={"reason": "no_renderer_enabled"},
                    )
                renderer_mode = "local_deterministic_pdfa1b"
                pdf_bytes = self._fallback_renderer.render(compiled)

            duration_ms = round((self._clock() - start_time) * 1000.0, 3)
            pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
            job_id = f"exp-{uuid.uuid4().hex[:16]}"
            status = "COMPLETED_DEGRADED" if degraded_fallback_used else "COMPLETED"

            stored_payload: dict[str, Any] = {
                "ast_sha256": compiled.ast_sha256,
                "correlation_id": corr_id,
                "degraded_fallback_used": degraded_fallback_used,
                "html_sha256": compiled.html_sha256,
                "pdf_sha256": pdf_sha256,
                "pdf_size_bytes": len(pdf_bytes),
                "pdf_standard": PDF_STANDARD,
                "render_duration_ms": duration_ms,
                "renderer_mode": renderer_mode,
                "template_name": compiled.template_name,
                "title": compiled.title,
            }
            if error_envelope is not None:
                stored_payload["error"] = error_envelope.to_dict()

            record = self._repository.insert_job(
                job_id=job_id,
                tenant_id=principal.tenant_id,
                idempotency_key=norm_key,
                status=status,
                payload=stored_payload,
            )
            self._pdf_store[(principal.tenant_id, job_id)] = pdf_bytes
            self._html_store[(principal.tenant_id, job_id)] = compiled.html

            event = build_cloudevent(
                record=record,
                correlation_id=corr_id,
                error_envelope=error_envelope,
            )
            return ExportResult(
                record=record,
                http_status=201,
                replayed=False,
                pdf_bytes=pdf_bytes,
                html=compiled.html,
                cloudevent=event,
                degraded_fallback_used=degraded_fallback_used,
                error_envelope=error_envelope,
            )
        except Exception:
            span_status = "ERROR"
            raise
        finally:
            total_ms = (self._clock() - start_time) * 1000.0
            self._otel.emit(
                name="r01.pdf_export.create_job",
                duration_ms=total_ms,
                status=span_status,
                trace_id=corr_id,
                attributes={
                    "contract": CONTRACT_ID,
                    "feature_id": FEATURE_ID,
                    "owner": OWNER_ID,
                    "tenant_id": principal.tenant_id,
                },
            )

    def get_job(
        self,
        *,
        principal: AuthPrincipal,
        job_id: str,
        correlation_id: str | None = None,
    ) -> ExportJobRecord:
        """Fetch an export job scoped to the caller's tenant (404 on cross-tenant IDOR)."""
        start_time = self._clock()
        corr_id = correlation_id or uuid.uuid4().hex
        span_status = "OK"
        try:
            self._authorizer.authorize_read(principal)
            record = self._repository.get_by_id(job_id=job_id, tenant_id=principal.tenant_id)
            if record is None:
                span_status = "NOT_FOUND"
                raise JobNotFoundError(job_id)
            return record
        except Exception:
            if span_status == "OK":
                span_status = "ERROR"
            raise
        finally:
            self._otel.emit(
                name="r01.pdf_export.get_job",
                duration_ms=(self._clock() - start_time) * 1000.0,
                status=span_status,
                trace_id=corr_id,
                attributes={
                    "feature_id": FEATURE_ID,
                    "job_id": job_id,
                    "tenant_id": principal.tenant_id,
                },
            )

    def get_job_pdf(
        self,
        *,
        principal: AuthPrincipal,
        job_id: str,
        correlation_id: str | None = None,
    ) -> tuple[ExportJobRecord, bytes]:
        """Fetch the rendered PDF bytes for a tenant-scoped export job."""
        record = self.get_job(principal=principal, job_id=job_id, correlation_id=correlation_id)
        pdf_bytes = self._pdf_store.get((principal.tenant_id, record.id))
        if pdf_bytes is None:
            raise JobNotFoundError(job_id)
        return record, pdf_bytes


# ---------------------------------------------------------------------------
# aiohttp Web Application & SSE Progress Streaming
# ---------------------------------------------------------------------------

SERVICE_APP_KEY: web.AppKey[DeterministicPdfExportService] = web.AppKey(
    "r01_deterministic_pdf_export_service",
    DeterministicPdfExportService,
)


def _extract_principal(request: web.Request) -> AuthPrincipal:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "anonymous").strip() or "anonymous"
    raw_roles = request.headers.get("X-Roles", "").strip()
    roles = frozenset(r.strip().lower() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token")
    return AuthPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token.strip() if zed_token else None,
    )


def _error_response(exc: ExportAdapterError, correlation_id: str) -> web.Response:
    envelope = exc.to_envelope(correlation_id=correlation_id, degraded_fallback_used=False)
    return web.json_response(
        {"error": envelope.to_dict()},
        status=exc.status,
        headers={"X-Correlation-Id": correlation_id},
    )


async def _handle_create_export(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    principal = _extract_principal(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()

    try:
        try:
            body = await request.json()
        except Exception as exc:
            raise ValidationError("Request body must be valid JSON") from exc

        result = await service.create_export_job(
            principal=principal,
            idempotency_key=idempotency_key,
            payload=body,
            correlation_id=correlation_id,
        )
    except ExportAdapterError as exc:
        return _error_response(exc, correlation_id)

    payload = result.record.parsed_payload()
    response_body: dict[str, Any] = {
        "job": {
            "id": result.record.id,
            "tenant_id": result.record.tenant_id,
            "idempotency_key": result.record.idempotency_key,
            "status": result.record.status,
            "audit_checksum": result.record.audit_checksum,
            "created_at": result.record.created_at,
            "updated_at": result.record.updated_at,
            **payload,
        },
        "replayed": result.replayed,
        "degraded_fallback_used": result.degraded_fallback_used,
        "html": result.html,
        "pdf_base64": base64.b64encode(result.pdf_bytes).decode("ascii"),
        "cloudevent": result.cloudevent,
    }
    if result.error_envelope is not None:
        response_body["error"] = result.error_envelope.to_dict()

    return web.json_response(
        response_body,
        status=result.http_status,
        headers={
            "X-Correlation-Id": correlation_id,
            "X-PDF-SHA256": str(payload["pdf_sha256"]),
            "X-PDF-Standard": PDF_STANDARD,
        },
    )


async def _handle_get_job(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    principal = _extract_principal(request)
    job_id = request.match_info["job_id"]

    try:
        record = service.get_job(
            principal=principal,
            job_id=job_id,
            correlation_id=correlation_id,
        )
    except ExportAdapterError as exc:
        return _error_response(exc, correlation_id)

    payload = record.parsed_payload()
    return web.json_response(
        {
            "job": {
                "id": record.id,
                "tenant_id": record.tenant_id,
                "idempotency_key": record.idempotency_key,
                "status": record.status,
                "audit_checksum": record.audit_checksum,
                "audit_verified": verify_record_audit_checksum(record),
                "created_at": record.created_at,
                "updated_at": record.updated_at,
                **payload,
            }
        },
        status=200,
        headers={"X-Correlation-Id": correlation_id},
    )


async def _handle_get_job_pdf(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    principal = _extract_principal(request)
    job_id = request.match_info["job_id"]

    try:
        record, pdf_bytes = service.get_job_pdf(
            principal=principal,
            job_id=job_id,
            correlation_id=correlation_id,
        )
    except ExportAdapterError as exc:
        return _error_response(exc, correlation_id)

    payload = record.parsed_payload()
    return web.Response(
        body=pdf_bytes,
        status=200,
        content_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{record.id}.pdf"',
            "X-Correlation-Id": correlation_id,
            "X-PDF-SHA256": str(payload["pdf_sha256"]),
            "X-PDF-Standard": PDF_STANDARD,
        },
    )


async def _handle_stream_progress(request: web.Request) -> web.StreamResponse:
    service = request.app[SERVICE_APP_KEY]
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    principal = _extract_principal(request)
    job_id = request.match_info["job_id"]

    if not service.config.feature_flags.enable_sse_progress_stream:
        return _error_response(
            ExportAdapterError("SSE progress streaming is disabled", code="FEATURE_DISABLED", status=503),
            correlation_id,
        )

    try:
        record = service.get_job(
            principal=principal,
            job_id=job_id,
            correlation_id=correlation_id,
        )
    except ExportAdapterError as exc:
        return _error_response(exc, correlation_id)

    payload = record.parsed_payload()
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

    stages = [
        (
            "1",
            "progress",
            {
                "job_id": record.id,
                "stage": "queued",
                "percent": 10,
                "tenant_id": record.tenant_id,
            },
        ),
        (
            "2",
            "progress",
            {
                "job_id": record.id,
                "stage": "ast_compiled",
                "percent": 45,
                "ast_sha256": payload["ast_sha256"],
                "html_sha256": payload["html_sha256"],
            },
        ),
        (
            "3",
            "progress",
            {
                "job_id": record.id,
                "stage": "pdf_rendered",
                "percent": 85,
                "renderer_mode": payload["renderer_mode"],
                "degraded_fallback_used": payload["degraded_fallback_used"],
            },
        ),
        (
            "4",
            "complete",
            {
                "job_id": record.id,
                "stage": "completed",
                "status": record.status,
                "percent": 100,
                "pdf_sha256": payload["pdf_sha256"],
                "pdf_standard": PDF_STANDARD,
                "audit_checksum": record.audit_checksum,
            },
        ),
    ]

    for event_id, event_name, data in stages:
        frame = f"id: {event_id}\nevent: {event_name}\ndata: {json.dumps(data, sort_keys=True)}\n\n"
        await response.write(frame.encode("utf-8"))

    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    service = request.app[SERVICE_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "contract": CONTRACT_ID,
            "owner": OWNER_ID,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "circuit_state": str(service.circuit_breaker.state),
            "circuit_failure_count": service.circuit_breaker.failure_count,
            "otel_buffered_spans": service.otel_emitter.count,
            "otel_capacity": service.otel_emitter.capacity,
            "feature_flags": service.config.feature_flags.as_dict(),
        },
        status=200,
    )


async def _on_app_cleanup(app: web.Application) -> None:
    service = app.get(SERVICE_APP_KEY)
    if service is not None:
        await service.aclose()


def create_app(
    *,
    service: DeterministicPdfExportService | None = None,
    config: DeterministicPdfExportConfig | None = None,
) -> web.Application:
    """Create the aiohttp ``web.Application`` for R13-F24 PDF & branded report export."""
    app = web.Application()
    export_service = service or DeterministicPdfExportService(config=config)
    app[SERVICE_APP_KEY] = export_service
    app.on_cleanup.append(_on_app_cleanup)

    app.router.add_post(ENDPOINT_PATH, _handle_create_export)
    app.router.add_get(f"{ENDPOINT_PATH}/health", _handle_health)
    app.router.add_get(f"{ENDPOINT_PATH}/{{job_id}}", _handle_get_job)
    app.router.add_get(f"{ENDPOINT_PATH}/{{job_id}}/pdf", _handle_get_job_pdf)
    app.router.add_get(f"{ENDPOINT_PATH}/{{job_id}}/stream", _handle_stream_progress)
    return app
