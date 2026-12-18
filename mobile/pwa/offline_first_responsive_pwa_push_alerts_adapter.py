"""Feature R13-F34: Offline-First Responsive PWA & Push Alerts Adapter.

Canonical Owner: R13 (Core-Unique ``internal.core.v1``, deps ``R08``, ``[SES-5]``).
Provides:
- IndexedDB / OPFS offline mutation-queue deterministic cursor reconciliation
  (vector-clock dominance + deterministic LWW conflict resolution).
- W3C Web App Manifest (``manifest.webmanifest``) and cache-first Service Worker
  descriptor generator with deterministic Lighthouse PWA audit rubric (SLA >= 95).
- Signed VAPID Web Push notification envelope builder with recursive sensitive
  field redaction and SSRF endpoint protection.
- SQLite persistence (``supervideodownloader_mobile_sync_cursors_f34``) with
  strict tenant isolation, cross-tenant IDOR protection (404), and idempotency
  deduplication (201 / 200 / 409).
- Standalone RBAC with 60s ``ZedToken`` read cache and fail-closed writes.
- Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx, structured
  ``CORE_PROVIDER_UNAVAILABLE`` error envelope, and ``<500ms`` local offline
  sync-spool & deferred push queue fallback.
- Non-blocking OTel span ring buffer (1000 events) and static feature flags.
- ``aiohttp`` REST + SSE progress streaming API mounted at
  ``/api/v2/supervideodownloader/offline-first-responsive-pwa-push-alerts``.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import json
import random
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F34"
OWNER = "R13"
CONTRACT_FAMILY = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.offline_first_responsive_pwa_push_alerts.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13/f34/offline-first-responsive-pwa-push-alerts"
API_BASE_PATH = "/api/v2/supervideodownloader/offline-first-responsive-pwa-push-alerts"
SQLITE_TABLE = "supervideodownloader_mobile_sync_cursors_f34"
LIGHTHOUSE_PWA_SLA_MIN = 95
FALLBACK_SLA_MS = 500.0

_VALID_OP_TYPES = frozenset(
    {
        "upsert",
        "patch",
        "delete",
        "enqueue_download",
        "pause_download",
        "resume_download",
    }
)
_VALID_STORAGE_ENGINES = frozenset({"opfs", "indexeddb"})
_RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
_SENSITIVE_FIELD_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "p256dh",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "ssn",
    "credit_card",
    "card_number",
    "email",
    "phone",
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)
_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"pwa:read", "manifest:read", "sync:read"}),
    "operator": frozenset(
        {"pwa:read", "manifest:read", "sync:read", "sync:write", "push:dispatch"}
    ),
    "admin": frozenset(
        {
            "pwa:read",
            "manifest:read",
            "sync:read",
            "sync:write",
            "push:dispatch",
            "pwa:admin",
        }
    ),
}
_WRITE_PERMISSIONS = frozenset({"sync:write", "push:dispatch", "pwa:admin"})

PushTransport = Callable[
    [str, dict[str, str], bytes], Awaitable[tuple[int, str]]
]
PolicyEvaluator = Callable[["Principal", str], bool | None]
DnsResolver = Callable[[str], Sequence[str]]


# ---------------------------------------------------------------------------
# Exceptions & Structured Error Envelope
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when a Web Push endpoint URL violates SSRF protections."""


class AuthorizationError(Exception):
    """Raised when RBAC or ZedToken authorization fails."""

    def __init__(self, message: str, *, status: int = 403) -> None:
        super().__init__(message)
        self.status = status


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class NotFoundError(Exception):
    """Raised when a resource does not exist or belongs to another tenant."""


class ValidationError(Exception):
    """Raised when request input fails schema or domain validation."""


class ProviderUnavailableError(Exception):
    """Raised when the upstream push provider is unavailable."""

    def __init__(self, envelope: StructuredErrorEnvelope) -> None:
        super().__init__(envelope.code)
        self.envelope = envelope


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """[SES-2] Standardized structured error envelope."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


# ---------------------------------------------------------------------------
# Static Feature Flags ([SES-3])
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags controlling R13-F34 runtime capabilities."""

    enable_opfs_sync: bool = True
    enable_vapid_push: bool = True
    enable_sse_progress: bool = True
    enable_local_spool_fallback: bool = True
    enforce_lighthouse_sla: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_opfs_sync": self.enable_opfs_sync,
            "enable_vapid_push": self.enable_vapid_push,
            "enable_sse_progress": self.enable_sse_progress,
            "enable_local_spool_fallback": self.enable_local_spool_fallback,
            "enforce_lighthouse_sla": self.enforce_lighthouse_sla,
        }


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_audit_checksum(payload: Any) -> str:
    canonical = _canonical_json(payload).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return parseChecksum(digest)


def verify_audit_checksum(payload: Any, expected_checksum: str) -> bool:
    """Verify payload integrity using app.checksum.matchChecksum."""
    actual = _compute_audit_checksum(payload)
    return matchChecksum({"sha256": actual}, expected_checksum) == "sha256"


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(fragment in lowered for fragment in _SENSITIVE_FIELD_FRAGMENTS)


def redact_push_payload(
    payload: Mapping[str, Any], *, _prefix: str = ""
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Recursively redact sensitive fields from push notification payloads."""
    sanitized: dict[str, Any] = {}
    redacted: list[str] = []
    for key, value in payload.items():
        path = f"{_prefix}.{key}" if _prefix else key
        if _is_sensitive_key(key):
            sanitized[key] = "[REDACTED]"
            redacted.append(path)
        elif isinstance(value, Mapping):
            nested, nested_redacted = redact_push_payload(value, _prefix=path)
            sanitized[key] = nested
            redacted.extend(nested_redacted)
        elif isinstance(value, list):
            new_list: list[Any] = []
            for idx, item in enumerate(value):
                if isinstance(item, Mapping):
                    nested_item, nested_redacted = redact_push_payload(
                        item, _prefix=f"{path}[{idx}]"
                    )
                    new_list.append(nested_item)
                    redacted.extend(nested_redacted)
                else:
                    new_list.append(item)
            sanitized[key] = new_list
        else:
            sanitized[key] = value
    return sanitized, tuple(sorted(set(redacted)))


# ---------------------------------------------------------------------------
# [SES-1] SSRF Protection on Web Push Endpoint URLs
# ---------------------------------------------------------------------------


def _try_parse_ip(
    value: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _try_extract_port(parsed_url: Any) -> tuple[bool, int | None]:
    try:
        return True, parsed_url.port
    except ValueError:
        return False, None


def _is_disallowed_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_disallowed_ip(addr.ipv4_mapped)
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def validate_push_endpoint_url(
    endpoint_url: str,
    *,
    dns_resolver: DnsResolver | None = None,
) -> tuple[str, str]:
    """Validate a Web Push subscription endpoint URL against SSRF vectors.

    Returns ``(normalized_url, host)`` on success or raises
    ``SSRFValidationError`` directly (never inside an ``except ValueError:``
    block).
    """
    if not isinstance(endpoint_url, str) or not endpoint_url.strip():
        raise SSRFValidationError("Push endpoint URL must be a non-empty string.")

    cleaned = endpoint_url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", " ")):
        raise SSRFValidationError(
            "Push endpoint URL contains illegal whitespace or control characters."
        )

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Push endpoint URL must use https scheme; got '{parsed.scheme}'."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Push endpoint URL must not include embedded credentials.")

    port_ok, port = _try_extract_port(parsed)
    if not port_ok:
        raise SSRFValidationError("Push endpoint URL contains an invalid port.")
    if port is not None and port != 443:
        raise SSRFValidationError(
            f"Push endpoint URL must use standard HTTPS port 443; got {port}."
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFValidationError("Push endpoint URL is missing a valid hostname.")

    if host in _BLOCKED_HOSTNAMES or any(
        host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Push endpoint host '{host}' is blocked by SSRF policy.")

    literal_ip = _try_parse_ip(host)
    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            raise SSRFValidationError(
                f"Push endpoint IP '{literal_ip}' is non-global or internal."
            )
    elif dns_resolver is not None:
        resolved_ips = list(dns_resolver(host))
        if not resolved_ips:
            raise SSRFValidationError(
                f"Push endpoint host '{host}' did not resolve to any IP address."
            )
        for raw_ip in resolved_ips:
            parsed_ip = _try_parse_ip(raw_ip)
            if parsed_ip is None or _is_disallowed_ip(parsed_ip):
                raise SSRFValidationError(
                    f"Push endpoint host '{host}' resolved to disallowed IP '{raw_ip}'."
                )

    return cleaned, host


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Ring Buffer (1000 events)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SpanEvent:
    """Single OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_iso: str
    duration_ms: float
    attributes: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "status": self.status,
            "start_time_iso": self.start_time_iso,
            "duration_ms": self.duration_ms,
            "attributes": dict(self.attributes),
        }


class OtelSpanRingBuffer:
    """Non-blocking fixed-capacity (1000-event) OTel span ring buffer."""

    def __init__(
        self,
        *,
        capacity: int = 1000,
        clock: Callable[[], float] = time.perf_counter,
        exporter: Callable[[SpanEvent], None] | None = None,
    ) -> None:
        if capacity <= 0:
            raise ValidationError("Ring buffer capacity must be positive.")
        self._capacity = capacity
        self._clock = clock
        self._exporter = exporter
        self._buffer: collections.deque[SpanEvent] = collections.deque(maxlen=capacity)
        self._dropped_export_errors = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def dropped_export_errors(self) -> int:
        return self._dropped_export_errors

    def __len__(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        name: str,
        *,
        status: str = "OK",
        duration_ms: float = 0.0,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> SpanEvent:
        redacted_attrs, _ = redact_push_payload(attributes or {})
        event = SpanEvent(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time_iso=_utc_now_iso(),
            duration_ms=round(max(0.0, duration_ms), 3),
            attributes=redacted_attrs,
        )
        self._buffer.append(event)
        if self._exporter is not None:
            try:
                self._exporter(event)
            except Exception:
                # Non-blocking telemetry must never disrupt request execution.
                self._dropped_export_errors += 1
        return event

    @contextlib.contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        start = self._clock()
        mutable_attrs: dict[str, Any] = dict(attributes or {})
        status = "OK"
        try:
            yield mutable_attrs
        except Exception as exc:
            status = "ERROR"
            mutable_attrs["error.type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = (self._clock() - start) * 1000.0
            self.emit(
                name,
                status=status,
                duration_ms=elapsed_ms,
                attributes=mutable_attrs,
                trace_id=trace_id,
            )

    def snapshot(self) -> list[SpanEvent]:
        return list(self._buffer)


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity for tenant-scoped RBAC checks."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    zed_token: str = ""


@dataclass(frozen=True, slots=True)
class _ZedCacheEntry:
    allowed: bool
    expires_at: float


class ZedTokenCache:
    """60-second TTL read-decision cache keyed by (tenant, subject, zed_token, permission)."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries: dict[tuple[str, str, str, str], _ZedCacheEntry] = {}

    def get(
        self, tenant_id: str, subject: str, zed_token: str, permission: str
    ) -> bool | None:
        if not zed_token:
            return None
        key = (tenant_id, subject, zed_token, permission)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if self._clock() >= entry.expires_at:
            self._entries.pop(key, None)
            return None
        return entry.allowed

    def put(
        self,
        tenant_id: str,
        subject: str,
        zed_token: str,
        permission: str,
        allowed: bool,
    ) -> None:
        if not zed_token:
            return
        key = (tenant_id, subject, zed_token, permission)
        self._entries[key] = _ZedCacheEntry(
            allowed=allowed,
            expires_at=self._clock() + self._ttl_seconds,
        )

    def clear(self) -> None:
        self._entries.clear()


def _default_rbac_evaluator(principal: Principal, permission: str) -> bool:
    for role in principal.roles:
        allowed_perms = _ROLE_PERMISSIONS.get(role.lower())
        if allowed_perms is not None and permission in allowed_perms:
            return True
    return False


class AccessControlGuard:
    """Standalone RBAC guard with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        policy_evaluator: PolicyEvaluator | None = None,
        zed_cache: ZedTokenCache | None = None,
    ) -> None:
        self._evaluator: PolicyEvaluator = policy_evaluator or _default_rbac_evaluator
        self._zed_cache = zed_cache or ZedTokenCache(ttl_seconds=60.0)

    def authorize(self, principal: Principal, permission: str) -> bool:
        """Authorize ``principal`` for ``permission``.

        - Read permissions may hit the 60s ``ZedToken`` cache.
        - Write permissions bypass the cache and fail closed on any evaluator
          error or ``None`` result.
        """
        if not principal.subject or not principal.tenant_id:
            raise AuthorizationError(
                "Missing subject or tenant_id in principal.", status=401
            )

        is_write = permission in _WRITE_PERMISSIONS
        if not is_write:
            cached = self._zed_cache.get(
                principal.tenant_id,
                principal.subject,
                principal.zed_token,
                permission,
            )
            if cached is not None:
                if not cached:
                    raise AuthorizationError(
                        f"Permission '{permission}' denied (cached ZedToken).",
                        status=403,
                    )
                return True

        try:
            decision = self._evaluator(principal, permission)
        except Exception as exc:
            raise AuthorizationError(
                f"Authorization policy backend unavailable (fail-closed): {exc}",
                status=403,
            ) from exc

        if decision is None:
            raise AuthorizationError(
                f"Authorization policy returned indeterminate result for '{permission}' (fail-closed).",
                status=403,
            )

        if not is_write:
            self._zed_cache.put(
                principal.tenant_id,
                principal.subject,
                principal.zed_token,
                permission,
                bool(decision),
            )

        if not decision:
            raise AuthorizationError(
                f"Principal '{principal.subject}' lacks permission '{permission}'.",
                status=403,
            )
        return True


# ---------------------------------------------------------------------------
# W3C Web App Manifest, Cache-First Service Worker & Lighthouse Audit Rubric
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PwaManifestConfig:
    """Configuration for generating a W3C Web App Manifest."""

    name: str = "Super Video Downloader"
    short_name: str = "SuperVDL"
    description: str = "Offline-first responsive video download manager with push alerts."
    start_url: str = "/?source=pwa"
    scope: str = "/"
    display: str = "standalone"
    theme_color: str = "#0f172a"
    background_color: str = "#0b1120"
    lang: str = "en"
    orientation: str = "any"
    icons: tuple[dict[str, str], ...] = (
        {
            "src": "/static/icons/icon-192.png",
            "sizes": "192x192",
            "type": "image/png",
            "purpose": "any",
        },
        {
            "src": "/static/icons/icon-512.png",
            "sizes": "512x512",
            "type": "image/png",
            "purpose": "any",
        },
        {
            "src": "/static/icons/icon-512-maskable.png",
            "sizes": "512x512",
            "type": "image/png",
            "purpose": "maskable",
        },
    )
    categories: tuple[str, ...] = ("utilities", "multimedia", "productivity")


@dataclass(frozen=True, slots=True)
class LighthouseAuditReport:
    """Deterministic Lighthouse PWA audit rubric evaluation result."""

    score: int
    passed_sla: bool
    sla_minimum: int
    checks: dict[str, bool]
    deductions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "passed_sla": self.passed_sla,
            "sla_minimum": self.sla_minimum,
            "checks": dict(self.checks),
            "deductions": list(self.deductions),
        }


class PwaManifestGenerator:
    """Generates W3C ``manifest.webmanifest`` and cache-first Service Worker descriptors."""

    def __init__(self, config: PwaManifestConfig | None = None) -> None:
        self._config = config or PwaManifestConfig()

    @property
    def config(self) -> PwaManifestConfig:
        return self._config

    def generate_manifest(
        self, overrides: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        cfg = self._config
        manifest: dict[str, Any] = {
            "id": cfg.start_url,
            "name": cfg.name,
            "short_name": cfg.short_name,
            "description": cfg.description,
            "start_url": cfg.start_url,
            "scope": cfg.scope,
            "display": cfg.display,
            "display_override": ["window-controls-overlay", cfg.display],
            "theme_color": cfg.theme_color,
            "background_color": cfg.background_color,
            "lang": cfg.lang,
            "orientation": cfg.orientation,
            "icons": [dict(icon) for icon in cfg.icons],
            "categories": list(cfg.categories),
            "shortcuts": [
                {
                    "name": "Active Downloads",
                    "short_name": "Downloads",
                    "url": "/downloads?source=pwa-shortcut",
                },
                {
                    "name": "Offline Queue",
                    "short_name": "Queue",
                    "url": "/offline-queue?source=pwa-shortcut",
                },
            ],
        }
        if overrides:
            manifest.update(overrides)
        return manifest

    def generate_service_worker(
        self,
        *,
        cache_version: str = "r13-f34-v1",
        precache_urls: Sequence[str] = (
            "/",
            "/offline.html",
            "/static/app.js",
            "/static/app.css",
            f"{API_BASE_PATH}/manifest.webmanifest",
        ),
        offline_fallback_url: str = "/offline.html",
        background_sync_tag: str = "supervideodownloader-offline-sync-f34",
    ) -> dict[str, Any]:
        cache_name = f"supervdl-pwa-{cache_version}"
        precache_json = json.dumps(list(precache_urls))
        script = (
            f"/* SuperVideoDownloader R13-F34 Cache-First Service Worker ({cache_version}) */\n"
            f"const CACHE_NAME = {json.dumps(cache_name)};\n"
            f"const OFFLINE_FALLBACK = {json.dumps(offline_fallback_url)};\n"
            f"const SYNC_TAG = {json.dumps(background_sync_tag)};\n"
            f"const PRECACHE_URLS = {precache_json};\n\n"
            "self.addEventListener('install', (event) => {\n"
            "  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS)));\n"
            "  self.skipWaiting();\n"
            "});\n\n"
            "self.addEventListener('activate', (event) => {\n"
            "  event.waitUntil(caches.keys().then((keys) => Promise.all(\n"
            "    keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))\n"
            "  )));\n"
            "  self.clients.claim();\n"
            "});\n\n"
            "self.addEventListener('fetch', (event) => {\n"
            "  if (event.request.method !== 'GET') return;\n"
            "  event.respondWith(\n"
            "    caches.match(event.request).then((cached) => {\n"
            "      if (cached) return cached;\n"
            "      return fetch(event.request).then((resp) => {\n"
            "        if (resp && resp.status === 200) {\n"
            "          const clone = resp.clone();\n"
            "          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));\n"
            "        }\n"
            "        return resp;\n"
            "      }).catch(() => caches.match(OFFLINE_FALLBACK));\n"
            "    })\n"
            "  );\n"
            "});\n\n"
            "self.addEventListener('sync', (event) => {\n"
            "  if (event.tag === SYNC_TAG) {\n"
            "    event.waitUntil(self.clients.matchAll().then((clients) => {\n"
            "      clients.forEach((client) => client.postMessage({ type: 'FLUSH_OFFLINE_QUEUE', tag: SYNC_TAG }));\n"
            "    }));\n"
            "  }\n"
            "});\n\n"
            "self.addEventListener('push', (event) => {\n"
            "  const payload = event.data ? event.data.json() : { title: 'Download Update', body: '' };\n"
            "  event.waitUntil(self.registration.showNotification(payload.title || 'Alert', {\n"
            "    body: payload.body || '',\n"
            "    tag: payload.tag || 'supervdl-alert',\n"
            "    data: { url: payload.url || '/' }\n"
            "  }));\n"
            "});\n\n"
            "self.addEventListener('notificationclick', (event) => {\n"
            "  event.notification.close();\n"
            "  const targetUrl = (event.notification.data && event.notification.data.url) || '/';\n"
            "  event.waitUntil(self.clients.openWindow(targetUrl));\n"
            "});\n"
        )
        integrity_sha256 = hashlib.sha256(script.encode("utf-8")).hexdigest()
        return {
            "cache_name": cache_name,
            "strategy": "cache-first",
            "scope": self._config.scope,
            "precache_urls": list(precache_urls),
            "offline_fallback_url": offline_fallback_url,
            "background_sync_tag": background_sync_tag,
            "push_handler_enabled": True,
            "notification_click_enabled": True,
            "content_type": "application/javascript",
            "integrity_sha256": integrity_sha256,
            "script": script,
        }


class LighthousePwaAuditor:
    """Deterministic 100-point Lighthouse PWA audit rubric evaluator (SLA >= 95)."""

    _WEIGHTS: dict[str, int] = {
        "has_name_and_short_name": 10,
        "has_start_url_and_scope": 10,
        "display_standalone_or_fullscreen": 10,
        "has_theme_and_background_color": 10,
        "has_192_and_512_icons": 10,
        "has_maskable_icon": 10,
        "service_worker_cache_first": 15,
        "offline_fallback_and_bg_sync": 10,
        "https_enforced": 10,
        "responsive_viewport_meta": 5,
    }

    def audit(
        self,
        manifest: Mapping[str, Any],
        sw_descriptor: Mapping[str, Any],
        *,
        https_enabled: bool = True,
        viewport_meta: bool = True,
        sla_minimum: int = LIGHTHOUSE_PWA_SLA_MIN,
    ) -> LighthouseAuditReport:
        icons = manifest.get("icons") or []
        sizes_present = {
            str(icon.get("sizes", "")).strip()
            for icon in icons
            if isinstance(icon, Mapping)
        }
        has_maskable = any(
            "maskable" in str(icon.get("purpose", "")).lower().split()
            for icon in icons
            if isinstance(icon, Mapping)
        )
        sw_script = str(sw_descriptor.get("script", ""))

        checks: dict[str, bool] = {
            "has_name_and_short_name": bool(
                manifest.get("name") and manifest.get("short_name")
            ),
            "has_start_url_and_scope": bool(
                manifest.get("start_url") and manifest.get("scope")
            ),
            "display_standalone_or_fullscreen": manifest.get("display")
            in {"standalone", "fullscreen", "minimal-ui"},
            "has_theme_and_background_color": bool(
                manifest.get("theme_color") and manifest.get("background_color")
            ),
            "has_192_and_512_icons": (
                "192x192" in sizes_present and "512x512" in sizes_present
            ),
            "has_maskable_icon": has_maskable,
            "service_worker_cache_first": (
                sw_descriptor.get("strategy") == "cache-first"
                and "caches.match" in sw_script
                and "fetch" in sw_script
            ),
            "offline_fallback_and_bg_sync": bool(
                sw_descriptor.get("offline_fallback_url")
                and sw_descriptor.get("background_sync_tag")
                and "OFFLINE_FALLBACK" in sw_script
            ),
            "https_enforced": bool(https_enabled),
            "responsive_viewport_meta": bool(viewport_meta),
        }

        score = 0
        deductions: list[str] = []
        for check_name, weight in self._WEIGHTS.items():
            if checks[check_name]:
                score += weight
            else:
                deductions.append(f"{check_name} (-{weight})")

        return LighthouseAuditReport(
            score=score,
            passed_sla=score >= sla_minimum,
            sla_minimum=sla_minimum,
            checks=checks,
            deductions=tuple(deductions),
        )


# ---------------------------------------------------------------------------
# IndexedDB / OPFS Offline Mutation Queue & Deterministic Cursor Reconciler
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OfflineMutation:
    """Ordered offline client mutation queued in IndexedDB or OPFS."""

    client_seq: int
    op_type: str
    entity_id: str
    vector_clock: dict[str, int]
    client_timestamp_ms: int
    client_id: str
    payload: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> OfflineMutation:
        client_seq = raw.get("client_seq")
        if not isinstance(client_seq, int) or isinstance(client_seq, bool) or client_seq < 1:
            raise ValidationError("Mutation 'client_seq' must be an integer >= 1.")

        op_type = str(raw.get("op_type", "")).strip()
        if op_type not in _VALID_OP_TYPES:
            raise ValidationError(
                f"Mutation 'op_type' must be one of {sorted(_VALID_OP_TYPES)}; got '{op_type}'."
            )

        entity_id = str(raw.get("entity_id", "")).strip()
        if not entity_id:
            raise ValidationError("Mutation 'entity_id' must be a non-empty string.")

        raw_clock = raw.get("vector_clock")
        if not isinstance(raw_clock, Mapping) or not raw_clock:
            raise ValidationError("Mutation 'vector_clock' must be a non-empty mapping.")
        vector_clock: dict[str, int] = {}
        for node, tick in raw_clock.items():
            if not isinstance(node, str) or not node.strip():
                raise ValidationError("Vector clock node keys must be non-empty strings.")
            if not isinstance(tick, int) or isinstance(tick, bool) or tick < 0:
                raise ValidationError("Vector clock values must be non-negative integers.")
            vector_clock[node] = tick

        client_ts = raw.get("client_timestamp_ms", 0)
        if not isinstance(client_ts, int) or isinstance(client_ts, bool) or client_ts < 0:
            raise ValidationError("Mutation 'client_timestamp_ms' must be a non-negative integer.")

        client_id = str(raw.get("client_id", "client-default")).strip() or "client-default"
        payload = raw.get("payload") or {}
        if not isinstance(payload, Mapping):
            raise ValidationError("Mutation 'payload' must be a JSON object.")

        return cls(
            client_seq=client_seq,
            op_type=op_type,
            entity_id=entity_id,
            vector_clock=vector_clock,
            client_timestamp_ms=client_ts,
            client_id=client_id,
            payload=dict(payload),
        )


@dataclass(frozen=True, slots=True)
class EntityCursorState:
    """Server-side authoritative cursor state for a single entity."""

    entity_id: str
    vector_clock: dict[str, int]
    last_timestamp_ms: int
    last_client_id: str
    deleted: bool
    data: dict[str, Any]
    revision: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "vector_clock": dict(self.vector_clock),
            "last_timestamp_ms": self.last_timestamp_ms,
            "last_client_id": self.last_client_id,
            "deleted": self.deleted,
            "data": dict(self.data),
            "revision": self.revision,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EntityCursorState:
        return cls(
            entity_id=str(raw["entity_id"]),
            vector_clock={str(k): int(v) for k, v in dict(raw.get("vector_clock", {})).items()},
            last_timestamp_ms=int(raw.get("last_timestamp_ms", 0)),
            last_client_id=str(raw.get("last_client_id", "")),
            deleted=bool(raw.get("deleted", False)),
            data=dict(raw.get("data", {})),
            revision=int(raw.get("revision", 0)),
        )


@dataclass(frozen=True, slots=True)
class ConflictRecord:
    """Deterministic conflict resolution audit entry."""

    entity_id: str
    client_seq: int
    op_type: str
    reason: str
    resolution: str
    winner: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "client_seq": self.client_seq,
            "op_type": self.op_type,
            "reason": self.reason,
            "resolution": self.resolution,
            "winner": self.winner,
        }


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Outcome of reconciling an offline mutation batch against server cursor state."""

    new_server_cursor: int
    applied_mutations: tuple[int, ...]
    conflicts: tuple[ConflictRecord, ...]
    merged_entities: dict[str, EntityCursorState]
    storage_engine: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "new_server_cursor": self.new_server_cursor,
            "applied_mutations": list(self.applied_mutations),
            "conflicts": [c.to_dict() for c in self.conflicts],
            "merged_entities": {
                eid: state.to_dict() for eid, state in sorted(self.merged_entities.items())
            },
            "storage_engine": self.storage_engine,
        }


def compare_vector_clocks(
    left: Mapping[str, int], right: Mapping[str, int]
) -> str:
    """Compare two vector clocks.

    Returns ``"equal"``, ``"after"`` (left dominates right), ``"before"``
    (right dominates left), or ``"concurrent"``.
    """
    keys = set(left.keys()) | set(right.keys())
    left_greater = False
    right_greater = False
    for key in keys:
        lv = left.get(key, 0)
        rv = right.get(key, 0)
        if lv > rv:
            left_greater = True
        elif rv > lv:
            right_greater = True
    if left_greater and right_greater:
        return "concurrent"
    if left_greater:
        return "after"
    if right_greater:
        return "before"
    return "equal"


def _merge_vector_clocks(
    left: Mapping[str, int], right: Mapping[str, int]
) -> dict[str, int]:
    keys = sorted(set(left.keys()) | set(right.keys()))
    return {key: max(left.get(key, 0), right.get(key, 0)) for key in keys}


class OfflineMutationReconciler:
    """Deterministic IndexedDB/OPFS offline mutation-queue cursor reconciler."""

    def reconcile(
        self,
        *,
        base_server_cursor: int,
        server_entities: Mapping[str, EntityCursorState],
        mutations: Sequence[OfflineMutation],
        storage_engine: str = "opfs",
    ) -> ReconciliationResult:
        if storage_engine not in _VALID_STORAGE_ENGINES:
            raise ValidationError(
                f"Unsupported storage_engine '{storage_engine}'; expected one of {sorted(_VALID_STORAGE_ENGINES)}."
            )
        if base_server_cursor < 0:
            raise ValidationError("base_server_cursor must be >= 0.")

        entities: dict[str, EntityCursorState] = dict(server_entities)
        cursor = base_server_cursor
        applied: list[int] = []
        conflicts: list[ConflictRecord] = []

        ordered = sorted(
            mutations,
            key=lambda m: (m.client_seq, m.client_timestamp_ms, m.entity_id),
        )

        for mutation in ordered:
            existing = entities.get(mutation.entity_id)
            if existing is None:
                cursor += 1
                entities[mutation.entity_id] = self._apply_mutation(
                    existing=None,
                    mutation=mutation,
                    merged_clock=dict(mutation.vector_clock),
                    revision=cursor,
                )
                applied.append(mutation.client_seq)
                continue

            relation = compare_vector_clocks(
                mutation.vector_clock, existing.vector_clock
            )
            merged_clock = _merge_vector_clocks(
                mutation.vector_clock, existing.vector_clock
            )

            if relation == "after":
                cursor += 1
                entities[mutation.entity_id] = self._apply_mutation(
                    existing=existing,
                    mutation=mutation,
                    merged_clock=merged_clock,
                    revision=cursor,
                )
                applied.append(mutation.client_seq)
            elif relation in {"before", "equal"}:
                conflicts.append(
                    ConflictRecord(
                        entity_id=mutation.entity_id,
                        client_seq=mutation.client_seq,
                        op_type=mutation.op_type,
                        reason="stale_vector_clock",
                        resolution="lww_server_wins",
                        winner="server",
                    )
                )
            else:
                # Concurrent vector clocks: deterministic LWW tie-break
                # on (timestamp_ms, client_id). Tombstones win on exact ties.
                client_key = (mutation.client_timestamp_ms, mutation.client_id)
                server_key = (existing.last_timestamp_ms, existing.last_client_id)

                if existing.deleted and mutation.op_type != "delete" and client_key <= server_key:
                    conflicts.append(
                        ConflictRecord(
                            entity_id=mutation.entity_id,
                            client_seq=mutation.client_seq,
                            op_type=mutation.op_type,
                            reason="concurrent_vector_clock_tombstone",
                            resolution="tombstone_preserved",
                            winner="server",
                        )
                    )
                elif client_key > server_key:
                    cursor += 1
                    entities[mutation.entity_id] = self._apply_mutation(
                        existing=existing,
                        mutation=mutation,
                        merged_clock=merged_clock,
                        revision=cursor,
                    )
                    applied.append(mutation.client_seq)
                    conflicts.append(
                        ConflictRecord(
                            entity_id=mutation.entity_id,
                            client_seq=mutation.client_seq,
                            op_type=mutation.op_type,
                            reason="concurrent_vector_clock",
                            resolution="lww_client_wins",
                            winner="client",
                        )
                    )
                else:
                    entities[mutation.entity_id] = EntityCursorState(
                        entity_id=existing.entity_id,
                        vector_clock=merged_clock,
                        last_timestamp_ms=existing.last_timestamp_ms,
                        last_client_id=existing.last_client_id,
                        deleted=existing.deleted,
                        data=dict(existing.data),
                        revision=existing.revision,
                    )
                    conflicts.append(
                        ConflictRecord(
                            entity_id=mutation.entity_id,
                            client_seq=mutation.client_seq,
                            op_type=mutation.op_type,
                            reason="concurrent_vector_clock",
                            resolution="lww_server_wins",
                            winner="server",
                        )
                    )

        return ReconciliationResult(
            new_server_cursor=cursor,
            applied_mutations=tuple(applied),
            conflicts=tuple(conflicts),
            merged_entities=entities,
            storage_engine=storage_engine,
        )

    def _apply_mutation(
        self,
        *,
        existing: EntityCursorState | None,
        mutation: OfflineMutation,
        merged_clock: dict[str, int],
        revision: int,
    ) -> EntityCursorState:
        if mutation.op_type == "delete":
            return EntityCursorState(
                entity_id=mutation.entity_id,
                vector_clock=merged_clock,
                last_timestamp_ms=mutation.client_timestamp_ms,
                last_client_id=mutation.client_id,
                deleted=True,
                data={},
                revision=revision,
            )

        base_data = dict(existing.data) if existing is not None and not existing.deleted else {}
        if mutation.op_type == "upsert":
            next_data = dict(mutation.payload)
        elif mutation.op_type == "patch":
            base_data.update(mutation.payload)
            next_data = base_data
        elif mutation.op_type == "enqueue_download":
            base_data.update(mutation.payload)
            base_data["download_state"] = "queued"
            next_data = base_data
        elif mutation.op_type == "pause_download":
            base_data.update(mutation.payload)
            base_data["download_state"] = "paused"
            next_data = base_data
        else:  # resume_download
            base_data.update(mutation.payload)
            base_data["download_state"] = "active"
            next_data = base_data

        return EntityCursorState(
            entity_id=mutation.entity_id,
            vector_clock=merged_clock,
            last_timestamp_ms=mutation.client_timestamp_ms,
            last_client_id=mutation.client_id,
            deleted=False,
            data=next_data,
            revision=revision,
        )


# ---------------------------------------------------------------------------
# VAPID Web Push Envelope Builder & Dispatcher
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VapidConfig:
    """VAPID signing configuration for Web Push alerts."""

    subject: str = "mailto:alerts@supervideodownloader.local"
    public_key: str = "BP4SuperVideoDownloaderR13F34VapidPublicKeyDemo"
    private_key: str = "r13-f34-vapid-signing-secret-material"
    token_ttl_seconds: int = 43200


@dataclass(frozen=True, slots=True)
class PushSubscription:
    """Client Web Push subscription."""

    endpoint: str
    p256dh: str
    auth: str

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PushSubscription:
        endpoint = str(raw.get("endpoint", "")).strip()
        keys = raw.get("keys") if isinstance(raw.get("keys"), Mapping) else raw
        p256dh = str(keys.get("p256dh", "")).strip() if isinstance(keys, Mapping) else ""
        auth = str(keys.get("auth", "")).strip() if isinstance(keys, Mapping) else ""
        if not endpoint:
            raise ValidationError("Push subscription requires 'endpoint'.")
        if not p256dh or not auth:
            raise ValidationError("Push subscription requires 'p256dh' and 'auth' keys.")
        return cls(endpoint=endpoint, p256dh=p256dh, auth=auth)


@dataclass(frozen=True, slots=True)
class PushAlertPayload:
    """Web Push notification payload."""

    title: str
    body: str
    tag: str = "supervdl-alert"
    url: str = "/"
    data: dict[str, Any] = field(default_factory=dict)
    ttl_seconds: int = 3600
    urgency: str = "normal"

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PushAlertPayload:
        title = str(raw.get("title", "")).strip()
        body = str(raw.get("body", "")).strip()
        if not title:
            raise ValidationError("Push alert requires non-empty 'title'.")
        urgency = str(raw.get("urgency", "normal")).strip().lower()
        if urgency not in {"very-low", "low", "normal", "high"}:
            raise ValidationError(f"Invalid push urgency '{urgency}'.")
        ttl = raw.get("ttl_seconds", 3600)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0 or ttl > 2419200:
            raise ValidationError("Push ttl_seconds must be an integer between 0 and 2419200.")
        extra = raw.get("data") or {}
        if not isinstance(extra, Mapping):
            raise ValidationError("Push 'data' must be an object.")
        return cls(
            title=title,
            body=body,
            tag=str(raw.get("tag", "supervdl-alert")).strip() or "supervdl-alert",
            url=str(raw.get("url", "/")).strip() or "/",
            data=dict(extra),
            ttl_seconds=ttl,
            urgency=urgency,
        )


@dataclass(frozen=True, slots=True)
class SignedPushEnvelope:
    """Signed VAPID Web Push request envelope with redacted body."""

    endpoint: str
    endpoint_host: str
    headers: dict[str, str]
    body_bytes: bytes
    sanitized_payload: dict[str, Any]
    redacted_fields: tuple[str, ...]
    vapid_subject: str


class VapidPushDispatcher:
    """Constructs SSRF-validated, redacted, VAPID-signed Web Push envelopes."""

    def __init__(
        self,
        config: VapidConfig | None = None,
        *,
        dns_resolver: DnsResolver | None = None,
        now_epoch: Callable[[], int] | None = None,
    ) -> None:
        self._config = config or VapidConfig()
        self._dns_resolver = dns_resolver
        self._now_epoch = now_epoch or (lambda: int(datetime.now(UTC).timestamp()))

    @property
    def config(self) -> VapidConfig:
        return self._config

    def build_signed_envelope(
        self,
        subscription: PushSubscription,
        payload: PushAlertPayload,
    ) -> SignedPushEnvelope:
        normalized_url, host = validate_push_endpoint_url(
            subscription.endpoint, dns_resolver=self._dns_resolver
        )
        parsed = urlsplit(normalized_url)
        audience = f"{parsed.scheme.lower()}://{host}"

        raw_notification = {
            "title": payload.title,
            "body": payload.body,
            "tag": payload.tag,
            "url": payload.url,
            "data": dict(payload.data),
        }
        sanitized_payload, redacted_fields = redact_push_payload(raw_notification)
        body_bytes = _canonical_json(sanitized_payload).encode("utf-8")

        jwt_token = self._sign_vapid_jwt(audience=audience)
        headers = {
            "Authorization": f"vapid t={jwt_token}, k={self._config.public_key}",
            "Content-Type": "application/json; charset=utf-8",
            "TTL": str(payload.ttl_seconds),
            "Urgency": payload.urgency,
            "X-Push-Subscription-Key-Hash": hashlib.sha256(
                subscription.p256dh.encode("utf-8")
            ).hexdigest()[:16],
        }
        return SignedPushEnvelope(
            endpoint=normalized_url,
            endpoint_host=host,
            headers=headers,
            body_bytes=body_bytes,
            sanitized_payload=sanitized_payload,
            redacted_fields=redacted_fields,
            vapid_subject=self._config.subject,
        )

    def _sign_vapid_jwt(self, *, audience: str) -> str:
        header = {"typ": "JWT", "alg": "HS256"}
        claims = {
            "aud": audience,
            "exp": self._now_epoch() + self._config.token_ttl_seconds,
            "sub": self._config.subject,
        }
        encoded_header = _b64url_encode(_canonical_json(header).encode("utf-8"))
        encoded_claims = _b64url_encode(_canonical_json(claims).encode("utf-8"))
        signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
        signature = hmac.new(
            self._config.private_key.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).digest()
        return f"{encoded_header}.{encoded_claims}.{_b64url_encode(signature)}"

    def verify_vapid_jwt(self, jwt_token: str, *, expected_audience: str) -> dict[str, Any]:
        """Verify a VAPID JWT signature and audience claim."""
        parts = jwt_token.split(".")
        if len(parts) != 3:
            raise ValidationError("Malformed VAPID JWT token.")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(
                self._config.private_key.encode("utf-8"),
                signing_input,
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(parts[2], expected_sig):
            raise ValidationError("Invalid VAPID JWT signature.")
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if claims.get("aud") != expected_audience:
            raise ValidationError("VAPID JWT audience mismatch.")
        return claims


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker, Jittered Retries & Local Offline Sync-Spool Fallback
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """[SES-2] Circuit breaker (default: 5 failures -> open for 30 seconds)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._state = "closed"

    @property
    def state(self) -> str:
        if self._state == "open" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout_seconds:
                self._state = "half_open"
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        return self.state in {"closed", "half_open"}

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = "closed"

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._state == "half_open" or self._consecutive_failures >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class SpooledItem:
    """Deferred offline sync or Web Push alert stored in local fallback spool."""

    spool_id: str
    tenant_id: str
    kind: str
    correlation_id: str
    payload: dict[str, Any]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "spool_id": self.spool_id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "correlation_id": self.correlation_id,
            "payload": dict(self.payload),
            "created_at": self.created_at,
        }


class LocalSyncSpool:
    """Fast (<500ms) bounded local offline sync-spool & deferred push queue."""

    def __init__(self, *, max_items: int = 1000) -> None:
        self._items: collections.deque[SpooledItem] = collections.deque(maxlen=max_items)

    def enqueue(
        self,
        *,
        tenant_id: str,
        kind: str,
        correlation_id: str,
        payload: Mapping[str, Any],
    ) -> SpooledItem:
        item = SpooledItem(
            spool_id=f"spool-{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            kind=kind,
            correlation_id=correlation_id,
            payload=dict(payload),
            created_at=_utc_now_iso(),
        )
        self._items.append(item)
        return item

    def list_for_tenant(self, tenant_id: str) -> list[SpooledItem]:
        return [item for item in self._items if item.tenant_id == tenant_id]

    def __len__(self) -> int:
        return len(self._items)


@dataclass(frozen=True, slots=True)
class PushDispatchOutcome:
    """Result of executing a resilient Web Push dispatch."""

    delivered: bool
    http_status: int | None
    attempts: int
    degraded_fallback_used: bool
    fallback_latency_ms: float
    spool_item: SpooledItem | None
    error_envelope: StructuredErrorEnvelope | None


class ResilientPushExecutor:
    """Executes Web Push delivery with circuit breaker, 3 jittered retries, and <500ms fallback."""

    def __init__(
        self,
        *,
        transport: PushTransport,
        circuit_breaker: CircuitBreaker | None = None,
        spool: LocalSyncSpool | None = None,
        max_retries: int = 3,
        base_delay_seconds: float = 0.02,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        clock: Callable[[], float] = time.perf_counter,
        enable_fallback: bool = True,
    ) -> None:
        self._transport = transport
        self._circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=5, recovery_timeout_seconds=30.0
        )
        self._spool = spool if spool is not None else LocalSyncSpool()
        self._max_retries = max_retries
        self._base_delay_seconds = base_delay_seconds
        self._sleep = sleep_fn
        self._jitter = jitter_fn
        self._clock = clock
        self._enable_fallback = enable_fallback

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def spool(self) -> LocalSyncSpool:
        return self._spool

    async def dispatch(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        envelope: SignedPushEnvelope,
    ) -> PushDispatchOutcome:
        if not self._circuit_breaker.allow_request():
            return self._trigger_fallback(
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                envelope=envelope,
                attempts=0,
                last_status=None,
                reason="circuit_open",
            )

        last_status: int | None = None
        last_error = ""
        attempts = 0

        for attempt in range(self._max_retries + 1):
            attempts = attempt + 1
            try:
                status_code, response_text = await self._transport(
                    envelope.endpoint, dict(envelope.headers), envelope.body_bytes
                )
                last_status = status_code
                if 200 <= status_code < 300:
                    self._circuit_breaker.record_success()
                    return PushDispatchOutcome(
                        delivered=True,
                        http_status=status_code,
                        attempts=attempts,
                        degraded_fallback_used=False,
                        fallback_latency_ms=0.0,
                        spool_item=None,
                        error_envelope=None,
                    )
                last_error = f"http_{status_code}:{response_text[:120]}"
                retryable = status_code in _RETRYABLE_HTTP_STATUSES
                if not retryable:
                    return PushDispatchOutcome(
                        delivered=False,
                        http_status=status_code,
                        attempts=attempts,
                        degraded_fallback_used=False,
                        fallback_latency_ms=0.0,
                        spool_item=None,
                        error_envelope=StructuredErrorEnvelope(
                            code="CORE_PROVIDER_REJECTED",
                            retryable=False,
                            degraded_fallback_used=False,
                            correlation_id=correlation_id,
                            details={
                                "http_status": status_code,
                                "endpoint_host": envelope.endpoint_host,
                                "attempts": attempts,
                            },
                        ),
                    )
                self._circuit_breaker.record_failure()
            except (TimeoutError, ConnectionError, OSError, aiohttp.ClientError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self._circuit_breaker.record_failure()

            if attempt < self._max_retries and self._circuit_breaker.allow_request():
                backoff = self._base_delay_seconds * (2**attempt)
                jittered = backoff + self._jitter(0.0, backoff * 0.5)
                await self._sleep(jittered)
            else:
                break

        return self._trigger_fallback(
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            envelope=envelope,
            attempts=attempts,
            last_status=last_status,
            reason=last_error or "provider_unavailable",
        )

    def _trigger_fallback(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        envelope: SignedPushEnvelope,
        attempts: int,
        last_status: int | None,
        reason: str,
    ) -> PushDispatchOutcome:
        start = self._clock()
        spool_item: SpooledItem | None = None
        degraded = False
        if self._enable_fallback:
            spool_item = self._spool.enqueue(
                tenant_id=tenant_id,
                kind="deferred_web_push",
                correlation_id=correlation_id,
                payload={
                    "endpoint_host": envelope.endpoint_host,
                    "sanitized_payload": envelope.sanitized_payload,
                    "reason": reason,
                },
            )
            degraded = True
        elapsed_ms = round((self._clock() - start) * 1000.0, 3)
        error_envelope = StructuredErrorEnvelope(
            code="CORE_PROVIDER_UNAVAILABLE",
            retryable=True,
            degraded_fallback_used=degraded,
            correlation_id=correlation_id,
            details={
                "reason": reason,
                "attempts": attempts,
                "last_http_status": last_status,
                "circuit_state": self._circuit_breaker.state,
                "spool_id": spool_item.spool_id if spool_item else None,
                "fallback_latency_ms": elapsed_ms,
                "sla_fallback_ms_max": FALLBACK_SLA_MS,
            },
        )
        return PushDispatchOutcome(
            delivered=False,
            http_status=last_status,
            attempts=attempts,
            degraded_fallback_used=degraded,
            fallback_latency_ms=elapsed_ms,
            spool_item=spool_item,
            error_envelope=error_envelope,
        )


# ---------------------------------------------------------------------------
# SQLite Persistence (supervideodownloader_mobile_sync_cursors_f34)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SyncCursorRecord:
    """Persisted row from ``supervideodownloader_mobile_sync_cursors_f34``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": dict(self.payload),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class MobileSyncCursorStore:
    """SQLite persistence layer for ``supervideodownloader_mobile_sync_cursors_f34``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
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
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_updated
                ON {SQLITE_TABLE} (tenant_id, updated_at DESC)
                """
            )

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> SyncCursorRecord | None:
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, record_id: str) -> SyncCursorRecord | None:
        """Fetch record strictly scoped to ``tenant_id`` (prevents cross-tenant IDOR)."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (record_id, tenant_id),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_latest_sync_state(
        self, tenant_id: str
    ) -> tuple[int, dict[str, EntityCursorState]]:
        """Load the most recent reconciled cursor and entities for ``tenant_id``."""
        rows = self._conn.execute(
            f"""
            SELECT payload_json
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND status IN ('reconciled', 'conflict_resolved')
            ORDER BY updated_at DESC, rowid DESC
            LIMIT 1
            """,
            (tenant_id,),
        ).fetchall()
        if not rows:
            return 0, {}
        payload = json.loads(rows[0]["payload_json"])
        reconciliation = payload.get("reconciliation") or {}
        cursor = int(reconciliation.get("new_server_cursor", 0))
        raw_entities = reconciliation.get("merged_entities") or {}
        entities = {
            eid: EntityCursorState.from_dict(edata)
            for eid, edata in raw_entities.items()
        }
        return cursor, entities

    def save_idempotent(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        request_fingerprint: str,
        payload: dict[str, Any],
        record_id: str | None = None,
    ) -> tuple[SyncCursorRecord, int]:
        """Insert or deduplicate a cursor record.

        Returns ``(record, 201)`` on new creation, ``(record, 200)`` on exact
        idempotent replay, or raises ``IdempotencyConflictError`` (409) if the
        same ``(tenant_id, idempotency_key)`` is reused with a different request
        fingerprint.
        """
        existing = self.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            stored_fp = existing.payload.get("request_fingerprint")
            if stored_fp == request_fingerprint:
                return existing, 200
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' already used with a different payload."
            )

        stored_payload = dict(payload)
        stored_payload["request_fingerprint"] = request_fingerprint
        payload_json = _canonical_json(stored_payload)
        audit_checksum = _compute_audit_checksum(stored_payload)
        now_iso = _utc_now_iso()
        rid = record_id or f"cur-{uuid.uuid4().hex[:16]}"

        with self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE} (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    audit_checksum,
                    now_iso,
                    now_iso,
                ),
            )
        record = SyncCursorRecord(
            id=rid,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=stored_payload,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        return record, 201

    def _row_to_record(self, row: sqlite3.Row) -> SyncCursorRecord:
        return SyncCursorRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def close(self) -> None:
        self._conn.close()


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    cursor_id: str,
    tenant_id: str,
    correlation_id: str,
    idempotency_key: str,
    operation: str,
    status: str,
    server_cursor: int,
    applied_count: int,
    conflict_count: int,
    lighthouse_pwa_score: int,
    degraded_fallback_used: bool,
    audit_checksum: str,
    storage_engine: str = "opfs",
    conflicts: Sequence[ConflictRecord] = (),
    push_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a CloudEvent conforming to ``com.aether.r13.offline_first_responsive_pwa_push_alerts.v1``."""
    return {
        "specversion": "1.0",
        "id": f"evt-{uuid.uuid4().hex}",
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "time": _utc_now_iso(),
        "subject": f"tenant/{tenant_id}/cursor/{cursor_id}",
        "tenantid": tenant_id,
        "correlationid": correlation_id,
        "idempotencykey": idempotency_key,
        "data": {
            "cursor_id": cursor_id,
            "tenant_id": tenant_id,
            "operation": operation,
            "status": status,
            "storage_engine": storage_engine,
            "server_cursor": server_cursor,
            "applied_count": applied_count,
            "conflict_count": conflict_count,
            "lighthouse_pwa_score": lighthouse_pwa_score,
            "degraded_fallback_used": degraded_fallback_used,
            "audit_checksum": audit_checksum,
            "conflicts": [c.to_dict() for c in conflicts],
            "push_receipt": push_receipt,
        },
    }


# ---------------------------------------------------------------------------
# Core Service Adapter (Explicit Dependency Injection)
# ---------------------------------------------------------------------------


class OfflineFirstResponsivePwaPushAlertsAdapter:
    """Canonical R13-F34 service adapter with explicit dependency injection."""

    def __init__(
        self,
        *,
        store: MobileSyncCursorStore,
        access_guard: AccessControlGuard | None = None,
        manifest_generator: PwaManifestGenerator | None = None,
        auditor: LighthousePwaAuditor | None = None,
        reconciler: OfflineMutationReconciler | None = None,
        push_dispatcher: VapidPushDispatcher | None = None,
        push_executor: ResilientPushExecutor | None = None,
        otel_buffer: OtelSpanRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
        http_session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._store = store
        self._access_guard = access_guard or AccessControlGuard()
        self._manifest_generator = manifest_generator or PwaManifestGenerator()
        self._auditor = auditor or LighthousePwaAuditor()
        self._reconciler = reconciler or OfflineMutationReconciler()
        self._push_dispatcher = push_dispatcher or VapidPushDispatcher()
        self._otel = otel_buffer or OtelSpanRingBuffer(capacity=1000)
        self._flags = feature_flags or FeatureFlags()
        self._owned_session: aiohttp.ClientSession | None = None
        self._external_session = http_session
        self._sse_events: dict[str, collections.deque[dict[str, Any]]] = {}

        if push_executor is not None:
            self._push_executor = push_executor
        else:
            self._push_executor = ResilientPushExecutor(
                transport=self._default_http_push_transport,
                enable_fallback=self._flags.enable_local_spool_fallback,
            )

    @property
    def store(self) -> MobileSyncCursorStore:
        return self._store

    @property
    def otel_buffer(self) -> OtelSpanRingBuffer:
        return self._otel

    @property
    def feature_flags(self) -> FeatureFlags:
        return self._flags

    @property
    def push_executor(self) -> ResilientPushExecutor:
        return self._push_executor

    @property
    def push_dispatcher(self) -> VapidPushDispatcher:
        return self._push_dispatcher

    async def _default_http_push_transport(
        self, url: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, str]:
        session = self._external_session
        if session is None:
            if self._owned_session is None or self._owned_session.closed:
                self._owned_session = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=5.0)
                )
            session = self._owned_session
        async with session.post(url, headers=headers, data=body) as resp:
            text = await resp.text()
            return resp.status, text

    def _record_sse_event(self, tenant_id: str, event: dict[str, Any]) -> None:
        queue = self._sse_events.setdefault(tenant_id, collections.deque(maxlen=200))
        queue.append(event)

    def get_sse_events(self, tenant_id: str, *, principal: Principal) -> list[dict[str, Any]]:
        self._access_guard.authorize(principal, "sync:read")
        if principal.tenant_id != tenant_id:
            raise NotFoundError("Tenant event stream not found.")
        return list(self._sse_events.get(tenant_id, ()))

    def get_manifest_and_audit(
        self,
        *,
        principal: Principal,
        https_enabled: bool = True,
        viewport_meta: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any], LighthouseAuditReport]:
        with self._otel.span(
            "r13_f34.manifest_generate",
            attributes={"tenant_id": principal.tenant_id},
        ):
            self._access_guard.authorize(principal, "manifest:read")
            manifest = self._manifest_generator.generate_manifest()
            sw = self._manifest_generator.generate_service_worker()
            report = self._auditor.audit(
                manifest,
                sw,
                https_enabled=https_enabled,
                viewport_meta=viewport_meta,
            )
            return manifest, sw, report

    def reconcile_offline_queue(
        self,
        *,
        principal: Principal,
        idempotency_key: str,
        correlation_id: str,
        raw_mutations: Sequence[Mapping[str, Any]],
        storage_engine: str = "opfs",
        client_base_cursor: int | None = None,
    ) -> tuple[SyncCursorRecord, dict[str, Any], int]:
        with self._otel.span(
            "r13_f34.sync_reconcile",
            attributes={
                "tenant_id": principal.tenant_id,
                "storage_engine": storage_engine,
                "mutation_count": len(raw_mutations),
            },
        ):
            self._access_guard.authorize(principal, "sync:write")
            if not idempotency_key.strip():
                raise ValidationError("Idempotency-Key header is required.")
            if storage_engine == "opfs" and not self._flags.enable_opfs_sync:
                storage_engine = "indexeddb"

            mutations = [OfflineMutation.from_dict(item) for item in raw_mutations]
            request_fingerprint = _compute_audit_checksum(
                {
                    "operation": "sync_reconcile",
                    "storage_engine": storage_engine,
                    "client_base_cursor": client_base_cursor,
                    "mutations": [
                        {
                            "client_seq": m.client_seq,
                            "op_type": m.op_type,
                            "entity_id": m.entity_id,
                            "vector_clock": m.vector_clock,
                            "client_timestamp_ms": m.client_timestamp_ms,
                            "client_id": m.client_id,
                            "payload": m.payload,
                        }
                        for m in mutations
                    ],
                }
            )

            existing = self._store.get_by_idempotency_key(
                principal.tenant_id, idempotency_key
            )
            if existing is not None:
                if existing.payload.get("request_fingerprint") == request_fingerprint:
                    return existing, existing.payload["cloudevent"], 200
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idempotency_key}' conflict with different sync payload."
                )

            latest_cursor, server_entities = self._store.get_latest_sync_state(
                principal.tenant_id
            )
            base_cursor = (
                max(latest_cursor, client_base_cursor)
                if client_base_cursor is not None
                else latest_cursor
            )
            result = self._reconciler.reconcile(
                base_server_cursor=base_cursor,
                server_entities=server_entities,
                mutations=mutations,
                storage_engine=storage_engine,
            )

            manifest = self._manifest_generator.generate_manifest()
            sw = self._manifest_generator.generate_service_worker()
            audit_report = self._auditor.audit(manifest, sw)

            status = "conflict_resolved" if result.conflicts else "reconciled"
            record_id = f"cur-{uuid.uuid4().hex[:16]}"
            preliminary_payload: dict[str, Any] = {
                "operation": "sync_reconcile",
                "reconciliation": result.to_dict(),
                "lighthouse_pwa_score": audit_report.score,
                "correlation_id": correlation_id,
            }
            audit_checksum = _compute_audit_checksum(preliminary_payload)
            cloudevent = build_cloudevent(
                cursor_id=record_id,
                tenant_id=principal.tenant_id,
                correlation_id=correlation_id,
                idempotency_key=idempotency_key,
                operation="sync_reconcile",
                status=status,
                server_cursor=result.new_server_cursor,
                applied_count=len(result.applied_mutations),
                conflict_count=len(result.conflicts),
                lighthouse_pwa_score=audit_report.score,
                degraded_fallback_used=False,
                audit_checksum=audit_checksum,
                storage_engine=storage_engine,
                conflicts=result.conflicts,
            )
            preliminary_payload["cloudevent"] = cloudevent

            record, http_status = self._store.save_idempotent(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                request_fingerprint=request_fingerprint,
                payload=preliminary_payload,
                record_id=record_id,
            )
            self._record_sse_event(
                principal.tenant_id,
                {
                    "event": "sync_progress",
                    "cursor_id": record.id,
                    "server_cursor": result.new_server_cursor,
                    "applied_count": len(result.applied_mutations),
                    "conflict_count": len(result.conflicts),
                    "status": status,
                    "cloudevent_type": CLOUDEVENT_TYPE,
                },
            )
            return record, cloudevent, http_status

    def get_cursor_record(
        self, *, principal: Principal, cursor_id: str
    ) -> SyncCursorRecord:
        with self._otel.span(
            "r13_f34.cursor_get",
            attributes={"tenant_id": principal.tenant_id, "cursor_id": cursor_id},
        ):
            self._access_guard.authorize(principal, "sync:read")
            record = self._store.get_by_id(principal.tenant_id, cursor_id)
            if record is None:
                # Uniform 404 prevents cross-tenant IDOR existence leaks.
                raise NotFoundError(f"Sync cursor '{cursor_id}' not found.")
            return record

    async def dispatch_push_alert(
        self,
        *,
        principal: Principal,
        idempotency_key: str,
        correlation_id: str,
        raw_subscription: Mapping[str, Any],
        raw_alert: Mapping[str, Any],
    ) -> tuple[SyncCursorRecord, dict[str, Any], int, StructuredErrorEnvelope | None]:
        with self._otel.span(
            "r13_f34.push_dispatch",
            attributes={"tenant_id": principal.tenant_id},
        ):
            self._access_guard.authorize(principal, "push:dispatch")
            if not self._flags.enable_vapid_push:
                raise ValidationError("VAPID Web Push dispatch is disabled by feature flag.")
            if not idempotency_key.strip():
                raise ValidationError("Idempotency-Key header is required.")

            subscription = PushSubscription.from_dict(raw_subscription)
            alert = PushAlertPayload.from_dict(raw_alert)
            envelope = self._push_dispatcher.build_signed_envelope(subscription, alert)

            request_fingerprint = _compute_audit_checksum(
                {
                    "operation": "push_dispatch",
                    "endpoint": envelope.endpoint,
                    "payload": envelope.sanitized_payload,
                    "ttl_seconds": alert.ttl_seconds,
                    "urgency": alert.urgency,
                }
            )
            existing = self._store.get_by_idempotency_key(
                principal.tenant_id, idempotency_key
            )
            if existing is not None:
                if existing.payload.get("request_fingerprint") == request_fingerprint:
                    err_dict = existing.payload.get("error_envelope")
                    err_env = (
                        StructuredErrorEnvelope(**err_dict)
                        if isinstance(err_dict, Mapping)
                        else None
                    )
                    return existing, existing.payload["cloudevent"], 200, err_env
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idempotency_key}' conflict with different push payload."
                )

            outcome = await self._push_executor.dispatch(
                tenant_id=principal.tenant_id,
                correlation_id=correlation_id,
                envelope=envelope,
            )

            latest_cursor, _ = self._store.get_latest_sync_state(principal.tenant_id)
            manifest = self._manifest_generator.generate_manifest()
            sw = self._manifest_generator.generate_service_worker()
            audit_report = self._auditor.audit(manifest, sw)

            if outcome.delivered:
                status = "push_dispatched"
                operation = "push_dispatch"
                receipt_status = "delivered"
            elif outcome.degraded_fallback_used:
                status = "queued_fallback"
                operation = "spool_fallback"
                receipt_status = "queued_fallback"
            else:
                status = "failed"
                operation = "push_dispatch"
                receipt_status = "rejected"

            push_receipt = {
                "endpoint_host": envelope.endpoint_host,
                "vapid_subject": envelope.vapid_subject,
                "status": receipt_status,
                "http_status": outcome.http_status,
                "spool_id": outcome.spool_item.spool_id if outcome.spool_item else None,
                "redacted_fields": list(envelope.redacted_fields),
            }

            record_id = f"psh-{uuid.uuid4().hex[:16]}"
            stored_payload: dict[str, Any] = {
                "operation": operation,
                "push_receipt": push_receipt,
                "sanitized_payload": envelope.sanitized_payload,
                "vapid_authorization_preview": envelope.headers["Authorization"].split(".")[0],
                "attempts": outcome.attempts,
                "fallback_latency_ms": outcome.fallback_latency_ms,
                "error_envelope": (
                    outcome.error_envelope.to_dict() if outcome.error_envelope else None
                ),
            }
            audit_checksum = _compute_audit_checksum(stored_payload)
            cloudevent = build_cloudevent(
                cursor_id=record_id,
                tenant_id=principal.tenant_id,
                correlation_id=correlation_id,
                idempotency_key=idempotency_key,
                operation=operation,
                status=status,
                server_cursor=latest_cursor,
                applied_count=1 if outcome.delivered else 0,
                conflict_count=0,
                lighthouse_pwa_score=audit_report.score,
                degraded_fallback_used=outcome.degraded_fallback_used,
                audit_checksum=audit_checksum,
                push_receipt=push_receipt,
            )
            stored_payload["cloudevent"] = cloudevent

            record, save_status = self._store.save_idempotent(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                request_fingerprint=request_fingerprint,
                payload=stored_payload,
                record_id=record_id,
            )
            self._record_sse_event(
                principal.tenant_id,
                {
                    "event": "push_status",
                    "cursor_id": record.id,
                    "status": status,
                    "endpoint_host": envelope.endpoint_host,
                    "degraded_fallback_used": outcome.degraded_fallback_used,
                    "cloudevent_type": CLOUDEVENT_TYPE,
                },
            )
            http_status = save_status if outcome.delivered else 503
            return record, cloudevent, http_status, outcome.error_envelope

    async def close(self) -> None:
        if self._owned_session is not None and not self._owned_session.closed:
            await self._owned_session.close()
        self._store.close()


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Web Application (Strict web.AppKey Usage)
# ---------------------------------------------------------------------------

ADAPTER_APP_KEY: web.AppKey[OfflineFirstResponsivePwaPushAlertsAdapter] = web.AppKey(
    "r13_f34_pwa_adapter", OfflineFirstResponsivePwaPushAlertsAdapter
)


def _extract_principal(request: web.Request) -> Principal:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject", "").strip()
    raw_roles = request.headers.get("X-Roles", "viewer")
    roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
    zed_token = request.headers.get("X-Zed-Token", "").strip()
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token,
    )


def _extract_correlation_id(request: web.Request) -> str:
    return request.headers.get("X-Correlation-Id", "").strip() or f"corr-{uuid.uuid4().hex[:12]}"


def _json_error(
    status: int,
    code: str,
    message: str,
    correlation_id: str,
    *,
    retryable: bool = False,
    degraded_fallback_used: bool = False,
    details: dict[str, Any] | None = None,
) -> web.Response:
    envelope = StructuredErrorEnvelope(
        code=code,
        retryable=retryable,
        degraded_fallback_used=degraded_fallback_used,
        correlation_id=correlation_id,
        details={"message": message, **(details or {})},
    )
    return web.json_response(envelope.to_dict(), status=status)


async def _handle_manifest(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        principal = _extract_principal(request)
        manifest, _sw, report = adapter.get_manifest_and_audit(principal=principal)
        return web.json_response(
            manifest,
            status=200,
            content_type="application/manifest+json",
            headers={
                "X-Lighthouse-PWA-Score": str(report.score),
                "X-Correlation-Id": correlation_id,
            },
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)


async def _handle_service_worker(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        principal = _extract_principal(request)
        _manifest, sw, report = adapter.get_manifest_and_audit(principal=principal)
        return web.Response(
            text=sw["script"],
            status=200,
            content_type=sw["content_type"],
            charset="utf-8",
            headers={
                "Service-Worker-Allowed": sw["scope"],
                "X-SW-Integrity-SHA256": sw["integrity_sha256"],
                "X-Lighthouse-PWA-Score": str(report.score),
                "X-Correlation-Id": correlation_id,
            },
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)


async def _handle_audit(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        principal = _extract_principal(request)
        manifest, sw, report = adapter.get_manifest_and_audit(principal=principal)
        return web.json_response(
            {
                "feature_id": FEATURE_ID,
                "audit": report.to_dict(),
                "manifest_name": manifest["name"],
                "service_worker_strategy": sw["strategy"],
                "correlation_id": correlation_id,
            },
            status=200,
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)


async def _handle_sync(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    try:
        principal = _extract_principal(request)
        body = await request.json()
        if not isinstance(body, Mapping):
            raise ValidationError("Request body must be a JSON object.")
        mutations = body.get("mutations")
        if not isinstance(mutations, list):
            raise ValidationError("'mutations' must be a JSON array.")
        storage_engine = str(body.get("storage_engine", "opfs"))
        client_base_cursor = body.get("client_base_cursor")
        if client_base_cursor is not None and (
            not isinstance(client_base_cursor, int) or isinstance(client_base_cursor, bool)
        ):
            raise ValidationError("'client_base_cursor' must be an integer.")

        record, cloudevent, http_status = adapter.reconcile_offline_queue(
            principal=principal,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            raw_mutations=mutations,
            storage_engine=storage_engine,
            client_base_cursor=client_base_cursor,
        )
        return web.json_response(
            {
                "cursor": record.to_dict(),
                "cloudevent": cloudevent,
            },
            status=http_status,
            headers={"X-Correlation-Id": correlation_id},
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)
    except IdempotencyConflictError as exc:
        return _json_error(409, "IDEMPOTENCY_CONFLICT", str(exc), correlation_id)
    except (ValidationError, json.JSONDecodeError) as exc:
        return _json_error(400, "VALIDATION_ERROR", str(exc), correlation_id)


async def _handle_get_cursor(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    cursor_id = request.match_info["cursor_id"]
    try:
        principal = _extract_principal(request)
        record = adapter.get_cursor_record(principal=principal, cursor_id=cursor_id)
        return web.json_response(
            {"cursor": record.to_dict()},
            status=200,
            headers={"X-Correlation-Id": correlation_id},
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)
    except NotFoundError as exc:
        return _json_error(404, "NOT_FOUND", str(exc), correlation_id)


async def _handle_push(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    try:
        principal = _extract_principal(request)
        body = await request.json()
        if not isinstance(body, Mapping):
            raise ValidationError("Request body must be a JSON object.")
        subscription = body.get("subscription")
        alert = body.get("alert")
        if not isinstance(subscription, Mapping) or not isinstance(alert, Mapping):
            raise ValidationError("Request requires 'subscription' and 'alert' objects.")

        record, cloudevent, http_status, error_envelope = await adapter.dispatch_push_alert(
            principal=principal,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            raw_subscription=subscription,
            raw_alert=alert,
        )
        if error_envelope is not None and http_status == 503:
            payload = error_envelope.to_dict()
            payload["cursor_id"] = record.id
            payload["cloudevent"] = cloudevent
            return web.json_response(
                payload,
                status=503,
                headers={"X-Correlation-Id": correlation_id},
            )
        return web.json_response(
            {
                "cursor": record.to_dict(),
                "cloudevent": cloudevent,
            },
            status=http_status,
            headers={"X-Correlation-Id": correlation_id},
        )
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)
    except SSRFValidationError as exc:
        return _json_error(400, "SSRF_BLOCKED", str(exc), correlation_id)
    except IdempotencyConflictError as exc:
        return _json_error(409, "IDEMPOTENCY_CONFLICT", str(exc), correlation_id)
    except (ValidationError, json.JSONDecodeError) as exc:
        return _json_error(400, "VALIDATION_ERROR", str(exc), correlation_id)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _extract_correlation_id(request)
    try:
        principal = _extract_principal(request)
        events = adapter.get_sse_events(principal.tenant_id, principal=principal)
    except AuthorizationError as exc:
        return _json_error(exc.status, "AUTH_DENIED", str(exc), correlation_id)
    except NotFoundError as exc:
        return _json_error(404, "NOT_FOUND", str(exc), correlation_id)

    if not adapter.feature_flags.enable_sse_progress:
        return _json_error(
            503, "SSE_DISABLED", "SSE progress streaming is disabled.", correlation_id
        )

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": correlation_id,
        },
    )
    await response.prepare(request)
    ready_frame = (
        f"event: stream_ready\n"
        f"data: {_canonical_json({'feature_id': FEATURE_ID, 'tenant_id': principal.tenant_id, 'queued_events': len(events)})}\n\n"
    )
    await response.write(ready_frame.encode("utf-8"))

    for idx, evt in enumerate(events, start=1):
        event_name = str(evt.get("event", "progress"))
        frame = f"id: {idx}\nevent: {event_name}\ndata: {_canonical_json(evt)}\n\n"
        await response.write(frame.encode("utf-8"))

    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER,
            "contract_family": CONTRACT_FAMILY,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "circuit_state": adapter.push_executor.circuit_breaker.state,
            "spool_depth": len(adapter.push_executor.spool),
            "otel_buffered_spans": len(adapter.otel_buffer),
            "feature_flags": adapter.feature_flags.to_dict(),
        },
        status=200,
    )


def create_pwa_push_app(
    adapter: OfflineFirstResponsivePwaPushAlertsAdapter,
) -> web.Application:
    """Create the aiohttp web Application for Feature R13-F34."""
    app = web.Application()
    app[ADAPTER_APP_KEY] = adapter

    app.router.add_get(f"{API_BASE_PATH}/manifest.webmanifest", _handle_manifest)
    app.router.add_get(f"{API_BASE_PATH}/sw.js", _handle_service_worker)
    app.router.add_get(f"{API_BASE_PATH}/audit", _handle_audit)
    app.router.add_post(f"{API_BASE_PATH}/sync", _handle_sync)
    app.router.add_get(f"{API_BASE_PATH}/cursors/{{cursor_id}}", _handle_get_cursor)
    app.router.add_post(f"{API_BASE_PATH}/push", _handle_push)
    app.router.add_get(f"{API_BASE_PATH}/events/stream", _handle_sse_stream)
    app.router.add_get(f"{API_BASE_PATH}/health", _handle_health)

    async def _cleanup(application: web.Application) -> None:
        await application[ADAPTER_APP_KEY].close()

    app.on_cleanup.append(_cleanup)
    return app
