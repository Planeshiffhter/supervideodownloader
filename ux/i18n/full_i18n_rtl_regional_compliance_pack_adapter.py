"""Feature R13-F33: Full i18n, RTL & Regional Compliance Pack.

Canonical-Owner (`R13`, `Core-Unique` `internal.core.v1`) self-contained adapter
providing:
- Compile-time ICU MessageFormat extractor, validator, and formatter
  (plural, select, named placeholders, nested branches).
- BCP-47 locale normalization and fallback chain resolution (`ar-SA -> ar -> en`,
  `bn-IN -> bn -> en`).
- Automatic RTL layout direction (`dir="rtl"`) and logical CSS/UI metadata for
  RTL scripts (`ar`, `he`, `fa`, `ur`, `ps`, `dv`).
- Regional compliance policy packs (`GDPR`, `DPDP-IN`, `CCPA`, `LGPD`, `DEFAULT`).
- Compact gzip bundle compiler enforcing `< 15KB` gzipped per locale SLA.
- `[SES-1]` SQLite tenant-isolated persistence (`supervideodownloader_i18n_override_bundles_f33`),
  `Idempotency-Key` deduplication (201/200/409), cross-tenant IDOR protection (404),
  SSRF validation on remote translation memory/CDN URLs, and standalone RBAC
  with a 60s `ZedToken` read cache and fail-closed writes.
- `[SES-2]` Circuit breaker (5 failures / 30s), 3 jittered retries on 429/5xx,
  structured `CORE_PROVIDER_UNAVAILABLE` error envelope, and `<500ms` local
  `en`/`bn`/`hi`/`ar` fallback catalog.
- `[SES-3]` Non-blocking OTel span emitter (1000-event ring buffer) and static
  feature flags.
- aiohttp REST + SSE progress streaming API.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import ipaddress
import json
import random
import re
import socket
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F33"
OWNER_ID = "R13"
OWNERSHIP_MODE = "CANONICAL-OWNER"
CONTRACT_TIER = "Core-Unique"
CONTRACT_VERSION = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.full_i18n_rtl_regional_compliance_pack.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13-f33/i18n-compliance"
ENDPOINT_PATH = "/api/v2/supervideodownloader/full-i18n-rtl-regional-compliance-pack"
SQLITE_TABLE = "supervideodownloader_i18n_override_bundles_f33"

MAX_GZIP_BUNDLE_BYTES = 15 * 1024  # Strictly < 15KB (15,360 bytes)
FALLBACK_SLA_MS = 500.0
DEFAULT_ZED_TOKEN_TTL_SECONDS = 60.0
DEFAULT_CB_FAILURE_THRESHOLD = 5
DEFAULT_CB_RECOVERY_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_OTEL_RING_BUFFER_SIZE = 1000

RTL_PRIMARY_SUBTAGS: frozenset[str] = frozenset({"ar", "he", "fa", "ur", "ps", "dv"})

_VALID_ICU_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VALID_SELECT_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_VALID_PLURAL_EXACT_RE = re.compile(r"^=\d+$")
_VALID_PLURAL_KEYWORDS: frozenset[str] = frozenset(
    {"zero", "one", "two", "few", "many", "other"}
)
_SUPPORTED_SIMPLE_FORMATS: frozenset[str] = frozenset({"number", "date", "time"})

_BCP47_PRIMARY_RE = re.compile(r"^[A-Za-z]{2,3}$")
_BCP47_SCRIPT_RE = re.compile(r"^[A-Za-z]{4}$")
_BCP47_REGION_RE = re.compile(r"^([A-Za-z]{2}|[0-9]{3})$")
_BCP47_VARIANT_RE = re.compile(r"^[A-Za-z0-9]{4,8}$")

_RETRYABLE_HTTP_STATUSES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

_BLOCKED_SSRF_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)
_BLOCKED_SSRF_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class I18nComplianceError(Exception):
    """Base exception for R13-F33 i18n, RTL & regional compliance errors."""


class ICUSyntaxError(I18nComplianceError):
    """Raised when an ICU MessageFormat pattern is malformed."""


class LocaleValidationError(I18nComplianceError):
    """Raised when a BCP-47 locale tag is invalid."""


class BundleSizeSlaError(I18nComplianceError):
    """Raised when a compiled gzipped locale bundle violates the < 15KB SLA."""


class SSRFValidationError(I18nComplianceError):
    """Raised when a remote translation memory or CDN URL fails SSRF checks."""


class IdempotencyConflictError(I18nComplianceError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class NotFoundOrForbiddenError(I18nComplianceError):
    """Raised when a bundle does not exist or belongs to another tenant (404)."""


class AuthorizationError(I18nComplianceError):
    """Raised when standalone RBAC authorization fails (403)."""


class UpstreamProviderError(I18nComplianceError):
    """Raised when a remote translation memory provider fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


# ---------------------------------------------------------------------------
# Frozen Dataclasses (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F33 ([SES-3])."""

    enable_icu_compiler: bool = True
    enable_rtl_metadata: bool = True
    enable_regional_compliance: bool = True
    enable_remote_tm_sync: bool = True
    enable_sse_streaming: bool = True
    strict_gzip_sla: bool = True


@dataclass(frozen=True, slots=True)
class ParsedICUMessage:
    """Validated compile-time ICU message metadata."""

    key: str
    raw_pattern: str
    placeholders: tuple[str, ...]
    plural_vars: tuple[str, ...]
    select_vars: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RtlLayoutMetadata:
    """Directionality and logical CSS/UI metadata for a locale."""

    direction: str
    is_rtl: bool
    writing_mode: str
    text_align_start: str
    text_align_end: str
    margin_inline_start: str
    margin_inline_end: str
    mirror_directional_icons: bool


@dataclass(frozen=True, slots=True)
class RegionalCompliancePolicy:
    """Regional privacy and consent compliance policy pack."""

    framework: str
    region: str
    consent_required: bool
    explicit_opt_in: bool
    data_retention_days: int
    right_to_erasure: bool
    data_localization_required: bool
    dpo_contact_required: bool
    cookie_banner_mode: str
    age_of_consent: int


@dataclass(frozen=True, slots=True)
class CompiledLocaleBundle:
    """Result of compiling an ICU message catalog into a compact gzip bundle."""

    locale: str
    fallback_chain: tuple[str, ...]
    rtl: RtlLayoutMetadata
    compliance: RegionalCompliancePolicy
    messages: Mapping[str, str]
    extracted_placeholders: Mapping[str, tuple[str, ...]]
    raw_bytes: int
    gzip_bytes: int
    gzip_b64: str
    sha256_checksum: str
    sla_compliant: bool
    degraded_fallback_used: bool


@dataclass(frozen=True, slots=True)
class BundleRecord:
    """SQLite persistence record for `supervideodownloader_i18n_override_bundles_f33`."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Non-blocking OpenTelemetry-compatible span event."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time: str
    end_time: str
    duration_ms: float
    attributes: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """[SES-2] Structured error envelope for provider unavailability."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class ZedTokenCacheEntry:
    """60-second read authorization cache entry keyed by ZedToken."""

    tenant_id: str
    subject: str
    action: str
    zed_token: str
    allowed: bool
    expires_at: float


# ---------------------------------------------------------------------------
# Bundled Local Fallback Catalog (en / bn / hi / ar) — <500ms Offline Fallback
# ---------------------------------------------------------------------------

BUNDLED_FALLBACK_CATALOG: dict[str, dict[str, str]] = {
    "en": {
        "app.title": "SuperVideoDownloader",
        "download.queue": "{count, plural, =0 {No active downloads} one {# active download} other {# active downloads}}",
        "download.owner": "{gender, select, female {Saved to her library} male {Saved to his library} other {Saved to their library}}",
        "download.ready": "Video {title} is ready for offline playback.",
        "compliance.consent_banner": "Manage your {framework} privacy and data retention preferences.",
        "ui.direction_label": "Left-to-Right layout active.",
    },
    "bn": {
        "app.title": "সুপারভিডিওডাউনলোডার",
        "download.queue": "{count, plural, =0 {কোনো সক্রিয় ডাউনলোড নেই} one {#টি সক্রিয় ডাউনলোড} other {#টি সক্রিয় ডাউনলোড}}",
        "download.owner": "{gender, select, female {তাঁর লাইব্রেরিতে সংরক্ষিত} male {তাঁর লাইব্রেরিতে সংরক্ষিত} other {লাইব্রেরিতে সংরক্ষিত}}",
        "download.ready": "{title} ভিডিওটি অফলাইনে দেখার জন্য প্রস্তুত।",
        "compliance.consent_banner": "আপনার {framework} গোপনীয়তা এবং ডেটা সংরক্ষণ পছন্দ পরিচালনা করুন।",
        "ui.direction_label": "বাম-থেকে-ডান লেআউট সক্রিয়।",
    },
    "hi": {
        "app.title": "सुपरवीडियोडाउनलोडर",
        "download.queue": "{count, plural, =0 {कोई सक्रिय डाउनलोड नहीं} one {# सक्रिय डाउनलोड} other {# सक्रिय डाउनलोड}}",
        "download.owner": "{gender, select, female {उनकी लाइब्रेरी में सहेजा गया} male {उनकी लाइब्रेरी में सहेजा गया} other {लाइब्रेरी में सहेजा गया}}",
        "download.ready": "वीडियो {title} ऑफ़लाइन प्लेबैक के लिए तैयार है।",
        "compliance.consent_banner": "अपनी {framework} गोपनीयता और डेटा प्रतिधारण प्राथमिकताएं प्रबंधित करें।",
        "ui.direction_label": "बाएं-से-दाएं लेआउट सक्रिय है।",
    },
    "ar": {
        "app.title": "سوبر فيديو داونلودر",
        "download.queue": "{count, plural, =0 {لا توجد تنزيلات نشطة} one {تنزيل نشط واحد} two {تنزيلان نشطان} few {# تنزيلات نشطة} many {# تنزيلاً نشطاً} other {# تنزيل نشط}}",
        "download.owner": "{gender, select, female {تم الحفظ في مكتبتها} male {تم الحفظ في مكتبته} other {تم الحفظ في المكتبة}}",
        "download.ready": "الفيديو {title} جاهز للتشغيل دون اتصال.",
        "compliance.consent_banner": "إدارة تفضيلات الخصوصية والاحتفاظ بالبيانات وفقاً لـ {framework}.",
        "ui.direction_label": "تخطيط من اليمين إلى اليسار نشط.",
    },
}

# ---------------------------------------------------------------------------
# Regional Compliance Policy Packs
# ---------------------------------------------------------------------------

_GDPR_REGIONS: frozenset[str] = frozenset(
    {
        "AT",
        "BE",
        "BG",
        "HR",
        "CY",
        "CZ",
        "DK",
        "EE",
        "EU",
        "FI",
        "FR",
        "GB",
        "DE",
        "GR",
        "HU",
        "IE",
        "IS",
        "IT",
        "LI",
        "LT",
        "LU",
        "LV",
        "MT",
        "NL",
        "NO",
        "PL",
        "PT",
        "RO",
        "SE",
        "SI",
        "SK",
        "ES",
    }
)

_DEFAULT_REGION_BY_LANGUAGE: dict[str, str] = {
    "hi": "IN",
    "bn": "IN",
    "ta": "IN",
    "te": "IN",
    "mr": "IN",
    "de": "DE",
    "fr": "FR",
    "es": "ES",
    "it": "IT",
    "nl": "NL",
    "pl": "PL",
    "sv": "SE",
    "ar": "SA",
    "he": "IL",
    "fa": "IR",
    "ur": "PK",
    "en": "US",
}


def normalize_bcp47(locale: str) -> str:
    """Validate and canonicalize a BCP-47 locale tag (e.g., `ar_sa` -> `ar-SA`)."""
    if not isinstance(locale, str) or not locale.strip():
        raise LocaleValidationError("Locale must be a non-empty BCP-47 string.")

    raw_parts = [p for p in locale.strip().replace("_", "-").split("-") if p]
    if not raw_parts:
        raise LocaleValidationError(f"Invalid BCP-47 locale: {locale!r}")

    primary = raw_parts[0]
    if not _BCP47_PRIMARY_RE.match(primary):
        raise LocaleValidationError(f"Invalid BCP-47 primary language subtag: {primary!r}")

    normalized: list[str] = [primary.lower()]
    idx = 1

    if idx < len(raw_parts) and _BCP47_SCRIPT_RE.match(raw_parts[idx]):
        normalized.append(raw_parts[idx].title())
        idx += 1

    if idx < len(raw_parts) and _BCP47_REGION_RE.match(raw_parts[idx]):
        normalized.append(raw_parts[idx].upper())
        idx += 1

    while idx < len(raw_parts):
        part = raw_parts[idx]
        if not _BCP47_VARIANT_RE.match(part):
            raise LocaleValidationError(
                f"Invalid BCP-47 subtag {part!r} in locale {locale!r}"
            )
        normalized.append(part.lower())
        idx += 1

    return "-".join(normalized)


def compute_fallback_chain(locale: str, default_locale: str = "en") -> tuple[str, ...]:
    """Compute BCP-47 fallback chain (e.g., `ar-SA` -> `('ar-SA', 'ar', 'en')`)."""
    canonical = normalize_bcp47(locale)
    canonical_default = normalize_bcp47(default_locale)

    parts = canonical.split("-")
    chain: list[str] = []
    for length in range(len(parts), 0, -1):
        candidate = "-".join(parts[:length])
        if candidate not in chain:
            chain.append(candidate)

    if canonical_default not in chain:
        chain.append(canonical_default)

    return tuple(chain)


def resolve_rtl_metadata(locale: str) -> RtlLayoutMetadata:
    """Determine RTL/LTR directionality and logical CSS/UI metadata."""
    canonical = normalize_bcp47(locale)
    primary = canonical.split("-", 1)[0]
    is_rtl = primary in RTL_PRIMARY_SUBTAGS
    if is_rtl:
        return RtlLayoutMetadata(
            direction="rtl",
            is_rtl=True,
            writing_mode="horizontal-tb",
            text_align_start="right",
            text_align_end="left",
            margin_inline_start="margin-right",
            margin_inline_end="margin-left",
            mirror_directional_icons=True,
        )
    return RtlLayoutMetadata(
        direction="ltr",
        is_rtl=False,
        writing_mode="horizontal-tb",
        text_align_start="left",
        text_align_end="right",
        margin_inline_start="margin-left",
        margin_inline_end="margin-right",
        mirror_directional_icons=False,
    )


def resolve_compliance_policy(
    locale: str,
    region_override: str | None = None,
) -> RegionalCompliancePolicy:
    """Attach regional compliance policy pack (`GDPR`, `DPDP-IN`, `CCPA`, `LGPD`, `DEFAULT`)."""
    canonical = normalize_bcp47(locale)
    parts = canonical.split("-")
    primary = parts[0]

    extracted_region: str | None = None
    for part in parts[1:]:
        if _BCP47_REGION_RE.match(part):
            extracted_region = part.upper()
            break

    region = (
        region_override.strip().upper()
        if region_override and region_override.strip()
        else extracted_region or _DEFAULT_REGION_BY_LANGUAGE.get(primary, "GLOBAL")
    )

    if region in _GDPR_REGIONS or region == "GDPR":
        return RegionalCompliancePolicy(
            framework="GDPR",
            region=region,
            consent_required=True,
            explicit_opt_in=True,
            data_retention_days=365,
            right_to_erasure=True,
            data_localization_required=False,
            dpo_contact_required=True,
            cookie_banner_mode="opt_in_granular",
            age_of_consent=16,
        )

    if region in {"IN", "DPDP-IN"}:
        return RegionalCompliancePolicy(
            framework="DPDP-IN",
            region="IN",
            consent_required=True,
            explicit_opt_in=True,
            data_retention_days=180,
            right_to_erasure=True,
            data_localization_required=True,
            dpo_contact_required=True,
            cookie_banner_mode="notice_and_consent_multilingual",
            age_of_consent=18,
        )

    if region in {"US", "US-CA", "CA-US", "CCPA"}:
        return RegionalCompliancePolicy(
            framework="CCPA",
            region=region if region != "CCPA" else "US-CA",
            consent_required=False,
            explicit_opt_in=False,
            data_retention_days=365,
            right_to_erasure=True,
            data_localization_required=False,
            dpo_contact_required=False,
            cookie_banner_mode="opt_out_do_not_sell",
            age_of_consent=16,
        )

    if region in {"BR", "LGPD"}:
        return RegionalCompliancePolicy(
            framework="LGPD",
            region="BR",
            consent_required=True,
            explicit_opt_in=True,
            data_retention_days=365,
            right_to_erasure=True,
            data_localization_required=False,
            dpo_contact_required=True,
            cookie_banner_mode="opt_in_explicit",
            age_of_consent=18,
        )

    return RegionalCompliancePolicy(
        framework="DEFAULT",
        region=region,
        consent_required=True,
        explicit_opt_in=False,
        data_retention_days=365,
        right_to_erasure=True,
        data_localization_required=False,
        dpo_contact_required=False,
        cookie_banner_mode="notice_only",
        age_of_consent=13,
    )


# ---------------------------------------------------------------------------
# Compile-Time ICU MessageFormat Extractor, Validator & Formatter
# ---------------------------------------------------------------------------


def _plural_category(value: int | float, locale: str) -> str:
    """Compute CLDR cardinal plural category for supported locales."""
    primary = normalize_bcp47(locale).split("-", 1)[0]
    abs_val = abs(value)
    is_int = float(abs_val).is_integer()
    int_val = int(abs_val)

    if primary == "ar":
        if abs_val == 0:
            return "zero"
        if abs_val == 1:
            return "one"
        if abs_val == 2:
            return "two"
        if is_int:
            mod100 = int_val % 100
            if 3 <= mod100 <= 10:
                return "few"
            if 11 <= mod100 <= 99:
                return "many"
        return "other"

    if primary in {"hi", "bn", "fr"}:
        if 0 <= abs_val <= 1:
            return "one"
        return "other"

    if abs_val == 1:
        return "one"
    return "other"


class ICUMessageCompiler:
    """Recursive-descent ICU MessageFormat parser, validator, and formatter."""

    def parse(self, pattern: str) -> tuple[dict[str, Any], ...]:
        """Parse an ICU pattern into an immutable AST tuple, raising ICUSyntaxError if invalid."""
        if not isinstance(pattern, str):
            raise ICUSyntaxError("ICU pattern must be a string.")
        nodes, pos = self._parse_nodes(pattern, 0, stop_on_close_brace=False)
        if pos != len(pattern):
            raise ICUSyntaxError(f"Unexpected character at position {pos} in ICU pattern.")
        return tuple(nodes)

    def extract_and_validate(
        self,
        messages: Mapping[str, str],
    ) -> dict[str, ParsedICUMessage]:
        """Compile-time extract and validate all ICU messages in a catalog."""
        extracted: dict[str, ParsedICUMessage] = {}
        for key, pattern in messages.items():
            if not isinstance(key, str) or not key.strip():
                raise ICUSyntaxError("Message key must be a non-empty string.")
            ast_nodes = self.parse(pattern)
            placeholders: list[str] = []
            plural_vars: list[str] = []
            select_vars: list[str] = []
            self._collect_vars(ast_nodes, placeholders, plural_vars, select_vars)
            extracted[key] = ParsedICUMessage(
                key=key,
                raw_pattern=pattern,
                placeholders=tuple(dict.fromkeys(placeholders)),
                plural_vars=tuple(dict.fromkeys(plural_vars)),
                select_vars=tuple(dict.fromkeys(select_vars)),
            )
        return extracted

    def format_message(
        self,
        pattern: str,
        params: Mapping[str, Any] | None = None,
        *,
        locale: str = "en",
    ) -> str:
        """Format an ICU MessageFormat pattern with locale-aware plural/select rules."""
        canonical_locale = normalize_bcp47(locale)
        ast_nodes = self.parse(pattern)
        return self._render_nodes(
            ast_nodes,
            params or {},
            canonical_locale,
            active_plural_value=None,
        )

    def _parse_nodes(
        self,
        text: str,
        pos: int,
        *,
        stop_on_close_brace: bool,
    ) -> tuple[list[dict[str, Any]], int]:
        nodes: list[dict[str, Any]] = []
        buf: list[str] = []
        length = len(text)

        while pos < length:
            ch = text[pos]
            if ch == "'":
                if pos + 1 < length and text[pos + 1] == "'":
                    buf.append("'")
                    pos += 2
                    continue
                if pos + 1 < length and text[pos + 1] in {"{", "}", "#"}:
                    pos += 1
                    while pos < length:
                        if text[pos] == "'":
                            if pos + 1 < length and text[pos + 1] == "'":
                                buf.append("'")
                                pos += 2
                            else:
                                pos += 1
                                break
                        else:
                            buf.append(text[pos])
                            pos += 1
                    continue
                buf.append("'")
                pos += 1
                continue

            if ch == "{":
                if buf:
                    nodes.append({"type": "literal", "value": "".join(buf)})
                    buf.clear()
                arg_node, pos = self._parse_argument(text, pos + 1)
                nodes.append(arg_node)
                continue

            if ch == "}":
                if not stop_on_close_brace:
                    raise ICUSyntaxError(
                        f"Unmatched closing brace '}}' at position {pos}."
                    )
                if buf:
                    nodes.append({"type": "literal", "value": "".join(buf)})
                    buf.clear()
                return nodes, pos

            if ch == "#":
                if buf:
                    nodes.append({"type": "literal", "value": "".join(buf)})
                    buf.clear()
                nodes.append({"type": "pound"})
                pos += 1
                continue

            buf.append(ch)
            pos += 1

        if stop_on_close_brace:
            raise ICUSyntaxError("Unclosed opening brace '{' in ICU pattern.")

        if buf:
            nodes.append({"type": "literal", "value": "".join(buf)})
        return nodes, pos

    def _skip_ws(self, text: str, pos: int) -> int:
        length = len(text)
        while pos < length and text[pos].isspace():
            pos += 1
        return pos

    def _parse_argument(self, text: str, pos: int) -> tuple[dict[str, Any], int]:
        length = len(text)
        pos = self._skip_ws(text, pos)

        start = pos
        while pos < length and text[pos] not in {",", "}", "{"} and not text[pos].isspace():
            pos += 1
        var_name = text[start:pos]
        if not var_name or not _VALID_ICU_IDENT_RE.match(var_name):
            raise ICUSyntaxError(f"Invalid ICU variable name {var_name!r} at position {start}.")

        pos = self._skip_ws(text, pos)
        if pos >= length:
            raise ICUSyntaxError(f"Unclosed ICU placeholder '{{{var_name}}}'.")

        if text[pos] == "}":
            return {"type": "placeholder", "name": var_name}, pos + 1

        if text[pos] != ",":
            raise ICUSyntaxError(
                f"Expected ',' or '}}' after variable {var_name!r} at position {pos}."
            )

        pos = self._skip_ws(text, pos + 1)
        fmt_start = pos
        while pos < length and text[pos] not in {",", "}", "{"} and not text[pos].isspace():
            pos += 1
        fmt_type = text[fmt_start:pos]
        if not fmt_type:
            raise ICUSyntaxError(f"Missing ICU format type for variable {var_name!r}.")

        pos = self._skip_ws(text, pos)

        if fmt_type in _SUPPORTED_SIMPLE_FORMATS:
            style: str | None = None
            if pos < length and text[pos] == ",":
                pos = self._skip_ws(text, pos + 1)
                style_start = pos
                while pos < length and text[pos] != "}":
                    if text[pos] == "{":
                        raise ICUSyntaxError(
                            f"Unexpected '{{' in {fmt_type} style at position {pos}."
                        )
                    pos += 1
                style = text[style_start:pos].strip()
                if not style:
                    raise ICUSyntaxError(f"Empty style for {fmt_type} variable {var_name!r}.")
            if pos >= length or text[pos] != "}":
                raise ICUSyntaxError(f"Unclosed {fmt_type} argument for variable {var_name!r}.")
            return {
                "type": "formatted",
                "name": var_name,
                "format": fmt_type,
                "style": style,
            }, pos + 1

        if fmt_type not in {"plural", "select"}:
            raise ICUSyntaxError(
                f"Unsupported ICU format type {fmt_type!r} for variable {var_name!r}."
            )

        if pos >= length or text[pos] != ",":
            raise ICUSyntaxError(
                f"Expected ',' after '{fmt_type}' for variable {var_name!r}."
            )
        pos += 1

        options: dict[str, tuple[dict[str, Any], ...]] = {}
        while True:
            pos = self._skip_ws(text, pos)
            if pos >= length:
                raise ICUSyntaxError(f"Unclosed '{fmt_type}' block for variable {var_name!r}.")
            if text[pos] == "}":
                pos += 1
                break

            key_start = pos
            while pos < length and text[pos] not in {"{", "}"} and not text[pos].isspace():
                pos += 1
            option_key = text[key_start:pos]
            if not option_key:
                raise ICUSyntaxError(
                    f"Missing selector key in '{fmt_type}' block at position {key_start}."
                )

            if fmt_type == "plural":
                if (
                    option_key not in _VALID_PLURAL_KEYWORDS
                    and not _VALID_PLURAL_EXACT_RE.match(option_key)
                ):
                    raise ICUSyntaxError(
                        f"Invalid plural selector {option_key!r} for variable {var_name!r}."
                    )
            else:
                if not _VALID_SELECT_KEY_RE.match(option_key):
                    raise ICUSyntaxError(
                        f"Invalid select selector {option_key!r} for variable {var_name!r}."
                    )

            if option_key in options:
                raise ICUSyntaxError(
                    f"Duplicate '{fmt_type}' selector {option_key!r} for variable {var_name!r}."
                )

            pos = self._skip_ws(text, pos)
            if pos >= length or text[pos] != "{":
                raise ICUSyntaxError(
                    f"Expected '{{' after selector {option_key!r} at position {pos}."
                )
            branch_nodes, pos = self._parse_nodes(text, pos + 1, stop_on_close_brace=True)
            if pos >= length or text[pos] != "}":
                raise ICUSyntaxError(
                    f"Unclosed branch for selector {option_key!r} in '{fmt_type}'."
                )
            pos += 1
            options[option_key] = tuple(branch_nodes)

        if "other" not in options:
            raise ICUSyntaxError(
                f"ICU '{fmt_type}' block for variable {var_name!r} must include an 'other' clause."
            )

        return {
            "type": fmt_type,
            "name": var_name,
            "options": options,
        }, pos

    def _collect_vars(
        self,
        nodes: tuple[dict[str, Any], ...],
        placeholders: list[str],
        plural_vars: list[str],
        select_vars: list[str],
    ) -> None:
        for node in nodes:
            node_type = node["type"]
            if node_type in {"placeholder", "formatted"}:
                placeholders.append(node["name"])
            elif node_type == "plural":
                placeholders.append(node["name"])
                plural_vars.append(node["name"])
                for branch in node["options"].values():
                    self._collect_vars(branch, placeholders, plural_vars, select_vars)
            elif node_type == "select":
                placeholders.append(node["name"])
                select_vars.append(node["name"])
                for branch in node["options"].values():
                    self._collect_vars(branch, placeholders, plural_vars, select_vars)

    def _render_nodes(
        self,
        nodes: tuple[dict[str, Any], ...],
        params: Mapping[str, Any],
        locale: str,
        *,
        active_plural_value: int | float | None,
    ) -> str:
        output: list[str] = []
        for node in nodes:
            node_type = node["type"]
            if node_type == "literal":
                output.append(node["value"])
            elif node_type == "pound":
                if active_plural_value is None:
                    output.append("#")
                elif float(active_plural_value).is_integer():
                    output.append(str(int(active_plural_value)))
                else:
                    output.append(str(active_plural_value))
            elif node_type in {"placeholder", "formatted"}:
                name = node["name"]
                if name not in params:
                    raise ICUSyntaxError(f"Missing required ICU parameter: {name!r}")
                output.append(str(params[name]))
            elif node_type == "plural":
                name = node["name"]
                if name not in params:
                    raise ICUSyntaxError(f"Missing required ICU plural parameter: {name!r}")
                raw_val = params[name]
                if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                    raise ICUSyntaxError(
                        f"ICU plural parameter {name!r} must be numeric, got {type(raw_val).__name__}."
                    )
                options: dict[str, tuple[dict[str, Any], ...]] = node["options"]
                exact_key = f"={int(raw_val)}" if float(raw_val).is_integer() else None
                if exact_key and exact_key in options:
                    chosen = options[exact_key]
                else:
                    category = _plural_category(raw_val, locale)
                    chosen = options.get(category, options["other"])
                output.append(
                    self._render_nodes(
                        chosen,
                        params,
                        locale,
                        active_plural_value=raw_val,
                    )
                )
            elif node_type == "select":
                name = node["name"]
                if name not in params:
                    raise ICUSyntaxError(f"Missing required ICU select parameter: {name!r}")
                selector = str(params[name])
                options = node["options"]
                chosen = options.get(selector, options["other"])
                output.append(
                    self._render_nodes(
                        chosen,
                        params,
                        locale,
                        active_plural_value=active_plural_value,
                    )
                )
        return "".join(output)


# ---------------------------------------------------------------------------
# Compact Gzip Bundle Compiler (< 15KB SLA)
# ---------------------------------------------------------------------------


def compile_locale_bundle(
    locale: str,
    *,
    override_messages: Mapping[str, str] | None = None,
    region_override: str | None = None,
    compiler: ICUMessageCompiler | None = None,
    flags: FeatureFlags | None = None,
    degraded_fallback_used: bool = False,
) -> CompiledLocaleBundle:
    """Compile a locale bundle with ICU validation, RTL metadata, compliance pack & gzip SLA."""
    active_flags = flags or FeatureFlags()
    icu = compiler or ICUMessageCompiler()

    canonical = normalize_bcp47(locale)
    fallback_chain = compute_fallback_chain(canonical)
    rtl = resolve_rtl_metadata(canonical)
    compliance = resolve_compliance_policy(canonical, region_override=region_override)

    merged_messages: dict[str, str] = {}
    for candidate_locale in reversed(fallback_chain):
        catalog = BUNDLED_FALLBACK_CATALOG.get(candidate_locale)
        if catalog:
            merged_messages.update(catalog)

    if override_messages:
        for k, v in override_messages.items():
            merged_messages[k] = v

    extracted_placeholders: dict[str, tuple[str, ...]] = {}
    if active_flags.enable_icu_compiler:
        parsed_map = icu.extract_and_validate(merged_messages)
        extracted_placeholders = {
            k: parsed.placeholders for k, parsed in parsed_map.items()
        }

    bundle_payload = {
        "locale": canonical,
        "fallback_chain": list(fallback_chain),
        "rtl": asdict(rtl) if active_flags.enable_rtl_metadata else {"direction": "ltr", "is_rtl": False},
        "compliance": asdict(compliance) if active_flags.enable_regional_compliance else None,
        "messages": merged_messages,
    }
    raw_json_bytes = json.dumps(
        bundle_payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    gzipped_bytes = gzip.compress(raw_json_bytes, compresslevel=9, mtime=0)
    gzip_len = len(gzipped_bytes)
    sla_compliant = gzip_len < MAX_GZIP_BUNDLE_BYTES

    if active_flags.strict_gzip_sla and not sla_compliant:
        raise BundleSizeSlaError(
            f"Compiled gzipped bundle for {canonical!r} is {gzip_len} bytes, "
            f"exceeding strict SLA limit of < {MAX_GZIP_BUNDLE_BYTES} bytes."
        )

    sha256_hex = parseChecksum(hashlib.sha256(gzipped_bytes).hexdigest())
    gzip_b64 = base64.b64encode(gzipped_bytes).decode("ascii")

    return CompiledLocaleBundle(
        locale=canonical,
        fallback_chain=fallback_chain,
        rtl=rtl,
        compliance=compliance,
        messages=merged_messages,
        extracted_placeholders=extracted_placeholders,
        raw_bytes=len(raw_json_bytes),
        gzip_bytes=gzip_len,
        gzip_b64=gzip_b64,
        sha256_checksum=sha256_hex,
        sla_compliant=sla_compliant,
        degraded_fallback_used=degraded_fallback_used,
    )


def verify_bundle_checksum(bundle: CompiledLocaleBundle, expected_sha256: str) -> bool:
    """Verify compiled bundle SHA-256 digest using repo checksum helper."""
    return matchChecksum({"sha256": bundle.sha256_checksum}, expected_sha256) == "sha256"


# ---------------------------------------------------------------------------
# [SES-1] SSRF Protection
# ---------------------------------------------------------------------------


def _parse_ip_or_none(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


DnsResolver = Callable[[str, int], list[tuple[Any, ...]]]


def validate_remote_tm_url(
    url: str,
    *,
    dns_resolver: DnsResolver | None = None,
) -> str:
    """Validate a remote translation memory / CDN URL against SSRF vectors."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Remote translation memory URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Unsupported URL scheme {parsed.scheme!r}; only 'https' is permitted."
        )
    if parsed.username or parsed.password:
        raise SSRFValidationError("Embedded credentials in remote URL are forbidden.")
    if not parsed.hostname:
        raise SSRFValidationError("Remote URL must include a valid hostname.")

    host = parsed.hostname.lower().rstrip(".")
    if host in _BLOCKED_SSRF_HOSTS or any(host.endswith(sfx) for sfx in _BLOCKED_SSRF_SUFFIXES):
        raise SSRFValidationError(f"Blocked internal or metadata hostname: {host!r}")

    port = parsed.port or 443
    if port not in {443, 8443}:
        raise SSRFValidationError(f"Disallowed remote port {port}; only 443 and 8443 are permitted.")

    direct_ip = _parse_ip_or_none(host)
    if direct_ip is not None:
        if _is_forbidden_ip(direct_ip):
            raise SSRFValidationError(
                f"Blocked non-public IP address in remote URL: {direct_ip}"
            )
        return cleaned

    resolver = dns_resolver or socket.getaddrinfo
    try:
        addr_infos = resolver(host, port)
    except OSError as exc:
        raise SSRFValidationError(f"DNS resolution failed for host {host!r}: {exc}") from exc

    if not addr_infos:
        raise SSRFValidationError(f"DNS resolution returned no addresses for host {host!r}.")

    for info in addr_infos:
        sockaddr = info[4]
        resolved_ip_str = sockaddr[0]
        resolved_ip = _parse_ip_or_none(resolved_ip_str)
        if resolved_ip is None or _is_forbidden_ip(resolved_ip):
            raise SSRFValidationError(
                f"Hostname {host!r} resolved to forbidden IP address {resolved_ip_str!r}."
            )

    return cleaned


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache (Fail-Closed Writes)
# ---------------------------------------------------------------------------

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "editor": frozenset({"read", "write"}),
    "admin": frozenset({"read", "write", "delete", "admin"}),
}


class StandaloneRbacAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        zed_token_ttl_seconds: float = DEFAULT_ZED_TOKEN_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        policy_backend: Callable[[str, str, str, str], bool] | None = None,
    ) -> None:
        self._ttl = zed_token_ttl_seconds
        self._clock = clock
        self._policy_backend = policy_backend
        self._read_cache: dict[tuple[str, str, str, str], ZedTokenCacheEntry] = {}
        self.cache_hits = 0
        self.cache_misses = 0

    def authorize(
        self,
        *,
        tenant_id: str,
        subject: str,
        role: str,
        action: str,
        zed_token: str | None = None,
    ) -> bool:
        """Authorize a subject action. Reads use 60s ZedToken cache; writes fail closed."""
        if not tenant_id or not subject or not role:
            raise AuthorizationError("Missing required tenant, subject, or role credentials.")

        normalized_role = role.strip().lower()
        normalized_action = action.strip().lower()

        if normalized_action == "read" and zed_token:
            cache_key = (tenant_id, subject, normalized_action, zed_token)
            entry = self._read_cache.get(cache_key)
            now = self._clock()
            if entry is not None and now < entry.expires_at:
                self.cache_hits += 1
                if not entry.allowed:
                    raise AuthorizationError(
                        f"Cached authorization denial for subject {subject!r} on action {normalized_action!r}."
                    )
                return True
            self.cache_misses += 1

        allowed = self._evaluate_policy(tenant_id, subject, normalized_role, normalized_action)

        if normalized_action == "read" and zed_token:
            cache_key = (tenant_id, subject, normalized_action, zed_token)
            self._read_cache[cache_key] = ZedTokenCacheEntry(
                tenant_id=tenant_id,
                subject=subject,
                action=normalized_action,
                zed_token=zed_token,
                allowed=allowed,
                expires_at=self._clock() + self._ttl,
            )

        if not allowed:
            raise AuthorizationError(
                f"Role {normalized_role!r} is not authorized for action {normalized_action!r}."
            )
        return True

    def _evaluate_policy(
        self,
        tenant_id: str,
        subject: str,
        role: str,
        action: str,
    ) -> bool:
        if self._policy_backend is not None:
            try:
                return bool(self._policy_backend(tenant_id, subject, role, action))
            except Exception:
                # Fail closed on any policy backend error, especially for writes.
                return False
        perms = _ROLE_PERMISSIONS.get(role)
        if perms is None:
            return False
        return action in perms

    def clear_cache(self) -> None:
        self._read_cache.clear()


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker (5 fails / 30s) & Jittered Retry Remote TM Client
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Circuit breaker opening after 5 consecutive failures for 30 seconds."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_CB_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = DEFAULT_CB_RECOVERY_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._state = "closed"

    @property
    def state(self) -> str:
        if self._state == "open" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout:
                return "half_open"
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        current = self.state
        if current == "open":
            return False
        if current == "half_open":
            self._state = "half_open"
        return True

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = "closed"

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._state == "half_open" or self._consecutive_failures >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


RemoteFetcher = Callable[[str, float], Awaitable[tuple[int, dict[str, Any]]]]
AsyncSleepFn = Callable[[float], Awaitable[None]]
JitterFn = Callable[[float, float], float]


class RemoteTranslationMemoryClient:
    """SSRF-guarded remote translation memory fetcher with circuit breaker & 3 jittered retries."""

    def __init__(
        self,
        *,
        circuit_breaker: CircuitBreaker | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = 0.05,
        timeout_seconds: float = 0.25,
        dns_resolver: DnsResolver | None = None,
        fetcher: RemoteFetcher | None = None,
        session: aiohttp.ClientSession | None = None,
        sleep_fn: AsyncSleepFn = asyncio.sleep,
        jitter_fn: JitterFn = random.uniform,
    ) -> None:
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self._max_retries = max_retries
        self._base_backoff = base_backoff_seconds
        self._timeout_seconds = timeout_seconds
        self._dns_resolver = dns_resolver
        self._fetcher = fetcher
        self._session = session
        self._owns_session = False
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None
            self._owns_session = False

    async def _default_fetch(self, url: str, timeout: float) -> tuple[int, dict[str, Any]]:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
            self._owns_session = True
        client_timeout = aiohttp.ClientTimeout(total=timeout)
        async with self._session.get(url, timeout=client_timeout) as resp:
            payload: dict[str, Any]
            if resp.status == 200:
                payload = await resp.json()
            else:
                payload = {"error": await resp.text()}
            return resp.status, payload

    async def fetch_messages(self, url: str) -> dict[str, str]:
        """Fetch remote translation memory messages with SSRF, circuit breaker & retry guards."""
        validated_url = validate_remote_tm_url(url, dns_resolver=self._dns_resolver)

        if not self.circuit_breaker.allow_request():
            raise UpstreamProviderError(
                "Circuit breaker is open for remote translation memory provider.",
                status_code=503,
                retryable=True,
            )

        fetch_fn = self._fetcher or self._default_fetch
        last_error: UpstreamProviderError | None = None

        for attempt in range(self._max_retries + 1):
            try:
                status, body = await fetch_fn(validated_url, self._timeout_seconds)
            except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                self.circuit_breaker.record_failure()
                last_error = UpstreamProviderError(
                    f"Remote translation memory network error: {exc}",
                    status_code=503,
                    retryable=True,
                )
                if attempt < self._max_retries and self.circuit_breaker.allow_request():
                    delay = self._base_backoff * (2**attempt) + self._jitter_fn(0.0, 0.02)
                    await self._sleep_fn(delay)
                    continue
                raise last_error from exc

            if status == 200:
                self.circuit_breaker.record_success()
                raw_messages = body.get("messages", body) if isinstance(body, dict) else {}
                if not isinstance(raw_messages, dict):
                    raise UpstreamProviderError(
                        "Remote translation memory payload must be a JSON object.",
                        status_code=502,
                        retryable=False,
                    )
                return {str(k): str(v) for k, v in raw_messages.items()}

            if status in _RETRYABLE_HTTP_STATUSES:
                self.circuit_breaker.record_failure()
                last_error = UpstreamProviderError(
                    f"Remote translation memory returned retryable HTTP {status}.",
                    status_code=status,
                    retryable=True,
                )
                if attempt < self._max_retries and self.circuit_breaker.allow_request():
                    delay = self._base_backoff * (2**attempt) + self._jitter_fn(0.0, 0.02)
                    await self._sleep_fn(delay)
                    continue
                raise last_error

            raise UpstreamProviderError(
                f"Remote translation memory returned non-retryable HTTP {status}.",
                status_code=status,
                retryable=False,
            )

        raise last_error or UpstreamProviderError(
            "Remote translation memory failed after retries.",
            status_code=503,
            retryable=True,
        )


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Emitter (1000-Event Ring Buffer)
# ---------------------------------------------------------------------------


class OtelSpanRingBuffer:
    """Non-blocking fixed-size OTel span ring buffer (default maxlen=1000)."""

    def __init__(self, *, maxlen: int = DEFAULT_OTEL_RING_BUFFER_SIZE) -> None:
        self._maxlen = maxlen
        self._buffer: deque[OtelSpan] = deque(maxlen=maxlen)

    @property
    def maxlen(self) -> int:
        return self._maxlen

    @property
    def size(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        *,
        name: str,
        status: str = "OK",
        duration_ms: float = 0.0,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> OtelSpan:
        now_iso = datetime.now(UTC).isoformat()
        span = OtelSpan(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time=start_time or now_iso,
            end_time=end_time or now_iso,
            duration_ms=round(duration_ms, 3),
            attributes=dict(attributes or {}),
        )
        self._buffer.append(span)
        return span

    @contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        attrs = dict(attributes or {})
        start_iso = datetime.now(UTC).isoformat()
        start_mono = time.perf_counter()
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = (time.perf_counter() - start_mono) * 1000.0
            self.emit(
                name=name,
                status=status,
                duration_ms=elapsed_ms,
                attributes=attrs,
                trace_id=trace_id,
                start_time=start_iso,
                end_time=datetime.now(UTC).isoformat(),
            )

    def snapshot(self) -> tuple[OtelSpan, ...]:
        return tuple(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()


# ---------------------------------------------------------------------------
# [SES-1] SQLite Repository (`supervideodownloader_i18n_override_bundles_f33`)
# ---------------------------------------------------------------------------


class I18nBundleRepository:
    """Tenant-isolated SQLite persistence with UNIQUE(tenant_id, idempotency_key)."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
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
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> I18nBundleRepository:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _row_to_record(self, row: sqlite3.Row) -> BundleRecord:
        return BundleRecord(
            id=row["id"],
            tenant_id=row["tenant_id"],
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            payload_json=row["payload_json"],
            audit_checksum=row["audit_checksum"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create_idempotent(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload_json: str,
        audit_checksum: str,
    ) -> tuple[BundleRecord, int]:
        """Insert bundle with idempotency semantics: 201 created, 200 replay, 409 conflict."""
        existing_row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        ).fetchone()

        if existing_row is not None:
            existing = self._row_to_record(existing_row)
            if existing.audit_checksum != audit_checksum:
                raise IdempotencyConflictError(
                    f"Idempotency-Key {idempotency_key!r} already exists for tenant "
                    f"{tenant_id!r} with a different payload checksum."
                )
            return existing, 200

        now_iso = datetime.now(UTC).isoformat()
        bundle_id = f"i18n-{uuid.uuid4().hex[:16]}"
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE} (
                id, tenant_id, idempotency_key, status, payload_json,
                audit_checksum, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bundle_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                audit_checksum,
                now_iso,
                now_iso,
            ),
        )
        self._conn.commit()
        return (
            BundleRecord(
                id=bundle_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload_json=payload_json,
                audit_checksum=audit_checksum,
                created_at=now_iso,
                updated_at=now_iso,
            ),
            201,
        )

    def get_by_id(self, *, bundle_id: str, tenant_id: str) -> BundleRecord:
        """Fetch bundle strictly scoped to tenant_id (cross-tenant IDOR raises 404)."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {SQLITE_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (bundle_id, tenant_id),
        ).fetchone()
        if row is None:
            raise NotFoundOrForbiddenError(f"Bundle {bundle_id!r} not found.")
        return self._row_to_record(row)

    def delete_by_id(self, *, bundle_id: str, tenant_id: str) -> None:
        """Delete bundle strictly scoped to tenant_id (cross-tenant IDOR raises 404)."""
        cursor = self._conn.execute(
            f"DELETE FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
            (bundle_id, tenant_id),
        )
        self._conn.commit()
        if cursor.rowcount == 0:
            raise NotFoundOrForbiddenError(f"Bundle {bundle_id!r} not found.")


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    bundle_id: str,
    tenant_id: str,
    correlation_id: str,
    compiled: CompiledLocaleBundle,
    status: str,
) -> dict[str, Any]:
    """Construct a Core-Unique CloudEvent matching `com.aether.r13.full_i18n_rtl_regional_compliance_pack.v1`."""
    return {
        "specversion": "1.0",
        "id": uuid.uuid4().hex,
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "subject": f"tenants/{tenant_id}/bundles/{bundle_id}",
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "correlation_id": correlation_id,
        "tenant_id": tenant_id,
        "data": {
            "bundle_id": bundle_id,
            "locale": compiled.locale,
            "fallback_chain": list(compiled.fallback_chain),
            "direction": compiled.rtl.direction,
            "is_rtl": compiled.rtl.is_rtl,
            "logical_css_metadata": asdict(compiled.rtl),
            "region": compiled.compliance.region,
            "compliance_pack": asdict(compiled.compliance),
            "message_count": len(compiled.messages),
            "gzip_bytes": compiled.gzip_bytes,
            "sla_compliant": compiled.sla_compliant,
            "audit_checksum": compiled.sha256_checksum,
            "degraded_fallback_used": compiled.degraded_fallback_used,
            "status": status,
        },
    }


# ---------------------------------------------------------------------------
# Main Orchestration Service (Explicit Dependency Injection)
# ---------------------------------------------------------------------------


class FullI18nRtlComplianceService:
    """Core service for R13-F33 Full i18n, RTL & Regional Compliance Pack."""

    def __init__(
        self,
        *,
        repository: I18nBundleRepository,
        compiler: ICUMessageCompiler | None = None,
        authorizer: StandaloneRbacAuthorizer | None = None,
        remote_client: RemoteTranslationMemoryClient | None = None,
        otel: OtelSpanRingBuffer | None = None,
        flags: FeatureFlags | None = None,
    ) -> None:
        self.repository = repository
        self.compiler = compiler or ICUMessageCompiler()
        self.authorizer = authorizer or StandaloneRbacAuthorizer()
        self.remote_client = remote_client or RemoteTranslationMemoryClient()
        self.otel = otel or OtelSpanRingBuffer()
        self.flags = flags or FeatureFlags()

    async def close(self) -> None:
        await self.remote_client.close()
        self.repository.close()

    def _compute_request_checksum(
        self,
        *,
        locale: str,
        region: str | None,
        messages: Mapping[str, str] | None,
        remote_tm_url: str | None,
    ) -> str:
        canonical_input = {
            "locale": normalize_bcp47(locale),
            "region": region.strip().upper() if region else None,
            "messages": dict(sorted((messages or {}).items())),
            "remote_tm_url": remote_tm_url.strip() if remote_tm_url else None,
        }
        raw = json.dumps(canonical_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return parseChecksum(hashlib.sha256(raw).hexdigest())

    async def create_bundle(
        self,
        *,
        tenant_id: str,
        subject: str,
        role: str,
        idempotency_key: str,
        locale: str,
        region: str | None = None,
        messages: Mapping[str, str] | None = None,
        remote_tm_url: str | None = None,
        allow_fallback: bool = True,
        format_preview: Mapping[str, Mapping[str, Any]] | None = None,
        correlation_id: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        """Compile, persist idempotently, and emit a CloudEvent for a locale bundle."""
        corr_id = correlation_id or uuid.uuid4().hex

        with self.otel.span(
            "r13_f33.create_bundle",
            attributes={"tenant_id": tenant_id, "locale": locale, "correlation_id": corr_id},
            trace_id=corr_id,
        ) as span_attrs:
            # Fail-closed write authorization (never uses read cache)
            self.authorizer.authorize(
                tenant_id=tenant_id,
                subject=subject,
                role=role,
                action="write",
                zed_token=None,
            )

            if not idempotency_key or not idempotency_key.strip():
                raise I18nComplianceError("Idempotency-Key header is required.")

            audit_checksum = self._compute_request_checksum(
                locale=locale,
                region=region,
                messages=messages,
                remote_tm_url=remote_tm_url,
            )

            merged_overrides: dict[str, str] = {}
            degraded_fallback_used = False
            provider_error_envelope: StructuredErrorEnvelope | None = None

            if remote_tm_url and self.flags.enable_remote_tm_sync:
                # SSRF validation ALWAYS runs first and never degrades to fallback
                validate_remote_tm_url(
                    remote_tm_url,
                    dns_resolver=self.remote_client._dns_resolver,
                )
                try:
                    remote_msgs = await self.remote_client.fetch_messages(remote_tm_url)
                    merged_overrides.update(remote_msgs)
                except UpstreamProviderError as exc:
                    if not allow_fallback:
                        envelope = StructuredErrorEnvelope(
                            code="CORE_PROVIDER_UNAVAILABLE",
                            retryable=exc.retryable,
                            degraded_fallback_used=False,
                            correlation_id=corr_id,
                            details={
                                "reason": str(exc),
                                "upstream_status": exc.status_code,
                                "circuit_state": self.remote_client.circuit_breaker.state,
                            },
                        )
                        span_attrs["degraded_fallback_used"] = False
                        return envelope.to_dict(), 503
                    degraded_fallback_used = True
                    provider_error_envelope = StructuredErrorEnvelope(
                        code="CORE_PROVIDER_UNAVAILABLE",
                        retryable=exc.retryable,
                        degraded_fallback_used=True,
                        correlation_id=corr_id,
                        details={
                            "reason": str(exc),
                            "upstream_status": exc.status_code,
                            "circuit_state": self.remote_client.circuit_breaker.state,
                        },
                    )

            if messages:
                merged_overrides.update(messages)

            compiled = compile_locale_bundle(
                locale,
                override_messages=merged_overrides,
                region_override=region,
                compiler=self.compiler,
                flags=self.flags,
                degraded_fallback_used=degraded_fallback_used,
            )

            formatted_preview: dict[str, str] = {}
            if format_preview:
                for msg_key, params in format_preview.items():
                    if msg_key not in compiled.messages:
                        raise ICUSyntaxError(
                            f"Message key {msg_key!r} not found in compiled bundle."
                        )
                    formatted_preview[msg_key] = self.compiler.format_message(
                        compiled.messages[msg_key],
                        params,
                        locale=compiled.locale,
                    )

            status = "degraded_fallback" if degraded_fallback_used else "compiled"
            payload_obj = {
                "locale": compiled.locale,
                "fallback_chain": list(compiled.fallback_chain),
                "rtl": asdict(compiled.rtl),
                "compliance": asdict(compiled.compliance),
                "messages": dict(compiled.messages),
                "extracted_placeholders": {
                    k: list(v) for k, v in compiled.extracted_placeholders.items()
                },
                "raw_bytes": compiled.raw_bytes,
                "gzip_bytes": compiled.gzip_bytes,
                "gzip_b64": compiled.gzip_b64,
                "bundle_sha256": compiled.sha256_checksum,
                "sla_compliant": compiled.sla_compliant,
                "degraded_fallback_used": compiled.degraded_fallback_used,
                "formatted_preview": formatted_preview,
            }
            payload_json = json.dumps(payload_obj, ensure_ascii=False, sort_keys=True)

            record, http_status = self.repository.create_idempotent(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key.strip(),
                status=status,
                payload_json=payload_json,
                audit_checksum=audit_checksum,
            )

            cloudevent = build_cloudevent(
                bundle_id=record.id,
                tenant_id=tenant_id,
                correlation_id=corr_id,
                compiled=compiled,
                status=record.status,
            )

            span_attrs["bundle_id"] = record.id
            span_attrs["gzip_bytes"] = compiled.gzip_bytes
            span_attrs["http_status"] = http_status
            span_attrs["degraded_fallback_used"] = degraded_fallback_used

            response_body: dict[str, Any] = {
                "id": record.id,
                "tenant_id": record.tenant_id,
                "idempotency_key": record.idempotency_key,
                "status": record.status,
                "audit_checksum": record.audit_checksum,
                "created_at": record.created_at,
                "updated_at": record.updated_at,
                "bundle": json.loads(record.payload_json),
                "cloudevent": cloudevent,
            }
            if provider_error_envelope is not None:
                response_body["provider_error"] = provider_error_envelope.to_dict()

            return response_body, http_status

    def get_bundle(
        self,
        *,
        bundle_id: str,
        tenant_id: str,
        subject: str,
        role: str,
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve a tenant-scoped bundle using 60s ZedToken read cache."""
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel.span(
            "r13_f33.get_bundle",
            attributes={"tenant_id": tenant_id, "bundle_id": bundle_id},
            trace_id=corr_id,
        ):
            self.authorizer.authorize(
                tenant_id=tenant_id,
                subject=subject,
                role=role,
                action="read",
                zed_token=zed_token,
            )
            record = self.repository.get_by_id(bundle_id=bundle_id, tenant_id=tenant_id)
            return {
                "id": record.id,
                "tenant_id": record.tenant_id,
                "idempotency_key": record.idempotency_key,
                "status": record.status,
                "audit_checksum": record.audit_checksum,
                "created_at": record.created_at,
                "updated_at": record.updated_at,
                "bundle": json.loads(record.payload_json),
            }

    def delete_bundle(
        self,
        *,
        bundle_id: str,
        tenant_id: str,
        subject: str,
        role: str,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Delete a tenant-scoped bundle with fail-closed RBAC delete check."""
        corr_id = correlation_id or uuid.uuid4().hex
        with self.otel.span(
            "r13_f33.delete_bundle",
            attributes={"tenant_id": tenant_id, "bundle_id": bundle_id},
            trace_id=corr_id,
        ):
            self.authorizer.authorize(
                tenant_id=tenant_id,
                subject=subject,
                role=role,
                action="delete",
                zed_token=None,
            )
            self.repository.delete_by_id(bundle_id=bundle_id, tenant_id=tenant_id)
            return {"id": bundle_id, "tenant_id": tenant_id, "status": "deleted"}

    def format_icu_preview(
        self,
        *,
        tenant_id: str,
        subject: str,
        role: str,
        locale: str,
        pattern: str,
        params: Mapping[str, Any] | None = None,
        region: str | None = None,
        zed_token: str | None = None,
    ) -> dict[str, Any]:
        """Validate & format an ICU pattern with RTL and regional compliance metadata."""
        with self.otel.span(
            "r13_f33.format_icu_preview",
            attributes={"tenant_id": tenant_id, "locale": locale},
        ):
            self.authorizer.authorize(
                tenant_id=tenant_id,
                subject=subject,
                role=role,
                action="read",
                zed_token=zed_token,
            )
            canonical = normalize_bcp47(locale)
            formatted = self.compiler.format_message(pattern, params or {}, locale=canonical)
            rtl = resolve_rtl_metadata(canonical)
            compliance = resolve_compliance_policy(canonical, region_override=region)
            return {
                "locale": canonical,
                "fallback_chain": list(compute_fallback_chain(canonical)),
                "formatted": formatted,
                "rtl": asdict(rtl),
                "compliance": asdict(compliance),
            }


# Typed aiohttp Application key (NEVER use string keys!)
APP_KEY_SERVICE: web.AppKey[FullI18nRtlComplianceService] = web.AppKey(
    "r13_f33_i18n_service",
    FullI18nRtlComplianceService,
)

# ---------------------------------------------------------------------------
# aiohttp REST & SSE Handlers
# ---------------------------------------------------------------------------


def _extract_auth_headers(request: web.Request) -> tuple[str, str, str, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject = request.headers.get("X-Subject-Id", "").strip()
    role = request.headers.get("X-Role", "").strip()
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or uuid.uuid4().hex
    return tenant_id, subject, role, zed_token, correlation_id


def _error_response(
    status: int,
    *,
    code: str,
    message: str,
    correlation_id: str,
) -> web.Response:
    return web.json_response(
        {
            "code": code,
            "message": message,
            "correlation_id": correlation_id,
        },
        status=status,
    )


async def handle_create_bundle(request: web.Request) -> web.Response:
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, _zed, corr_id = _extract_auth_headers(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return _error_response(
            400,
            code="INVALID_JSON",
            message="Request body must be valid JSON.",
            correlation_id=corr_id,
        )

    if not isinstance(body, dict) or not body.get("locale"):
        return _error_response(
            400,
            code="MISSING_LOCALE",
            message="JSON body must include a 'locale' field.",
            correlation_id=corr_id,
        )

    try:
        payload, status_code = await service.create_bundle(
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            idempotency_key=idempotency_key,
            locale=str(body["locale"]),
            region=body.get("region"),
            messages=body.get("messages"),
            remote_tm_url=body.get("remote_tm_url"),
            allow_fallback=bool(body.get("allow_fallback", True)),
            format_preview=body.get("format_preview"),
            correlation_id=corr_id,
        )
        return web.json_response(payload, status=status_code)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except IdempotencyConflictError as exc:
        return _error_response(
            409, code="IDEMPOTENCY_CONFLICT", message=str(exc), correlation_id=corr_id
        )
    except SSRFValidationError as exc:
        return _error_response(
            400, code="SSRF_BLOCKED", message=str(exc), correlation_id=corr_id
        )
    except BundleSizeSlaError as exc:
        return _error_response(
            422, code="BUNDLE_SIZE_SLA_EXCEEDED", message=str(exc), correlation_id=corr_id
        )
    except (ICUSyntaxError, LocaleValidationError, I18nComplianceError) as exc:
        return _error_response(
            400, code="VALIDATION_ERROR", message=str(exc), correlation_id=corr_id
        )


async def handle_get_bundle(request: web.Request) -> web.Response:
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, zed_token, corr_id = _extract_auth_headers(request)
    bundle_id = request.match_info["bundle_id"]

    try:
        payload = service.get_bundle(
            bundle_id=bundle_id,
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            zed_token=zed_token,
            correlation_id=corr_id,
        )
        return web.json_response(payload, status=200)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except NotFoundOrForbiddenError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)


async def handle_delete_bundle(request: web.Request) -> web.Response:
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, _zed, corr_id = _extract_auth_headers(request)
    bundle_id = request.match_info["bundle_id"]

    try:
        payload = service.delete_bundle(
            bundle_id=bundle_id,
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            correlation_id=corr_id,
        )
        return web.json_response(payload, status=200)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except NotFoundOrForbiddenError as exc:
        return _error_response(404, code="NOT_FOUND", message=str(exc), correlation_id=corr_id)


async def handle_format_preview(request: web.Request) -> web.Response:
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, zed_token, corr_id = _extract_auth_headers(request)

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return _error_response(
            400,
            code="INVALID_JSON",
            message="Request body must be valid JSON.",
            correlation_id=corr_id,
        )

    if not isinstance(body, dict) or not body.get("locale") or "pattern" not in body:
        return _error_response(
            400,
            code="MISSING_FIELDS",
            message="JSON body must include 'locale' and 'pattern'.",
            correlation_id=corr_id,
        )

    try:
        payload = service.format_icu_preview(
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            locale=str(body["locale"]),
            pattern=str(body["pattern"]),
            params=body.get("params"),
            region=body.get("region"),
            zed_token=zed_token,
        )
        return web.json_response(payload, status=200)
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)
    except (ICUSyntaxError, LocaleValidationError) as exc:
        return _error_response(
            400, code="VALIDATION_ERROR", message=str(exc), correlation_id=corr_id
        )


async def handle_sse_stream(request: web.Request) -> web.StreamResponse:
    """SSE progress streaming endpoint for locale compilation & compliance verification."""
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, zed_token, corr_id = _extract_auth_headers(request)

    try:
        service.authorizer.authorize(
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            action="read",
            zed_token=zed_token,
        )
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)

    locale = request.query.get("locale", "en")
    region = request.query.get("region")

    try:
        canonical = normalize_bcp47(locale)
    except LocaleValidationError as exc:
        return _error_response(
            400, code="VALIDATION_ERROR", message=str(exc), correlation_id=corr_id
        )

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await response.prepare(request)

    async def _send_event(event_name: str, data: Mapping[str, Any]) -> None:
        chunk = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n"
        await response.write(chunk.encode("utf-8"))

    with service.otel.span(
        "r13_f33.sse_stream",
        attributes={"tenant_id": tenant_id, "locale": canonical},
        trace_id=corr_id,
    ):
        fallback_chain = compute_fallback_chain(canonical)
        rtl = resolve_rtl_metadata(canonical)
        await _send_event(
            "progress",
            {
                "stage": "locale_resolved",
                "progress_pct": 25,
                "locale": canonical,
                "fallback_chain": list(fallback_chain),
                "direction": rtl.direction,
            },
        )

        compliance = resolve_compliance_policy(canonical, region_override=region)
        await _send_event(
            "progress",
            {
                "stage": "compliance_attached",
                "progress_pct": 50,
                "framework": compliance.framework,
                "region": compliance.region,
            },
        )

        compiled = compile_locale_bundle(
            canonical,
            region_override=region,
            compiler=service.compiler,
            flags=service.flags,
        )
        await _send_event(
            "progress",
            {
                "stage": "gzip_compiled",
                "progress_pct": 85,
                "gzip_bytes": compiled.gzip_bytes,
                "sla_compliant": compiled.sla_compliant,
            },
        )

        event = build_cloudevent(
            bundle_id=f"sse-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            correlation_id=corr_id,
            compiled=compiled,
            status="compiled",
        )
        await _send_event("cloudevent", event)
        await _send_event(
            "progress",
            {"stage": "completed", "progress_pct": 100, "correlation_id": corr_id},
        )

    await response.write_eof()
    return response


async def handle_telemetry(request: web.Request) -> web.Response:
    service = request.app[APP_KEY_SERVICE]
    tenant_id, subject, role, zed_token, corr_id = _extract_auth_headers(request)

    try:
        service.authorizer.authorize(
            tenant_id=tenant_id,
            subject=subject,
            role=role,
            action="read",
            zed_token=zed_token,
        )
    except AuthorizationError as exc:
        return _error_response(403, code="FORBIDDEN", message=str(exc), correlation_id=corr_id)

    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract_tier": CONTRACT_TIER,
            "contract_version": CONTRACT_VERSION,
            "circuit_breaker_state": service.remote_client.circuit_breaker.state,
            "feature_flags": asdict(service.flags),
            "otel_span_count": service.otel.size,
            "otel_spans": [asdict(s) for s in service.otel.snapshot()],
        },
        status=200,
    )


async def _on_cleanup(app: web.Application) -> None:
    service = app[APP_KEY_SERVICE]
    await service.close()


def create_app(
    *,
    service: FullI18nRtlComplianceService | None = None,
    db_path: str | Path = ":memory:",
) -> web.Application:
    """Create the aiohttp application for Feature R13-F33 with typed AppKey & clean shutdown."""
    resolved_service = service or FullI18nRtlComplianceService(
        repository=I18nBundleRepository(db_path=db_path)
    )
    app = web.Application()
    app[APP_KEY_SERVICE] = resolved_service
    app.on_cleanup.append(_on_cleanup)

    app.router.add_post(ENDPOINT_PATH, handle_create_bundle)
    app.router.add_post(f"{ENDPOINT_PATH}/format", handle_format_preview)
    app.router.add_get(f"{ENDPOINT_PATH}/stream", handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_PATH}/telemetry", handle_telemetry)
    app.router.add_get(f"{ENDPOINT_PATH}/{{bundle_id}}", handle_get_bundle)
    app.router.add_delete(f"{ENDPOINT_PATH}/{{bundle_id}}", handle_delete_bundle)
    return app
