"""Comprehensive tests for Feature R13-F33: Full i18n, RTL & Regional Compliance Pack."""

from __future__ import annotations

import base64
import gzip
import json
import re
import socket
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from ux.i18n.full_i18n_rtl_regional_compliance_pack_adapter import (
    APP_KEY_SERVICE,
    BUNDLED_FALLBACK_CATALOG,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_TIER,
    CONTRACT_VERSION,
    ENDPOINT_PATH,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    MAX_GZIP_BUNDLE_BYTES,
    OWNER_ID,
    OWNERSHIP_MODE,
    RTL_PRIMARY_SUBTAGS,
    AuthorizationError,
    BundleSizeSlaError,
    CircuitBreaker,
    FeatureFlags,
    FullI18nRtlComplianceService,
    I18nBundleRepository,
    ICUMessageCompiler,
    ICUSyntaxError,
    IdempotencyConflictError,
    LocaleValidationError,
    NotFoundOrForbiddenError,
    OtelSpanRingBuffer,
    RemoteTranslationMemoryClient,
    SSRFValidationError,
    StandaloneRbacAuthorizer,
    UpstreamProviderError,
    build_cloudevent,
    compile_locale_bundle,
    compute_fallback_chain,
    create_app,
    normalize_bcp47,
    resolve_compliance_policy,
    resolve_rtl_metadata,
    validate_remote_tm_url,
    verify_bundle_checksum,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.full_i18n_rtl_regional_compliance_pack.v1.schema.json"
)


def _public_dns_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _private_dns_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", port))]


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "user-1",
    role: str = "editor",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Subject-Id": subject,
        "X-Role": role,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


# ---------------------------------------------------------------------------
# 1. Core-Unique JSON Schema Contract Validation
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_and_cloudevent_compliance() -> None:
    assert SCHEMA_PATH.exists(), f"Missing schema file: {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["x-feature-id"] == FEATURE_ID
    assert schema["x-owner"] == OWNER_ID
    assert schema["x-ownership-mode"] == OWNERSHIP_MODE
    assert schema["x-contract-tier"] == CONTRACT_TIER
    assert schema["x-contract-version"] == CONTRACT_VERSION
    assert schema["x-dependencies"] == []
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["source"]["const"] == CLOUDEVENT_SOURCE
    assert schema["properties"]["data"]["properties"]["gzip_bytes"]["maximum"] == (
        MAX_GZIP_BUNDLE_BYTES - 1
    )

    compiled = compile_locale_bundle("ar-SA")
    event = build_cloudevent(
        bundle_id="i18n-contractcheck01",
        tenant_id="tenant-contract",
        correlation_id="corr-123",
        compiled=compiled,
        status="compiled",
    )

    for req_key in schema["required"]:
        assert req_key in event
    assert set(event.keys()) == set(schema["properties"].keys())

    data = event["data"]
    data_schema = schema["properties"]["data"]
    for req_key in data_schema["required"]:
        assert req_key in data
    assert set(data.keys()) == set(data_schema["properties"].keys())
    assert re.match(data_schema["properties"]["locale"]["pattern"], data["locale"])
    assert re.match(
        data_schema["properties"]["audit_checksum"]["pattern"],
        data["audit_checksum"],
    )
    assert data["direction"] in data_schema["properties"]["direction"]["enum"]
    assert data["gzip_bytes"] <= data_schema["properties"]["gzip_bytes"]["maximum"]
    assert data["compliance_pack"]["framework"] in (
        data_schema["properties"]["compliance_pack"]["properties"]["framework"]["enum"]
    )


# ---------------------------------------------------------------------------
# 2. ICU MessageFormat Extraction, Formatting & Malformed Rejection
# ---------------------------------------------------------------------------


def test_icu_plural_select_and_placeholder_formatting() -> None:
    compiler = ICUMessageCompiler()

    plural_pattern = (
        "{count, plural, =0 {No files} one {# file for {user}} other {# files for {user}}}"
    )
    assert (
        compiler.format_message(plural_pattern, {"count": 0, "user": "Asha"}, locale="en")
        == "No files"
    )
    assert (
        compiler.format_message(plural_pattern, {"count": 1, "user": "Asha"}, locale="en")
        == "1 file for Asha"
    )
    assert (
        compiler.format_message(plural_pattern, {"count": 5, "user": "Asha"}, locale="en")
        == "5 files for Asha"
    )

    # Arabic CLDR plural rules (zero, one, two, few, many, other)
    ar_queue = BUNDLED_FALLBACK_CATALOG["ar"]["download.queue"]
    assert compiler.format_message(ar_queue, {"count": 0}, locale="ar-SA") == "لا توجد تنزيلات نشطة"
    assert compiler.format_message(ar_queue, {"count": 1}, locale="ar-SA") == "تنزيل نشط واحد"
    assert compiler.format_message(ar_queue, {"count": 2}, locale="ar-SA") == "تنزيلان نشطان"
    assert compiler.format_message(ar_queue, {"count": 5}, locale="ar-SA") == "5 تنزيلات نشطة"
    assert compiler.format_message(ar_queue, {"count": 15}, locale="ar-SA") == "15 تنزيلاً نشطاً"
    assert compiler.format_message(ar_queue, {"count": 100}, locale="ar-SA") == "100 تنزيل نشط"

    # Select formatting & fallback to 'other'
    select_pattern = "{gender, select, female {She downloaded} male {He downloaded} other {They downloaded}}"
    assert compiler.format_message(select_pattern, {"gender": "female"}) == "She downloaded"
    assert compiler.format_message(select_pattern, {"gender": "male"}) == "He downloaded"
    assert compiler.format_message(select_pattern, {"gender": "nonbinary"}) == "They downloaded"

    # Escaped quotes, literal braces, and simple number/date formats
    escaped = "User ''{name}'' saw '{literal}' at {ts, date, short}"
    assert (
        compiler.format_message(escaped, {"name": "Ravi", "ts": "2026-12-18"})
        == "User 'Ravi' saw {literal} at 2026-12-18"
    )

    # Compile-time variable extraction
    extracted = compiler.extract_and_validate(
        {"q": plural_pattern, "s": select_pattern}
    )
    assert extracted["q"].placeholders == ("count", "user")
    assert extracted["q"].plural_vars == ("count",)
    assert extracted["s"].select_vars == ("gender",)


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "{count, plural, =0 {Zero} one {# item}}",  # missing 'other'
        "{gender, select, male {He} female {She}}",  # missing 'other'
        "Unclosed {placeholder",
        "Stray closing brace }",
        "Empty placeholder {}",
        "{count, unknownfmt, other {x}}",
        "{count, plural, badselector {x} other {y}}",
        "{count, plural, one {a} one {b} other {c}}",  # duplicate selector
        "{123invalid}",
        "{count, plural}",  # missing comma/options
    ],
)
def test_icu_malformed_patterns_rejected(bad_pattern: str) -> None:
    compiler = ICUMessageCompiler()
    with pytest.raises(ICUSyntaxError):
        compiler.parse(bad_pattern)


def test_icu_runtime_param_errors() -> None:
    compiler = ICUMessageCompiler()
    with pytest.raises(ICUSyntaxError, match="Missing required ICU parameter"):
        compiler.format_message("Hello {name}", {})
    with pytest.raises(ICUSyntaxError, match="must be numeric"):
        compiler.format_message("{count, plural, other {#}}", {"count": "not-a-number"})


# ---------------------------------------------------------------------------
# 3. BCP-47 Fallback Chains & RTL Direction Metadata
# ---------------------------------------------------------------------------


def test_bcp47_normalization_and_fallback_chains() -> None:
    assert normalize_bcp47("ar_sa") == "ar-SA"
    assert normalize_bcp47("bn_in") == "bn-IN"
    assert normalize_bcp47("zh_hans_cn") == "zh-Hans-CN"

    assert compute_fallback_chain("ar-SA") == ("ar-SA", "ar", "en")
    assert compute_fallback_chain("bn-IN") == ("bn-IN", "bn", "en")
    assert compute_fallback_chain("zh-Hans-CN") == ("zh-Hans-CN", "zh-Hans", "zh", "en")
    assert compute_fallback_chain("en") == ("en",)

    with pytest.raises(LocaleValidationError):
        normalize_bcp47("")
    with pytest.raises(LocaleValidationError):
        normalize_bcp47("1234-invalid")
    with pytest.raises(LocaleValidationError):
        normalize_bcp47("en-!bad!")


@pytest.mark.parametrize("rtl_locale", ["ar-SA", "he-IL", "fa-IR", "ur-PK", "ps-AF", "dv-MV"])
def test_rtl_metadata_detected_for_all_rtl_locales(rtl_locale: str) -> None:
    meta = resolve_rtl_metadata(rtl_locale)
    assert rtl_locale.split("-")[0] in RTL_PRIMARY_SUBTAGS
    assert meta.direction == "rtl"
    assert meta.is_rtl is True
    assert meta.text_align_start == "right"
    assert meta.text_align_end == "left"
    assert meta.margin_inline_start == "margin-right"
    assert meta.margin_inline_end == "margin-left"
    assert meta.mirror_directional_icons is True


@pytest.mark.parametrize("ltr_locale", ["en-US", "bn-IN", "hi-IN", "de-DE", "pt-BR"])
def test_ltr_metadata_detected_for_ltr_locales(ltr_locale: str) -> None:
    meta = resolve_rtl_metadata(ltr_locale)
    assert meta.direction == "ltr"
    assert meta.is_rtl is False
    assert meta.text_align_start == "left"
    assert meta.margin_inline_start == "margin-left"
    assert meta.mirror_directional_icons is False


# ---------------------------------------------------------------------------
# 4. Regional Compliance Policy Packs (GDPR / DPDP-IN / CCPA / LGPD / DEFAULT)
# ---------------------------------------------------------------------------


def test_regional_compliance_policy_resolution() -> None:
    gdpr = resolve_compliance_policy("de-DE")
    assert gdpr.framework == "GDPR"
    assert gdpr.consent_required is True
    assert gdpr.explicit_opt_in is True
    assert gdpr.dpo_contact_required is True

    dpdp = resolve_compliance_policy("bn-IN")
    assert dpdp.framework == "DPDP-IN"
    assert dpdp.region == "IN"
    assert dpdp.data_localization_required is True
    assert dpdp.data_retention_days == 180
    assert dpdp.age_of_consent == 18

    ccpa = resolve_compliance_policy("en-US", region_override="US-CA")
    assert ccpa.framework == "CCPA"
    assert ccpa.cookie_banner_mode == "opt_out_do_not_sell"
    assert ccpa.right_to_erasure is True

    lgpd = resolve_compliance_policy("pt-BR")
    assert lgpd.framework == "LGPD"
    assert lgpd.region == "BR"
    assert lgpd.explicit_opt_in is True

    default_pack = resolve_compliance_policy("ar-SA")
    assert default_pack.framework == "DEFAULT"
    assert default_pack.region == "SA"


# ---------------------------------------------------------------------------
# 5. < 15KB Gzipped Bundle SLA Verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("locale", ["en", "bn-IN", "hi-IN", "ar-SA"])
def test_compiled_gzip_bundle_under_15kb_sla(locale: str) -> None:
    bundle = compile_locale_bundle(locale)
    assert bundle.sla_compliant is True
    assert bundle.gzip_bytes < MAX_GZIP_BUNDLE_BYTES
    assert verify_bundle_checksum(bundle, bundle.sha256_checksum) is True

    raw_bytes = gzip.decompress(base64.b64decode(bundle.gzip_b64))
    decoded = json.loads(raw_bytes.decode("utf-8"))
    assert decoded["locale"] == normalize_bcp47(locale)
    assert "download.queue" in decoded["messages"]


def test_oversized_bundle_violates_15kb_sla() -> None:
    # Generate high-entropy pseudo-random text that cannot compress below 15KB
    import hashlib
    oversized_overrides: dict[str, str] = {}
    for idx in range(650):
        digest = hashlib.sha512(f"entropy-seed-{idx}".encode("ascii")).hexdigest()
        oversized_overrides[f"k_{idx:04d}"] = digest

    with pytest.raises(BundleSizeSlaError):
        compile_locale_bundle("en-US", override_messages=oversized_overrides)


# ---------------------------------------------------------------------------
# 6. [SES-1] SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://cdn.example.com/tm.json",
        "file:///etc/passwd",
        "ftp://cdn.example.com/tm.json",
        "https://user:pass@cdn.example.com/tm.json",
        "https://localhost/tm.json",
        "https://service.internal/tm.json",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/tm.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/tm.json",
        "https://[::1]/tm.json",
        "https://cdn.example.com:8080/tm.json",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_remote_tm_url(bad_url, dns_resolver=_public_dns_resolver)


def test_ssrf_blocks_dns_rebinding_to_private_ip_and_allows_public() -> None:
    with pytest.raises(SSRFValidationError, match="forbidden IP"):
        validate_remote_tm_url(
            "https://tm.example.com/ar.json",
            dns_resolver=_private_dns_resolver,
        )

    valid = validate_remote_tm_url(
        "https://tm.example.com/ar.json",
        dns_resolver=_public_dns_resolver,
    )
    assert valid == "https://tm.example.com/ar.json"


# ---------------------------------------------------------------------------
# 7. [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zed_token_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    eval_calls = [0]

    def policy_backend(tenant: str, subject: str, role: str, action: str) -> bool:
        eval_calls[0] += 1
        if role == "broken":
            raise RuntimeError("backend outage")
        if role == "viewer":
            return action == "read"
        if role == "editor":
            return action in {"read", "write"}
        return role == "admin"

    auth = StandaloneRbacAuthorizer(
        zed_token_ttl_seconds=60.0,
        clock=lambda: now[0],
        policy_backend=policy_backend,
    )

    # First read populates cache
    assert auth.authorize(
        tenant_id="t1", subject="u1", role="viewer", action="read", zed_token="zed-v1"
    )
    assert eval_calls[0] == 1
    assert auth.cache_misses == 1

    # Second read within 60s hits cache
    now[0] += 59.0
    assert auth.authorize(
        tenant_id="t1", subject="u1", role="viewer", action="read", zed_token="zed-v1"
    )
    assert eval_calls[0] == 1
    assert auth.cache_hits == 1

    # After 60s TTL expires -> cache miss & re-evaluation
    now[0] += 2.0
    assert auth.authorize(
        tenant_id="t1", subject="u1", role="viewer", action="read", zed_token="zed-v1"
    )
    assert eval_calls[0] == 2
    assert auth.cache_misses == 2

    # Viewer denied write
    with pytest.raises(AuthorizationError):
        auth.authorize(tenant_id="t1", subject="u1", role="viewer", action="write")

    # Fail-closed on backend outage
    with pytest.raises(AuthorizationError):
        auth.authorize(tenant_id="t1", subject="u1", role="broken", action="write")


# ---------------------------------------------------------------------------
# 8. [SES-2] Circuit Breaker (5 fails / 30s), 3 Jittered Retries & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_circuit_breaker_and_jittered_retries_and_fallback_sla() -> None:
    now = [500.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=lambda: now[0],
    )

    attempts = [0]
    sleeps: list[float] = []

    async def failing_fetcher(url: str, timeout: float) -> tuple[int, dict[str, Any]]:
        attempts[0] += 1
        return 503, {"error": "unavailable"}

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    client = RemoteTranslationMemoryClient(
        circuit_breaker=cb,
        max_retries=3,
        base_backoff_seconds=0.01,
        dns_resolver=_public_dns_resolver,
        fetcher=failing_fetcher,
        sleep_fn=fake_sleep,
        jitter_fn=lambda a, b: 0.005,
    )

    # First call: 1 initial + 3 retries = 4 failures (circuit still closed)
    with pytest.raises(UpstreamProviderError) as exc_info:
        await client.fetch_messages("https://tm.example.com/ar.json")
    assert exc_info.value.retryable is True
    assert attempts[0] == 4
    assert len(sleeps) == 3
    assert cb.state == "closed"

    # Second call: 5th failure trips circuit breaker to OPEN immediately
    with pytest.raises(UpstreamProviderError):
        await client.fetch_messages("https://tm.example.com/ar.json")
    assert cb.state == "open"
    assert attempts[0] == 5

    # Third call while OPEN: short-circuits without calling fetcher
    with pytest.raises(UpstreamProviderError, match="Circuit breaker is open"):
        await client.fetch_messages("https://tm.example.com/ar.json")
    assert attempts[0] == 5

    # Advance 30s -> half_open; next success closes circuit
    now[0] += 30.5
    assert cb.state == "half_open"

    async def healthy_fetcher(url: str, timeout: float) -> tuple[int, dict[str, Any]]:
        return 200, {"messages": {"custom.greeting": "Marhaba {name}"}}

    client._fetcher = healthy_fetcher
    msgs = await client.fetch_messages("https://tm.example.com/ar.json")
    assert msgs == {"custom.greeting": "Marhaba {name}"}
    assert cb.state == "closed"
    await client.close()


async def test_service_fallback_under_500ms_and_strict_503_envelope() -> None:
    async def rate_limited_fetcher(url: str, timeout: float) -> tuple[int, dict[str, Any]]:
        return 429, {"error": "rate_limited"}

    async def instant_sleep(_: float) -> None:
        return None

    repo = I18nBundleRepository(":memory:")
    client = RemoteTranslationMemoryClient(
        dns_resolver=_public_dns_resolver,
        fetcher=rate_limited_fetcher,
        sleep_fn=instant_sleep,
    )
    service = FullI18nRtlComplianceService(repository=repo, remote_client=client)

    try:
        # Degraded fallback (<500ms SLA)
        t0 = time.perf_counter()
        body, status = await service.create_bundle(
            tenant_id="tenant-a",
            subject="u1",
            role="editor",
            idempotency_key="idem-fallback-1",
            locale="hi-IN",
            remote_tm_url="https://tm.example.com/hi.json",
            allow_fallback=True,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert status == 201
        assert elapsed_ms < FALLBACK_SLA_MS
        assert body["status"] == "degraded_fallback"
        assert body["bundle"]["degraded_fallback_used"] is True
        assert body["bundle"]["compliance"]["framework"] == "DPDP-IN"
        assert body["provider_error"]["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert body["provider_error"]["degraded_fallback_used"] is True

        # Strict mode (allow_fallback=False) returns 503 structured error envelope
        err_body, err_status = await service.create_bundle(
            tenant_id="tenant-a",
            subject="u1",
            role="editor",
            idempotency_key="idem-strict-503",
            locale="hi-IN",
            remote_tm_url="https://tm.example.com/hi.json",
            allow_fallback=False,
        )
        assert err_status == 503
        assert err_body["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert err_body["retryable"] is True
        assert err_body["degraded_fallback_used"] is False
        assert "correlation_id" in err_body
    finally:
        await service.close()


# ---------------------------------------------------------------------------
# 9. [SES-3] OTel Ring Buffer (1000-Event Cap)
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_events() -> None:
    otel = OtelSpanRingBuffer(maxlen=1000)
    for i in range(1050):
        otel.emit(name=f"span.{i}", attributes={"idx": i})
    assert otel.size == 1000
    snap = otel.snapshot()
    assert snap[0].name == "span.50"
    assert snap[-1].name == "span.1049"

    with pytest.raises(RuntimeError):
        with otel.span("failing.span"):
            raise RuntimeError("boom")
    assert otel.snapshot()[-1].status == "ERROR"
    assert otel.snapshot()[-1].attributes["error.type"] == "RuntimeError"


# ---------------------------------------------------------------------------
# 10. End-to-End aiohttp REST + SSE + Tenant Isolation + Idempotency
# ---------------------------------------------------------------------------


async def test_aiohttp_rest_idempotency_idor_ssrf_and_sse_streaming() -> None:
    app = create_app(db_path=":memory:")
    assert APP_KEY_SERVICE in app

    async with TestClient(TestServer(app)) as client:
        # 1. Create bundle (201) with Arabic RTL + preview formatting
        create_payload = {
            "locale": "ar-SA",
            "messages": {
                "welcome.user": "مرحباً {name}",
            },
            "format_preview": {
                "download.queue": {"count": 2},
                "welcome.user": {"name": "أحمد"},
            },
        }
        resp_201 = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="editor", idempotency_key="key-1"),
            json=create_payload,
        )
        assert resp_201.status == 201
        data_201 = await resp_201.json()
        bundle_id = data_201["id"]
        assert data_201["bundle"]["rtl"]["direction"] == "rtl"
        assert data_201["bundle"]["rtl"]["is_rtl"] is True
        assert data_201["bundle"]["fallback_chain"] == ["ar-SA", "ar", "en"]
        assert data_201["bundle"]["gzip_bytes"] < MAX_GZIP_BUNDLE_BYTES
        assert data_201["bundle"]["formatted_preview"]["download.queue"] == "تنزيلان نشطان"
        assert data_201["cloudevent"]["type"] == CLOUDEVENT_TYPE

        # 2. Idempotent replay with identical payload -> 200 and same ID
        resp_200 = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="editor", idempotency_key="key-1"),
            json=create_payload,
        )
        assert resp_200.status == 200
        data_200 = await resp_200.json()
        assert data_200["id"] == bundle_id

        # 3. Idempotency conflict with different payload -> 409
        resp_409 = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="editor", idempotency_key="key-1"),
            json={"locale": "bn-IN"},
        )
        assert resp_409.status == 409
        assert (await resp_409.json())["code"] == "IDEMPOTENCY_CONFLICT"

        # 4. Same-tenant GET succeeds (200) using ZedToken read cache
        resp_get = await client.get(
            f"{ENDPOINT_PATH}/{bundle_id}",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="zt-1"),
        )
        assert resp_get.status == 200
        assert (await resp_get.json())["id"] == bundle_id

        # 5. Cross-tenant IDOR GET returns 404
        resp_idor_get = await client.get(
            f"{ENDPOINT_PATH}/{bundle_id}",
            headers=_auth_headers(tenant_id="tenant-b", role="admin"),
        )
        assert resp_idor_get.status == 404

        # 6. Cross-tenant IDOR DELETE returns 404
        resp_idor_del = await client.delete(
            f"{ENDPOINT_PATH}/{bundle_id}",
            headers=_auth_headers(tenant_id="tenant-b", role="admin"),
        )
        assert resp_idor_del.status == 404

        # 7. RBAC: viewer denied POST (403), editor denied DELETE (403)
        resp_viewer_post = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", idempotency_key="key-v"),
            json={"locale": "en-US"},
        )
        assert resp_viewer_post.status == 403

        resp_editor_del = await client.delete(
            f"{ENDPOINT_PATH}/{bundle_id}",
            headers=_auth_headers(tenant_id="tenant-a", role="editor"),
        )
        assert resp_editor_del.status == 403

        # 8. SSRF blocked with HTTP 400 even when allow_fallback=True
        resp_ssrf = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="editor", idempotency_key="key-ssrf"),
            json={"locale": "en-US", "remote_tm_url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert resp_ssrf.status == 400
        assert (await resp_ssrf.json())["code"] == "SSRF_BLOCKED"

        # 9. Malformed ICU returns HTTP 400
        resp_bad_icu = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", role="editor", idempotency_key="key-icu"),
            json={"locale": "en-US", "messages": {"bad": "{count, plural, one {#}}"}},
        )
        assert resp_bad_icu.status == 400

        # 10. Format preview endpoint
        resp_fmt = await client.post(
            f"{ENDPOINT_PATH}/format",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="zt-1"),
            json={
                "locale": "he-IL",
                "pattern": "{count, plural, =0 {Zero} one {# item} other {# items}}",
                "params": {"count": 3},
                "region": "DE",
            },
        )
        assert resp_fmt.status == 200
        fmt_data = await resp_fmt.json()
        assert fmt_data["formatted"] == "3 items"
        assert fmt_data["rtl"]["direction"] == "rtl"
        assert fmt_data["compliance"]["framework"] == "GDPR"

        # 11. SSE progress streaming endpoint
        resp_sse = await client.get(
            f"{ENDPOINT_PATH}/stream?locale=bn-IN",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="zt-1"),
        )
        assert resp_sse.status == 200
        assert "text/event-stream" in resp_sse.headers["Content-Type"]
        sse_text = await resp_sse.text()
        assert "event: progress" in sse_text
        assert "locale_resolved" in sse_text
        assert "DPDP-IN" in sse_text
        assert "event: cloudevent" in sse_text
        assert CLOUDEVENT_TYPE in sse_text

        # 12. Telemetry endpoint
        resp_tel = await client.get(
            f"{ENDPOINT_PATH}/telemetry",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="zt-1"),
        )
        assert resp_tel.status == 200
        tel_data = await resp_tel.json()
        assert tel_data["feature_id"] == FEATURE_ID
        assert tel_data["otel_span_count"] > 0
        assert tel_data["feature_flags"]["enable_icu_compiler"] is True

        # 13. Admin same-tenant DELETE succeeds (200)
        resp_del = await client.delete(
            f"{ENDPOINT_PATH}/{bundle_id}",
            headers=_auth_headers(tenant_id="tenant-a", role="admin"),
        )
        assert resp_del.status == 200
        assert (await resp_del.json())["status"] == "deleted"
