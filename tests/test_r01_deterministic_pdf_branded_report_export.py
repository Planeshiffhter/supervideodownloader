"""Comprehensive tests for R13-F24: R01 Deterministic PDF & Branded Report Export."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from export.pdf.r01_deterministic_pdf_branded_report_export_adapter import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    FEATURE_ID,
    FIXED_PDF_CREATION_DATE,
    OWNER_ID,
    PDF_STANDARD,
    SERVICE_APP_KEY,
    TABLE_NAME,
    AuthorizationError,
    AuthPrincipal,
    CircuitBreaker,
    CircuitState,
    DeterministicPdfARenderer,
    DeterministicPdfExportConfig,
    DeterministicPdfExportService,
    ErrorEnvelope,
    FeatureFlags,
    OtelSpanEmitter,
    R01UpstreamClient,
    RbacAuthorizer,
    SQLiteExportJobRepository,
    SSRFValidationError,
    TemplateReportSerializer,
    ValidationError,
    build_cloudevent,
    create_app,
    sanitize_html_text,
    validate_cloudevent_against_schema,
    validate_outbound_url,
    verify_record_audit_checksum,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-01"
    / "com.aether.r13.r01_deterministic_pdf_branded_report_export.v1.schema.json"
)


def _sample_report_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "title": "Q4 Media Pipeline Executive Report — {{region}}",
        "subtitle": "Prepared for {{client_name}}",
        "template_name": "executive_report_v1",
        "brand_theme": {
            "brand_name": "SuperVideoDownloader Studio",
            "primary_color": "#0F172A",
            "accent_color": "#2563EB",
            "background_color": "#FFFFFF",
            "text_color": "#111827",
            "font_family": "Helvetica",
            "logo_url": "https://cdn.example.com/assets/logo.png",
            "footer_text": "Confidential — {{region}}",
        },
        "kpi_cards": [
            {"label": "Downloads Completed", "value": "12,480", "delta": "+14.2%", "unit": "jobs"},
            {"label": "P95 Render Latency", "value": "42", "delta": "-18ms", "unit": "ms"},
        ],
        "sections": [
            {
                "heading": "Executive Summary",
                "body": "Pipeline throughput remained above SLA across {{region}}.",
                "bullets": [
                    "Zero checksum mismatches across 12,480 artifacts",
                    "Deterministic PDF/A-1b fallback verified byte-for-byte",
                ],
                "image_url": "https://cdn.example.com/charts/q4-throughput.png",
            }
        ],
        "tables": [
            {
                "caption": "Regional SLA Metrics",
                "headers": ["Region", "P95 (ms)", "Status"],
                "rows": [
                    ["{{region}}", "42", "PASS"],
                    ["EU-West", "58", "PASS"],
                ],
            }
        ],
        "variables": {
            "region": "US-East",
            "client_name": "Acme Media Corp",
        },
        "asset_urls": ["https://cdn.example.com/fonts/brand.woff2"],
    }
    payload.update(overrides)
    return payload


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    roles: str = "editor",
    subject: str = "user-1",
    idempotency_key: str | None = "idem-001",
    zed_token: str | None = "zed-tok-1",
    correlation_id: str = "corr-test-001",
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Roles": roles,
        "X-Subject": subject,
        "X-Correlation-Id": correlation_id,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


# ---------------------------------------------------------------------------
# 1. OWN-01 CloudEvent Schema Validation
# ---------------------------------------------------------------------------


def test_own01_schema_file_and_cloudevent_validation() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_ID
    assert schema["properties"]["owner"]["const"] == OWNER_ID

    with SQLiteExportJobRepository(":memory:") as repo:
        serializer = TemplateReportSerializer()
        renderer = DeterministicPdfARenderer()
        compiled = serializer.compile(serializer.parse_ast(_sample_report_payload()))
        pdf_bytes = renderer.render(compiled)
        pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()

        record = repo.insert_job(
            job_id="exp-schema-001",
            tenant_id="tenant-alpha",
            idempotency_key="idem-schema-001",
            status="COMPLETED_DEGRADED",
            payload={
                "ast_sha256": compiled.ast_sha256,
                "degraded_fallback_used": True,
                "html_sha256": compiled.html_sha256,
                "pdf_sha256": pdf_sha,
                "pdf_size_bytes": len(pdf_bytes),
                "render_duration_ms": 3.5,
                "renderer_mode": "local_deterministic_pdfa1b",
                "template_name": compiled.template_name,
            },
        )
        err_env = ErrorEnvelope(
            code=ERROR_CODE_PROVIDER_UNAVAILABLE,
            retryable=True,
            degraded_fallback_used=True,
            correlation_id="corr-schema-1",
            details={"reason": "upstream_offline"},
        )
        event = build_cloudevent(
            record=record,
            correlation_id="corr-schema-1",
            error_envelope=err_env,
        )
        errors = validate_cloudevent_against_schema(event, schema)
        assert errors == []

        # Mutated invalid event must be caught by validator
        bad_event = dict(event)
        bad_event["owner"] = "OWN-99"
        bad_event["unexpected_field"] = True
        bad_data = dict(event["data"])
        bad_data["pdf_sha256"] = "not-a-sha256"
        bad_event["data"] = bad_data
        bad_errors = validate_cloudevent_against_schema(bad_event, schema)
        assert len(bad_errors) >= 3


# ---------------------------------------------------------------------------
# 2. AST-to-HTML XSS Sanitization & Canonical Determinism
# ---------------------------------------------------------------------------


def test_ast_to_html_xss_sanitization_and_determinism() -> None:
    serializer = TemplateReportSerializer()
    xss_payload = _sample_report_payload(
        title='Quarterly Report <script>alert("xss")</script> {{evil_var}}',
        subtitle='<img src=x onerror="steal()">',
        variables={
            "evil_var": '<svg onload="alert(1)">&"\'',
            "region": "<b>APAC</b>",
            "client_name": "O'Reilly & <Friends>",
        },
        kpi_cards=[
            {
                "label": "<script>kpi</script>",
                "value": '100" onclick="hack()',
                "delta": "+5% <iframe src=x>",
                "unit": "%",
            }
        ],
    )
    ast_1 = serializer.parse_ast(xss_payload)
    compiled_1 = serializer.compile(ast_1)

    # Identical payload with reversed variable insertion order must produce exact same hashes
    reordered = dict(xss_payload)
    reordered["variables"] = {
        "client_name": "O'Reilly & <Friends>",
        "region": "<b>APAC</b>",
        "evil_var": '<svg onload="alert(1)">&"\'',
    }
    compiled_2 = serializer.compile(serializer.parse_ast(reordered))

    assert compiled_1.ast_sha256 == compiled_2.ast_sha256
    assert compiled_1.html_sha256 == compiled_2.html_sha256
    assert compiled_1.ast_json == compiled_2.ast_json
    assert compiled_1.html == compiled_2.html

    # Verify zero raw XSS tags or unescaped event handlers
    assert "<script>" not in compiled_1.html
    assert "<svg " not in compiled_1.html
    assert "<iframe" not in compiled_1.html
    assert 'onerror="steal()"' not in compiled_1.html
    assert 'onclick="hack()"' not in compiled_1.html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in compiled_1.html
    assert sanitize_html_text("a\x00<b>&'\"") == "a&lt;b&gt;&amp;&#x27;&quot;"


def test_serializer_rejects_css_injection_and_malformed_inputs() -> None:
    serializer = TemplateReportSerializer()

    with pytest.raises(ValidationError):
        serializer.parse_ast(_sample_report_payload(title="   "))

    with pytest.raises(ValidationError):
        bad_theme = dict(_sample_report_payload()["brand_theme"])
        bad_theme["primary_color"] = "#000000; background:url(javascript:alert(1))"
        serializer.parse_ast(_sample_report_payload(brand_theme=bad_theme))

    with pytest.raises(ValidationError):
        bad_theme = dict(_sample_report_payload()["brand_theme"])
        bad_theme["font_family"] = "Helvetica; }</style><script>alert(1)</script>"
        serializer.parse_ast(_sample_report_payload(brand_theme=bad_theme))


# ---------------------------------------------------------------------------
# 3. Deterministic Pure-Python PDF/A-1b Output & Structure Verification
# ---------------------------------------------------------------------------


def test_deterministic_pdfa1b_structure_reproducibility_and_xref_offsets() -> None:
    serializer = TemplateReportSerializer()
    renderer = DeterministicPdfARenderer()

    # Build a multi-page report with special PDF characters (parentheses & backslashes)
    long_bullets = [f"Item ({i}) path C:\\reports\\batch_{i} — verified" for i in range(60)]
    payload = _sample_report_payload(
        sections=[
            {
                "heading": "Multi-Page Audit Log (2026)",
                "body": "Contains (parentheses) and \\backslashes\\ that must be escaped.",
                "bullets": long_bullets,
            }
        ]
    )
    compiled = serializer.compile(serializer.parse_ast(payload))
    pdf_a = renderer.render(compiled)
    pdf_b = renderer.render(compiled)

    # 100% byte-for-byte deterministic
    assert pdf_a == pdf_b
    assert hashlib.sha256(pdf_a).hexdigest() == hashlib.sha256(pdf_b).hexdigest()

    # Valid PDF-1.4 header with PDF/A binary comment and %%EOF trailer
    assert pdf_a.startswith(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    assert pdf_a.endswith(b"%%EOF\n")

    # Core structural PDF/A-1b objects
    assert b"/Type /Catalog" in pdf_a
    assert b"/Type /Pages" in pdf_a
    assert b"/Type /Page" in pdf_a
    assert b"/BaseFont /Helvetica" in pdf_a
    assert b"<pdfaid:part>1</pdfaid:part>" in pdf_a
    assert b"<pdfaid:conformance>B</pdfaid:conformance>" in pdf_a
    assert f"/CreationDate ({FIXED_PDF_CREATION_DATE})".encode("ascii") in pdf_a
    assert b"/Count 2" in pdf_a

    # Verify xref table offsets point to exact `N 0 obj` positions in the binary
    startxref_match = re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf_a)
    assert startxref_match is not None
    xref_offset = int(startxref_match.group(1))
    assert pdf_a[xref_offset : xref_offset + 5] == b"xref\n"

    xref_block = pdf_a[xref_offset:].split(b"trailer\n")[0].decode("ascii").splitlines()
    assert xref_block[0] == "xref"
    assert xref_block[2] == "0000000000 65535 f "
    for obj_num, entry in enumerate(xref_block[3:], start=1):
        offset = int(entry.split()[0])
        expected_prefix = f"{obj_num} 0 obj\n".encode("ascii")
        assert pdf_a[offset : offset + len(expected_prefix)] == expected_prefix


def test_pdfa1b_render_p95_sla_under_900ms() -> None:
    serializer = TemplateReportSerializer()
    renderer = DeterministicPdfARenderer()
    payload = _sample_report_payload()

    durations_ms: list[float] = []
    hashes: set[str] = set()
    for _ in range(25):
        t0 = time.perf_counter()
        compiled = serializer.compile(serializer.parse_ast(payload))
        pdf_bytes = renderer.render(compiled)
        durations_ms.append((time.perf_counter() - t0) * 1000.0)
        hashes.add(hashlib.sha256(pdf_bytes).hexdigest())

    durations_ms.sort()
    p95_ms = durations_ms[int(len(durations_ms) * 0.95) - 1]
    assert len(hashes) == 1
    assert p95_ms < 900.0
    assert p95_ms < 500.0


# ---------------------------------------------------------------------------
# 4. SSRF Protection (Renderer URL + Asset/Logo URLs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/render",
        "https://localhost/render",
        "https://10.0.0.12/render",
        "https://172.16.0.5/render",
        "https://192.168.1.50/logo.png",
        "https://0.0.0.0/render",
        "https://[::1]/render",
        "https://[::ffff:127.0.0.1]/render",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/render",
        "https://2130706433/render",
        "https://0x7f000001/render",
        "file:///etc/passwd",
        "ftp://example.com/logo.png",
        "javascript:alert(1)",
        "https://admin:secret@cdn.example.com/logo.png",
        "https://cdn.example.com/logo.png\r\nX-Injected: true",
        "",
    ],
)
def test_ssrf_blocks_disallowed_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_outbound_url(blocked_url)


def test_ssrf_allows_public_https_url() -> None:
    valid = "https://cdn.example.com/assets/brand-logo.png"
    assert validate_outbound_url(valid) == valid


async def test_ssrf_blocks_asset_urls_and_upstream_renderer_url() -> None:
    app = create_app()
    async with TestClient(TestServer(app)) as client:
        bad_theme = dict(_sample_report_payload()["brand_theme"])
        bad_theme["logo_url"] = "http://169.254.169.254/latest/meta-data/"
        resp = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(brand_theme=bad_theme),
            headers=_auth_headers(idempotency_key="ssrf-logo"),
        )
        assert resp.status == 400
        body = await resp.json()
        assert body["error"]["code"] == "SSRF_BLOCKED"

        resp2 = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(asset_urls=["https://10.0.0.1/secret.png"]),
            headers=_auth_headers(idempotency_key="ssrf-asset"),
        )
        assert resp2.status == 400
        body2 = await resp2.json()
        assert body2["error"]["code"] == "SSRF_BLOCKED"

    # Also verify upstream R01 client rejects SSRF renderer URL directly
    cb = CircuitBreaker()
    upstream = R01UpstreamClient(
        renderer_url="https://169.254.169.254/render",
        circuit_breaker=cb,
    )
    try:
        serializer = TemplateReportSerializer()
        compiled = serializer.compile(serializer.parse_ast(_sample_report_payload()))
        with pytest.raises(SSRFValidationError):
            await upstream.render_pdf(
                compiled=compiled,
                tenant_id="tenant-alpha",
                correlation_id="corr-ssrf",
            )
    finally:
        await upstream.aclose()


# ---------------------------------------------------------------------------
# 5. Tenant Isolation, Cross-Tenant IDOR (404), Idempotency (201/200/409)
# ---------------------------------------------------------------------------


async def test_tenant_isolation_idor_404_and_idempotency_201_200_409() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    app = create_app()
    async with TestClient(TestServer(app)) as client:
        payload = _sample_report_payload()

        # 201 Created
        r1 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="key-100"),
        )
        assert r1.status == 201
        d1 = await r1.json()
        assert d1["replayed"] is False
        assert d1["job"]["status"] == "COMPLETED"
        assert validate_cloudevent_against_schema(d1["cloudevent"], schema) == []
        job_id = d1["job"]["id"]
        pdf_bytes_1 = base64.b64decode(d1["pdf_base64"])
        assert pdf_bytes_1.startswith(b"%PDF-1.4")

        # 200 Idempotent Replay
        r2 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="key-100"),
        )
        assert r2.status == 200
        d2 = await r2.json()
        assert d2["replayed"] is True
        assert d2["job"]["id"] == job_id
        assert d2["job"]["pdf_sha256"] == d1["job"]["pdf_sha256"]

        # 409 Conflict (same tenant + same idempotency key + different payload)
        r3 = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(title="Mutated Title"),
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="key-100"),
        )
        assert r3.status == 409
        d3 = await r3.json()
        assert d3["error"]["code"] == "IDEMPOTENCY_CONFLICT"

        # Same idempotency key in another tenant succeeds with 201
        r4 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-beta", idempotency_key="key-100"),
        )
        assert r4.status == 201
        d4 = await r4.json()
        assert d4["job"]["id"] != job_id

        # Same-tenant GET job and GET PDF succeed
        g1 = await client.get(
            f"{ENDPOINT_PATH}/{job_id}",
            headers=_auth_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert g1.status == 200
        gd1 = await g1.json()
        assert gd1["job"]["audit_verified"] is True

        p1 = await client.get(
            f"{ENDPOINT_PATH}/{job_id}/pdf",
            headers=_auth_headers(tenant_id="tenant-alpha", roles="viewer"),
        )
        assert p1.status == 200
        assert p1.content_type == "application/pdf"
        raw_pdf = await p1.read()
        assert raw_pdf == pdf_bytes_1
        assert p1.headers["X-PDF-Standard"] == PDF_STANDARD

        # Cross-tenant IDOR attempts return 404 on metadata, PDF, and SSE stream
        for suffix in ("", "/pdf", "/stream"):
            idor = await client.get(
                f"{ENDPOINT_PATH}/{job_id}{suffix}",
                headers=_auth_headers(tenant_id="tenant-beta", roles="admin"),
            )
            assert idor.status == 404


def test_sqlite_schema_and_audit_checksum_tamper_detection() -> None:
    with SQLiteExportJobRepository(":memory:") as repo:
        record = repo.insert_job(
            job_id="exp-audit-1",
            tenant_id="tenant-alpha",
            idempotency_key="audit-key-1",
            status="COMPLETED",
            payload={"ast_sha256": "a" * 64},
        )
        assert verify_record_audit_checksum(record) is True
        assert len(repo.list_by_tenant(tenant_id="tenant-alpha")) == 1
        assert repo.list_by_tenant(tenant_id="tenant-other") == []

        # Verify exact SQLite table & columns exist
        assert repo._conn is not None
        cols = {
            row["name"]
            for row in repo._conn.execute(f"PRAGMA table_info({TABLE_NAME})").fetchall()
        }
        assert cols == {
            "id",
            "tenant_id",
            "idempotency_key",
            "status",
            "payload_json",
            "audit_checksum",
            "created_at",
            "updated_at",
        }

        tampered = type(record)(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status="FAILED",
            payload_json=record.payload_json,
            audit_checksum=record.audit_checksum,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )
        assert verify_record_audit_checksum(tampered) is False


# ---------------------------------------------------------------------------
# 6. Circuit Breaker, 3 Jittered Retries, & <500ms Fallback [SES-2]
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_fails_30s_recovery() -> None:
    now = [100.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        monotonic_clock=lambda: now[0],
    )
    assert cb.state == CircuitState.CLOSED
    for _ in range(4):
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.failure_count == 5
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    now[0] += 29.9
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    now[0] += 0.2
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.failure_count == 0


async def test_upstream_retries_on_429_5xx_then_succeeds() -> None:
    attempts = {"count": 0}

    async def mock_render(_request: web.Request) -> web.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return web.Response(status=429, text="rate limited")
        if attempts["count"] == 2:
            return web.Response(status=503, text="service unavailable")
        if attempts["count"] == 3:
            return web.Response(status=502, text="bad gateway")
        return web.Response(
            status=200,
            body=b"%PDF-1.4\n%upstream\n%%EOF\n",
            content_type="application/pdf",
        )

    upstream_app = web.Application()
    upstream_app.router.add_post("/render", mock_render)

    async with TestServer(upstream_app) as upstream_server:
        render_url = str(upstream_server.make_url("/render"))
        config = DeterministicPdfExportConfig(
            r01_renderer_url=render_url,
            max_retries=3,
            retry_base_delay_seconds=0.001,
            retry_max_jitter_seconds=0.001,
            allow_http_hosts=frozenset({"127.0.0.1"}),
        )
        app = create_app(config=config)
        async with TestClient(TestServer(app)) as client:
            resp = await client.post(
                ENDPOINT_PATH,
                json=_sample_report_payload(),
                headers=_auth_headers(idempotency_key="retry-ok-1"),
            )
            assert resp.status == 201
            data = await resp.json()
            assert attempts["count"] == 4
            assert data["degraded_fallback_used"] is False
            assert data["job"]["renderer_mode"] == "r01_upstream"
            assert data["job"]["status"] == "COMPLETED"
            assert app[SERVICE_APP_KEY].circuit_breaker.state == CircuitState.CLOSED


async def test_upstream_unavailable_triggers_fast_deterministic_fallback_and_503_when_disabled() -> None:
    async def always_503(_request: web.Request) -> web.Response:
        return web.Response(status=503, text="chromium crashed")

    upstream_app = web.Application()
    upstream_app.router.add_post("/render", always_503)

    async with TestServer(upstream_app) as upstream_server:
        render_url = str(upstream_server.make_url("/render"))

        # Case 1: Fallback enabled -> <500ms deterministic PDF/A-1b + OWN01_PROVIDER_UNAVAILABLE envelope
        cfg_fallback = DeterministicPdfExportConfig(
            r01_renderer_url=render_url,
            max_retries=3,
            retry_base_delay_seconds=0.001,
            retry_max_jitter_seconds=0.001,
            allow_http_hosts=frozenset({"127.0.0.1"}),
        )
        app_fb = create_app(config=cfg_fallback)
        async with TestClient(TestServer(app_fb)) as client:
            t0 = time.perf_counter()
            resp = await client.post(
                ENDPOINT_PATH,
                json=_sample_report_payload(),
                headers=_auth_headers(idempotency_key="fallback-1"),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert resp.status == 201
            assert elapsed_ms < 500.0
            data = await resp.json()
            assert data["degraded_fallback_used"] is True
            assert data["job"]["status"] == "COMPLETED_DEGRADED"
            assert data["job"]["renderer_mode"] == "local_deterministic_pdfa1b"
            assert data["error"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
            assert data["error"]["retryable"] is True
            assert data["error"]["degraded_fallback_used"] is True
            assert data["error"]["correlation_id"] == "corr-test-001"
            pdf_bytes = base64.b64decode(data["pdf_base64"])
            assert pdf_bytes.startswith(b"%PDF-1.4")
            assert pdf_bytes.endswith(b"%%EOF\n")

            # Next call pushes circuit breaker over 5 failures -> OPEN
            resp2 = await client.post(
                ENDPOINT_PATH,
                json=_sample_report_payload(title="Second Degraded Report"),
                headers=_auth_headers(idempotency_key="fallback-2"),
            )
            assert resp2.status == 201
            assert app_fb[SERVICE_APP_KEY].circuit_breaker.state == CircuitState.OPEN

        # Case 2: Fallback disabled -> HTTP 503 with OWN01_PROVIDER_UNAVAILABLE envelope
        cfg_no_fb = DeterministicPdfExportConfig(
            r01_renderer_url=render_url,
            max_retries=1,
            retry_base_delay_seconds=0.001,
            retry_max_jitter_seconds=0.001,
            allow_http_hosts=frozenset({"127.0.0.1"}),
            feature_flags=FeatureFlags(enable_local_pdfa_fallback=False),
        )
        app_no_fb = create_app(config=cfg_no_fb)
        async with TestClient(TestServer(app_no_fb)) as client:
            resp = await client.post(
                ENDPOINT_PATH,
                json=_sample_report_payload(),
                headers=_auth_headers(idempotency_key="no-fallback-1"),
            )
            assert resp.status == 503
            data = await resp.json()
            assert data["error"]["code"] == ERROR_CODE_PROVIDER_UNAVAILABLE
            assert data["error"]["retryable"] is True
            assert data["error"]["degraded_fallback_used"] is False


# ---------------------------------------------------------------------------
# 7. SSE Progress Streaming
# ---------------------------------------------------------------------------


async def test_sse_progress_streaming() -> None:
    app = create_app()
    async with TestClient(TestServer(app)) as client:
        create_resp = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(),
            headers=_auth_headers(idempotency_key="sse-job-1"),
        )
        assert create_resp.status == 201
        created = await create_resp.json()
        job_id = created["job"]["id"]

        stream_resp = await client.get(
            f"{ENDPOINT_PATH}/{job_id}/stream",
            headers=_auth_headers(roles="viewer"),
        )
        assert stream_resp.status == 200
        assert stream_resp.content_type == "text/event-stream"
        raw_text = await stream_resp.text()

        frames = [chunk.strip() for chunk in raw_text.strip().split("\n\n") if chunk.strip()]
        assert len(frames) == 4
        assert "event: progress" in frames[0]
        assert "event: complete" in frames[-1]

        last_data_line = [line for line in frames[-1].splitlines() if line.startswith("data: ")][0]
        last_payload = json.loads(last_data_line[len("data: ") :])
        assert last_payload["percent"] == 100
        assert last_payload["pdf_sha256"] == created["job"]["pdf_sha256"]
        assert last_payload["pdf_standard"] == PDF_STANDARD


# ---------------------------------------------------------------------------
# 8. Standalone RBAC, 60s ZedToken Read Cache, Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    eval_calls = {"count": 0}
    backend_down = {"down": False}

    def policy_fn(principal: AuthPrincipal, permission: str) -> bool:
        eval_calls["count"] += 1
        if backend_down["down"]:
            raise RuntimeError("policy backend unreachable")
        if permission == "export:read":
            return "viewer" in principal.roles or "editor" in principal.roles
        return "editor" in principal.roles

    authorizer = RbacAuthorizer(
        read_cache_ttl_seconds=60.0,
        enable_read_cache=True,
        fail_closed_writes=True,
        policy_evaluator=policy_fn,
        monotonic_clock=lambda: now[0],
    )

    viewer = AuthPrincipal(
        subject="alice",
        tenant_id="tenant-alpha",
        roles=frozenset({"viewer"}),
        zed_token="zt-abc-123",
    )
    editor = AuthPrincipal(
        subject="bob",
        tenant_id="tenant-alpha",
        roles=frozenset({"editor"}),
        zed_token="zt-bob-456",
    )

    # First read evaluates policy and populates 60s ZedToken cache
    authorizer.authorize_read(viewer)
    assert eval_calls["count"] == 1
    assert authorizer.cached_read_entries == 1

    # Policy outage during 60s cache window: cached read still succeeds
    backend_down["down"] = True
    now[0] += 30.0
    authorizer.authorize_read(viewer)
    assert eval_calls["count"] == 1

    # Writes ALWAYS bypass cache and fail closed when policy backend is down
    with pytest.raises(AuthorizationError):
        authorizer.authorize_write(editor)

    # After 60s TTL expires, read cache misses and fails closed too
    now[0] += 31.0
    with pytest.raises(AuthorizationError):
        authorizer.authorize_read(viewer)


async def test_http_rbac_blocks_viewer_writes_and_missing_tenant() -> None:
    app = create_app()
    async with TestClient(TestServer(app)) as client:
        r_viewer = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(),
            headers=_auth_headers(roles="viewer", idempotency_key="rbac-1"),
        )
        assert r_viewer.status == 403

        r_no_tenant = await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(),
            headers=_auth_headers(tenant_id="", roles="admin", idempotency_key="rbac-2"),
        )
        assert r_no_tenant.status == 403


# ---------------------------------------------------------------------------
# 9. OTel 1000-Event Ring Buffer & Health Endpoint [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_bounds_at_1000_events() -> None:
    emitter = OtelSpanEmitter(capacity=1000, enabled=True)
    for i in range(1250):
        emitter.emit(
            name=f"span-{i}",
            duration_ms=float(i) * 0.1,
            status="OK",
            attributes={"index": i},
        )
    assert emitter.capacity == 1000
    assert emitter.count == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "span-250"
    assert snap[-1].name == "span-1249"


async def test_health_endpoint_and_otel_telemetry_recording() -> None:
    app = create_app()
    async with TestClient(TestServer(app)) as client:
        await client.post(
            ENDPOINT_PATH,
            json=_sample_report_payload(),
            headers=_auth_headers(idempotency_key="health-job-1"),
        )
        health = await client.get(f"{ENDPOINT_PATH}/health")
        assert health.status == 200
        data = await health.json()
        assert data["feature_id"] == FEATURE_ID
        assert data["contract"] == CONTRACT_ID
        assert data["owner"] == OWNER_ID
        assert data["cloudevent_type"] == CLOUDEVENT_TYPE
        assert data["circuit_state"] == "CLOSED"
        assert data["otel_capacity"] == 1000
        assert data["otel_buffered_spans"] >= 1
        assert data["feature_flags"]["enable_local_pdfa_fallback"] is True
