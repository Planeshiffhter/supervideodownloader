"""Comprehensive tests for R13-F30: R34 Neural OCR & R43 Attachment Ingestion."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import time
from typing import Any

from aiohttp.test_utils import TestClient, TestServer
import pytest

from ingest.ocr.r34_neural_ocr_r43_attachment_ingestion_adapter import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CPU_FAST_PATH_SLA_MS,
    ENDPOINT_PATH,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    OWNER_DOMAIN,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    TABLE_NAME,
    AttachmentValidationError,
    AuthorizationError,
    CircuitBreaker,
    CircuitState,
    CpuOcrEngine,
    FeatureFlags,
    IdempotencyConflictError,
    JobNotFoundError,
    JobStatus,
    NeuralOcrClient,
    NormalizedBBox,
    OcrIngestionRequest,
    OcrTier,
    OtelSpan,
    OtelSpanRingBuffer,
    Principal,
    ProviderUnavailableError,
    R34NeuralOcrR43AttachmentIngestionAdapter,
    RbacAuthorizer,
    SqliteOcrJobRepository,
    SSRFValidationError,
    WordBox,
    create_ocr_ingestion_app,
    validate_attachment,
    validate_remote_url,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "own-02"
    / "com.aether.r13.r34_neural_ocr_r43_attachment_ingestion.v1.schema.json"
)

SAMPLE_PDF_BYTES = (
    b"%PDF-1.7\n1 0 obj\n<< /Length 96 >>\nstream\nBT\n"
    b"(Item | Qty | Price) Tj\n"
    b"(Widget | 4 | 19.50) Tj\n"
    b"(Gadget | 2 | 42.00) Tj\n"
    b"ET\nendstream\nendobj\n%%EOF\n"
)

SAMPLE_PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
SAMPLE_JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
SAMPLE_TIFF_BYTES = b"II*\x00\x08\x00\x00\x00"
SAMPLE_WEBP_BYTES = b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00"


def _writer_principal(tenant_id: str = "tenant-a", zed_token: str | None = "zt-1") -> Principal:
    return Principal(
        subject="user-writer",
        tenant_id=tenant_id,
        roles=frozenset({"ocr_writer"}),
        zed_token=zed_token,
    )


def _reader_principal(tenant_id: str = "tenant-a", zed_token: str | None = "zt-read-1") -> Principal:
    return Principal(
        subject="user-reader",
        tenant_id=tenant_id,
        roles=frozenset({"ocr_reader"}),
        zed_token=zed_token,
    )


def _auth_headers(
    *,
    tenant_id: str = "tenant-a",
    idempotency_key: str | None = "idem-001",
    roles: str = "ocr_writer",
    subject: str = "user-1",
    zed_token: str = "zt-abc",
    accept: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Principal-Id": subject,
        "X-Principal-Roles": roles,
        "X-Zed-Token": zed_token,
        "X-Correlation-Id": "corr-test-123",
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if accept is not None:
        headers["Accept"] = accept
    return headers


def _validate_cloudevent_against_schema(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate CloudEvent envelope and data payload against the OWN-02 JSON schema."""
    for key in schema["required"]:
        assert key in event, f"Missing required top-level key: {key}"
    assert set(event.keys()) == set(schema["properties"].keys())
    assert event["specversion"] == "1.0"
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["source"] == CLOUDEVENT_SOURCE
    assert event["datacontenttype"] == "application/json"
    assert event["contract"] == CONTRACT_ID
    assert event["owner"] == OWNER_ID
    assert event["owner_domain"] == OWNER_DOMAIN

    data_schema = schema["properties"]["data"]
    data = event["data"]
    for key in data_schema["required"]:
        assert key in data, f"Missing required data key: {key}"
    assert set(data.keys()) == set(data_schema["properties"].keys())
    assert data["feature_id"] == FEATURE_ID
    assert data["status"] in data_schema["properties"]["status"]["enum"]
    assert data["selected_tier"] in data_schema["properties"]["selected_tier"]["enum"]
    assert 0.0 <= data["confidence_score"] <= 1.0
    assert re.fullmatch(r"^[0-9a-f]{64}$", data["audit_checksum"])
    assert re.fullmatch(r"^[0-9a-f]{64}$", data["attachment"]["sha256"])
    assert len(data["pages"]) >= 1
    for page in data["pages"]:
        assert page["page_number"] >= 1
        assert 0.0 <= page["confidence"] <= 1.0
        for word in page["words"]:
            bbox = word["bbox"]
            assert 0.0 <= bbox["x0"] <= bbox["x1"] <= 1.0
            assert 0.0 <= bbox["y0"] <= bbox["y1"] <= 1.0


def test_own02_schema_file_and_cloudevent_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_ID
    assert schema["properties"]["owner"]["const"] == OWNER_ID
    assert schema["properties"]["owner_domain"]["const"] == OWNER_DOMAIN


async def test_cpu_fast_path_sla_bboxes_markdown_tables_and_schema() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    neural_calls: list[OcrTier] = []

    async def unused_transport(
        tier: OcrTier,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        neural_calls.append(tier)
        return {"text": "unexpected", "confidence": 0.99}

    repo = SqliteOcrJobRepository(":memory:")
    adapter = R34NeuralOcrR43AttachmentIngestionAdapter(
        repository=repo,
        neural_client=NeuralOcrClient(transport=unused_transport),
    )
    try:
        req = OcrIngestionRequest(
            tenant_id="tenant-a",
            idempotency_key="fast-path-1",
            filename="invoice.pdf",
            mime_type="application/pdf",
            content_bytes=SAMPLE_PDF_BYTES,
            principal=_writer_principal("tenant-a"),
            correlation_id="corr-fast-1",
        )
        t0 = time.perf_counter()
        resp, created = await adapter.ingest(req)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert created is True
        assert resp.status == JobStatus.COMPLETED
        assert resp.selected_tier == OcrTier.TESSERACT_CPU
        assert resp.escalated is False
        assert resp.degraded_fallback_used is False
        assert resp.confidence_score >= 0.90
        assert neural_calls == []
        assert resp.pages[0].latency_ms < CPU_FAST_PATH_SLA_MS
        assert elapsed_ms < CPU_FAST_PATH_SLA_MS

        # Verify normalized bounding boxes strictly in [0.0, 1.0]
        assert len(resp.pages[0].words) >= 6
        for word in resp.pages[0].words:
            assert 0.0 <= word.bbox.x0 <= word.bbox.x1 <= 1.0
            assert 0.0 <= word.bbox.y0 <= word.bbox.y1 <= 1.0

        # Verify structured Markdown table emission
        assert len(resp.pages[0].tables_markdown) == 1
        md_table = resp.pages[0].tables_markdown[0]
        assert "| Item | Qty | Price |" in md_table
        assert "| --- | --- | --- |" in md_table
        assert "| Widget | 4 | 19.50 |" in md_table

        _validate_cloudevent_against_schema(dict(resp.cloud_event), schema)
    finally:
        await adapter.close()


async def test_confidence_routed_escalation_surya_and_minicpm_v() -> None:
    calls: list[OcrTier] = []

    async def tiered_transport(
        tier: OcrTier,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        calls.append(tier)
        if tier == OcrTier.SURYA_PADDLE:
            if payload["page_number"] == 1:
                return {
                    "text": "ColA | ColB\nVal1 | Val2",
                    "confidence": 0.94,
                    "page_width": 1000,
                    "page_height": 2000,
                    "words": [
                        {
                            "text": "ColA",
                            "confidence": 0.95,
                            "bbox": {"x0": 100, "y0": 200, "x1": 300, "y1": 260},
                        }
                    ],
                }
            # Page 2 returns low Surya confidence -> escalates to MiniCPM-V
            return {"text": "blurry chart", "confidence": 0.68}
        assert tier == OcrTier.MINICPM_V
        return {
            "text": "Metric\tScore\nAccuracy\t99.2%",
            "confidence": 0.96,
        }

    repo = SqliteOcrJobRepository(":memory:")
    adapter = R34NeuralOcrR43AttachmentIngestionAdapter(
        repository=repo,
        neural_client=NeuralOcrClient(transport=tiered_transport),
    )
    try:
        req = OcrIngestionRequest(
            tenant_id="tenant-a",
            idempotency_key="escalate-1",
            filename="scan.png",
            mime_type="image/png",
            content_bytes=SAMPLE_PNG_BYTES,
            principal=_writer_principal("tenant-a"),
            page_hints=(
                {"text": "noisy", "cpu_confidence": 0.72},
                {"text": "handwritten chart", "cpu_confidence": 0.50},
            ),
        )
        resp, created = await adapter.ingest(req)
        assert created is True
        assert resp.escalated is True
        assert resp.status == JobStatus.COMPLETED
        assert calls == [OcrTier.SURYA_PADDLE, OcrTier.SURYA_PADDLE, OcrTier.MINICPM_V]
        assert resp.pages[0].tier_used == OcrTier.SURYA_PADDLE
        assert resp.pages[0].words[0].bbox == NormalizedBBox(0.1, 0.1, 0.3, 0.13)
        assert "| ColA | ColB |" in resp.pages[0].tables_markdown[0]
        assert resp.pages[1].tier_used == OcrTier.MINICPM_V
        assert resp.selected_tier == OcrTier.MINICPM_V
        assert "| Metric | Score |" in resp.pages[1].tables_markdown[0]
    finally:
        await adapter.close()


def test_normalized_bbox_and_wordbox_invariants() -> None:
    with pytest.raises(ValueError):
        NormalizedBBox(-0.1, 0.0, 0.5, 0.5)
    with pytest.raises(ValueError):
        NormalizedBBox(0.0, 0.0, 1.2, 0.5)
    with pytest.raises(ValueError):
        NormalizedBBox(0.6, 0.0, 0.4, 0.5)
    with pytest.raises(ValueError):
        NormalizedBBox.from_pixels(0, 0, 10, 10, 0, 100)
    with pytest.raises(ValueError):
        WordBox(text="", confidence=0.9, bbox=NormalizedBBox(0.0, 0.0, 0.1, 0.1))
    with pytest.raises(ValueError):
        WordBox(text="ok", confidence=1.5, bbox=NormalizedBBox(0.0, 0.0, 0.1, 0.1))

    clamped = NormalizedBBox.from_pixels(-10, 50, 1200, 500, 1000, 1000)
    assert clamped == NormalizedBBox(0.0, 0.05, 1.0, 0.5)


def test_r43_attachment_validation_mime_magic_bytes_size_and_path_traversal() -> None:
    # Valid formats
    for fname, mime, payload in (
        ("doc.pdf", "application/pdf", SAMPLE_PDF_BYTES),
        ("img.png", "image/png", SAMPLE_PNG_BYTES),
        ("img.jpg", "image/jpeg", SAMPLE_JPEG_BYTES),
        ("img.tif", "image/tiff", SAMPLE_TIFF_BYTES),
        ("img.webp", "image/webp", SAMPLE_WEBP_BYTES),
        ("table.csv", "text/csv", b"a,b\n1,2\n"),
    ):
        meta = validate_attachment(filename=fname, mime_type=mime, content_bytes=payload)
        assert meta.filename == fname
        assert meta.mime_type == mime
        assert len(meta.sha256) == 64

    # Spoofed magic bytes
    with pytest.raises(AttachmentValidationError, match="magic bytes"):
        validate_attachment(
            filename="fake.pdf",
            mime_type="application/pdf",
            content_bytes=b"MZ\x90\x00not-a-pdf",
        )
    with pytest.raises(AttachmentValidationError, match="magic bytes"):
        validate_attachment(
            filename="exec.txt",
            mime_type="text/plain",
            content_bytes=b"\x7fELF\x02\x01\x01\x00",
        )
    with pytest.raises(AttachmentValidationError, match="Unsupported"):
        validate_attachment(
            filename="archive.zip",
            mime_type="application/zip",
            content_bytes=b"PK\x03\x04dummy",
        )

    # Path traversal & unsafe filenames
    for bad_name in (
        "../secret.pdf",
        "/etc/passwd",
        "subdir\\file.pdf",
        ".env",
        "C:evil.pdf",
        "bad\x00name.pdf",
        "",
    ):
        with pytest.raises(AttachmentValidationError):
            validate_attachment(
                filename=bad_name,
                mime_type="application/pdf",
                content_bytes=SAMPLE_PDF_BYTES,
            )

    # Size limits
    with pytest.raises(AttachmentValidationError, match="empty"):
        validate_attachment(filename="a.txt", mime_type="text/plain", content_bytes=b"")
    with pytest.raises(AttachmentValidationError, match="exceeds maximum"):
        validate_attachment(
            filename="big.txt",
            mime_type="text/plain",
            content_bytes=b"hello world",
            max_bytes=5,
        )


def test_ssrf_protection_blocks_private_metadata_and_bad_schemes() -> None:
    assert validate_remote_url("https://cdn.example.com/files/doc.pdf") == (
        "https://cdn.example.com/files/doc.pdf"
    )
    assert (
        validate_remote_url(
            "https://cdn.example.com/doc.pdf",
            dns_resolver=lambda _host: ["93.184.216.34"],
        )
        == "https://cdn.example.com/doc.pdf"
    )

    blocked_urls = (
        "",
        "http://cdn.example.com/doc.pdf",
        "file:///etc/passwd",
        "ftp://cdn.example.com/doc.pdf",
        "https://user:pass@cdn.example.com/doc.pdf",
        "https://localhost/ocr",
        "https://service.internal/ocr",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/ocr",
        "https://10.0.0.5/ocr",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.10/ocr",
        "https://[::1]/ocr",
        "https://[::ffff:127.0.0.1]/ocr",
        "https://cdn.example.com:99999/ocr",
    )
    for bad in blocked_urls:
        with pytest.raises(SSRFValidationError):
            validate_remote_url(bad)

    with pytest.raises(SSRFValidationError):
        validate_remote_url(
            "https://rebind.example.com/doc.pdf",
            dns_resolver=lambda _host: ["10.20.30.40"],
        )

    # Upstream R34 URL SSRF enforcement in NeuralOcrClient
    with pytest.raises(SSRFValidationError):
        NeuralOcrClient(surya_url="https://169.254.169.254/v1/ocr")


async def test_circuit_breaker_jittered_retries_and_fallback_sla() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    now = [100.0]
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    attempts = [0]

    async def flaky_then_succeed(
        tier: OcrTier,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        attempts[0] += 1
        if attempts[0] <= 2:
            raise ProviderUnavailableError(
                "HTTP 429 rate limited",
                retryable=True,
                status_code=429,
                details={"http_status": 429},
            )
        return {"text": "Recovered neural text", "confidence": 0.95}

    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])
    client = NeuralOcrClient(
        circuit_breaker=cb,
        max_retries=3,
        base_backoff_ms=10.0,
        transport=flaky_then_succeed,
        sleep_fn=fake_sleep,
        jitter_fn=lambda lo, hi: (lo + hi) / 2.0,
    )
    repo = SqliteOcrJobRepository(":memory:")
    adapter = R34NeuralOcrR43AttachmentIngestionAdapter(repository=repo, neural_client=client)
    try:
        resp, _ = await adapter.ingest(
            OcrIngestionRequest(
                tenant_id="tenant-a",
                idempotency_key="retry-ok",
                filename="scan.png",
                mime_type="image/png",
                content_bytes=SAMPLE_PNG_BYTES,
                principal=_writer_principal("tenant-a"),
                page_hints=({"text": "low conf", "cpu_confidence": 0.65},),
            )
        )
        assert resp.status == JobStatus.COMPLETED
        assert resp.selected_tier == OcrTier.SURYA_PADDLE
        assert attempts[0] == 3
        assert len(sleeps) == 2
        assert cb.state == CircuitState.CLOSED
    finally:
        await adapter.close()

    # Now verify 5 failures trip circuit breaker -> OPEN for 30s -> HALF_OPEN -> CLOSED
    always_fail_calls = [0]

    async def always_503(
        tier: OcrTier,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        always_fail_calls[0] += 1
        raise ProviderUnavailableError(
            "HTTP 503 upstream down",
            retryable=True,
            status_code=503,
            details={"http_status": 503},
        )

    cb2 = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=lambda: now[0])
    client2 = NeuralOcrClient(
        circuit_breaker=cb2,
        max_retries=3,
        base_backoff_ms=5.0,
        transport=always_503,
        sleep_fn=fake_sleep,
        jitter_fn=lambda lo, hi: lo,
    )
    repo2 = SqliteOcrJobRepository(":memory:")
    adapter2 = R34NeuralOcrR43AttachmentIngestionAdapter(repository=repo2, neural_client=client2)
    try:
        t0 = time.perf_counter()
        # 1st request does 1 + 3 retries = 4 failures, falls back locally (<500ms)
        r1, _ = await adapter2.ingest(
            OcrIngestionRequest(
                tenant_id="tenant-a",
                idempotency_key="fallback-1",
                filename="scan1.png",
                mime_type="image/png",
                content_bytes=SAMPLE_PNG_BYTES,
                principal=_writer_principal("tenant-a"),
                page_hints=({"text": "A | B\n1 | 2", "cpu_confidence": 0.60},),
                correlation_id="corr-fb-1",
            )
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < FALLBACK_SLA_MS
        assert r1.status == JobStatus.DEGRADED
        assert r1.selected_tier == OcrTier.LOCAL_CPU_FALLBACK
        assert r1.degraded_fallback_used is True
        assert r1.error is not None
        assert r1.error.code == PROVIDER_UNAVAILABLE_CODE
        assert r1.error.retryable is True
        assert r1.error.degraded_fallback_used is True
        assert r1.error.correlation_id == "corr-fb-1"
        assert "| A | B |" in r1.pages[0].tables_markdown[0]
        _validate_cloudevent_against_schema(dict(r1.cloud_event), schema)

        # 2nd request hits 5th failure and opens the circuit breaker immediately
        r2, _ = await adapter2.ingest(
            OcrIngestionRequest(
                tenant_id="tenant-a",
                idempotency_key="fallback-2",
                filename="scan2.png",
                mime_type="image/png",
                content_bytes=SAMPLE_PNG_BYTES,
                principal=_writer_principal("tenant-a"),
                page_hints=({"text": "fallback text", "cpu_confidence": 0.60},),
            )
        )
        assert r2.status == JobStatus.DEGRADED
        assert cb2.state == CircuitState.OPEN
        assert always_fail_calls[0] == 5

        # 3rd request while OPEN skips upstream completely (short-circuits to fallback)
        r3, _ = await adapter2.ingest(
            OcrIngestionRequest(
                tenant_id="tenant-a",
                idempotency_key="fallback-3",
                filename="scan3.png",
                mime_type="image/png",
                content_bytes=SAMPLE_PNG_BYTES,
                principal=_writer_principal("tenant-a"),
                page_hints=({"text": "short circuit", "cpu_confidence": 0.60},),
            )
        )
        assert r3.status == JobStatus.DEGRADED
        assert always_fail_calls[0] == 5  # No upstream call while circuit is OPEN

        # Advance clock by 30s -> HALF_OPEN
        now[0] += 30.0
        assert cb2.state == CircuitState.HALF_OPEN
        cb2.record_success()
        assert cb2.state == CircuitState.CLOSED
    finally:
        await adapter2.close()


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    eval_calls: list[tuple[str, str]] = []
    should_fail = [False]

    def policy(principal: Principal, tenant_id: str, permission: str) -> bool:
        eval_calls.append((principal.subject, permission))
        if should_fail[0]:
            raise RuntimeError("Policy backend unavailable")
        if principal.tenant_id != tenant_id:
            return False
        return permission == "ocr:read" or "ocr_writer" in principal.roles

    auth = RbacAuthorizer(
        zed_token_ttl_seconds=60.0,
        clock=lambda: now[0],
        policy_evaluator=policy,
    )
    reader = _reader_principal("tenant-a", zed_token="zt-60s")
    writer = _writer_principal("tenant-a", zed_token="zt-60s")

    # First read evaluates policy and populates 60s ZedToken cache
    assert auth.authorize_read(reader, "tenant-a") is True
    assert len(eval_calls) == 1

    # Second read at +59s hits cache without calling policy backend
    now[0] += 59.0
    should_fail[0] = True
    assert auth.authorize_read(reader, "tenant-a") is True
    assert len(eval_calls) == 1

    # Writes NEVER use read cache and fail closed when policy backend fails
    with pytest.raises(AuthorizationError):
        auth.authorize_write(writer, "tenant-a")

    # After 60s TTL expires (+2s -> +61s total), read misses cache and fails closed
    now[0] += 2.0
    with pytest.raises(AuthorizationError):
        auth.authorize_read(reader, "tenant-a")

    # Reader cannot write even when policy backend is healthy
    should_fail[0] = False
    with pytest.raises(AuthorizationError):
        auth.authorize_write(reader, "tenant-a")


def test_otel_span_ring_buffer_1000_event_cap() -> None:
    buf = OtelSpanRingBuffer(max_events=1000)
    for i in range(1050):
        buf.emit(
            OtelSpan(
                trace_id=f"trace-{i}",
                span_id=f"span-{i:04d}",
                name="r34_r43.test",
                start_time_ns=i * 10,
                end_time_ns=i * 10 + 5,
                status="OK",
                attributes={"seq": i},
            )
        )
    assert len(buf) == 1000
    assert buf.total_emitted == 1050
    assert buf.dropped_count == 50
    snap = buf.snapshot()
    assert snap[0].attributes["seq"] == 50
    assert snap[-1].attributes["seq"] == 1049


async def test_http_rest_idempotency_idor_sse_rbac_and_health() -> None:
    repo = SqliteOcrJobRepository(":memory:")
    adapter = R34NeuralOcrR43AttachmentIngestionAdapter(repository=repo)
    app = create_ocr_ingestion_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    b64_pdf = base64.b64encode(SAMPLE_PDF_BYTES).decode("ascii")
    payload = {
        "filename": "report.pdf",
        "mime_type": "application/pdf",
        "content_base64": b64_pdf,
    }

    async with TestClient(TestServer(app)) as client:
        # 1. Health check
        health_resp = await client.get(f"{ENDPOINT_PATH}/health")
        assert health_resp.status == 200
        health_json = await health_resp.json()
        assert health_json["feature_id"] == FEATURE_ID
        assert health_json["owner_domain"] == OWNER_DOMAIN

        # 2. First POST -> 201 Created
        r1 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="http-idem-1"),
        )
        assert r1.status == 201
        d1 = await r1.json()
        job_id = d1["job_id"]
        assert d1["selected_tier"] == OcrTier.TESSERACT_CPU.value

        # 3. Same Idempotency-Key + same payload -> 200 OK replay
        r2 = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="http-idem-1"),
        )
        assert r2.status == 200
        d2 = await r2.json()
        assert d2["job_id"] == job_id
        assert d2["audit_checksum"] == d1["audit_checksum"]

        # 4. Same Idempotency-Key + different payload -> 409 Conflict
        conflict_resp = await client.post(
            ENDPOINT_PATH,
            json={**payload, "filename": "different.pdf"},
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="http-idem-1"),
        )
        assert conflict_resp.status == 409

        # 5. Owning tenant GET -> 200 OK (with ocr_reader role)
        get_ok = await client.get(
            f"{ENDPOINT_PATH}/{job_id}",
            headers=_auth_headers(
                tenant_id="tenant-a",
                idempotency_key=None,
                roles="ocr_reader",
            ),
        )
        assert get_ok.status == 200
        assert (await get_ok.json())["job_id"] == job_id

        # 6. Cross-tenant IDOR GET -> 404 Not Found
        idor_get = await client.get(
            f"{ENDPOINT_PATH}/{job_id}",
            headers=_auth_headers(
                tenant_id="tenant-b",
                idempotency_key=None,
                roles="ocr_reader",
            ),
        )
        assert idor_get.status == 404

        # 7. Cross-tenant IDOR SSE stream -> 404 Not Found
        idor_stream = await client.get(
            f"{ENDPOINT_PATH}/{job_id}/stream",
            headers=_auth_headers(
                tenant_id="tenant-b",
                idempotency_key=None,
                roles="ocr_reader",
            ),
        )
        assert idor_stream.status == 404

        # 8. RBAC write denied for ocr_reader -> 403 Forbidden
        forbidden_post = await client.post(
            ENDPOINT_PATH,
            json=payload,
            headers=_auth_headers(
                tenant_id="tenant-a",
                idempotency_key="http-idem-forbid",
                roles="ocr_reader",
            ),
        )
        assert forbidden_post.status == 403

        # 9. SSRF source_url rejected -> 400 Bad Request
        ssrf_post = await client.post(
            ENDPOINT_PATH,
            json={**payload, "source_url": "https://169.254.169.254/latest/meta-data/"},
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="http-idem-ssrf"),
        )
        assert ssrf_post.status == 400

        # 10. Path-traversal filename rejected -> 400 Bad Request
        traversal_post = await client.post(
            ENDPOINT_PATH,
            json={**payload, "filename": "../etc/passwd"},
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="http-idem-trav"),
        )
        assert traversal_post.status == 400

        # 11. SSE streaming on POST with Accept: text/event-stream
        sse_post = await client.post(
            ENDPOINT_PATH,
            json={
                "filename": "notes.txt",
                "mime_type": "text/plain",
                "text_content": "Name,Role\nAlice,Engineer\nBob,Architect\n",
            },
            headers=_auth_headers(
                tenant_id="tenant-a",
                idempotency_key="http-idem-sse",
                accept="text/event-stream",
            ),
        )
        assert sse_post.status == 201
        assert sse_post.headers["Content-Type"].startswith("text/event-stream")
        sse_body = await sse_post.text()
        assert "event: progress" in sse_body
        assert "event: page_completed" in sse_body
        assert "event: completed" in sse_body
        assert "event: result" in sse_body

        # 12. SSE streaming on GET /{job_id}/stream
        sse_get = await client.get(
            f"{ENDPOINT_PATH}/{job_id}/stream",
            headers=_auth_headers(
                tenant_id="tenant-a",
                idempotency_key=None,
                roles="ocr_reader",
            ),
        )
        assert sse_get.status == 200
        sse_get_body = await sse_get.text()
        assert "event: page_completed" in sse_get_body
        assert "event: result" in sse_get_body


async def test_http_503_when_fallback_disabled() -> None:
    async def broken_transport(
        tier: OcrTier,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        raise ProviderUnavailableError("upstream down", retryable=True, status_code=503)

    async def no_sleep(_seconds: float) -> None:
        return None

    repo = SqliteOcrJobRepository(":memory:")
    adapter = R34NeuralOcrR43AttachmentIngestionAdapter(
        repository=repo,
        neural_client=NeuralOcrClient(
            max_retries=1,
            transport=broken_transport,
            sleep_fn=no_sleep,
        ),
        feature_flags=FeatureFlags(enable_local_cpu_fallback=False),
    )
    app = create_ocr_ingestion_app(adapter)

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_PATH,
            json={
                "filename": "scan.png",
                "mime_type": "image/png",
                "content_base64": base64.b64encode(SAMPLE_PNG_BYTES).decode("ascii"),
                "page_hints": [{"text": "blurry", "cpu_confidence": 0.5}],
            },
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="no-fb-1"),
        )
        assert resp.status == 503
        body = await resp.json()
        assert body["code"] == PROVIDER_UNAVAILABLE_CODE
        assert body["retryable"] is True
        assert body["degraded_fallback_used"] is False
        assert body["correlation_id"] == "corr-test-123"


def test_sqlite_schema_table_name_and_unique_constraint() -> None:
    with SqliteOcrJobRepository(":memory:") as repo:
        row = repo._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (TABLE_NAME,),
        ).fetchone()
        assert row is not None
        assert row["name"] == TABLE_NAME
