"""Comprehensive pytest suite for R13-F29: R02 Multilingual TTS & R10 Voice Command Mode."""

from __future__ import annotations

import base64
import json
import struct
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from voice.multimodal.r02_multilingual_tts_r10_voice_command_mode_adapter import (
    ADAPTER_APP_KEY,
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    FALLBACK_SLA_MS,
    FEATURE_ID,
    OWNER,
    OWNERSHIP_DOMAIN,
    PCM_FRAME_BYTES,
    PROVIDER_UNAVAILABLE_CODE,
    TTFA_SLA_MS,
    AdapterConfig,
    AudioChunk,
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitState,
    DeterministicPcmTtsSynthesizer,
    FeatureFlags,
    MultilingualVoiceCommandParser,
    OtelRingBufferEmitter,
    OtelSpan,
    R02MultilingualTtsR10VoiceCommandAdapter,
    RbacAuthorizer,
    RbacError,
    RbacPrincipal,
    RetryConfig,
    SileroCompatibleVAD,
    SSRFValidationError,
    UpstreamProviderError,
    VadConfig,
    VoiceCommandIntent,
    build_wav_bytes,
    create_voice_web_app,
    generate_pcm16_silence,
    generate_pcm16_speech_like,
    validate_cloudevent_against_own09_schema,
    validate_upstream_url,
    verify_audit_checksum,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "own-09"
    / "com.aether.r13.r02_multilingual_tts_r10_voice_command_mode.v1.schema.json"
)


class _StubUpstreamAudioClient:
    """Deterministic injectable upstream client for testing retries, circuit breaker, and fallback."""

    def __init__(
        self,
        *,
        tts_failures_before_success: int = 0,
        tts_status_code: int = 503,
        cmd_failures_before_success: int = 0,
        cmd_status_code: int = 429,
    ) -> None:
        self.tts_failures_before_success = tts_failures_before_success
        self.tts_status_code = tts_status_code
        self.cmd_failures_before_success = cmd_failures_before_success
        self.cmd_status_code = cmd_status_code
        self.tts_calls = 0
        self.cmd_calls = 0
        self.closed = False

    async def synthesize_tts(
        self,
        endpoint: str,
        *,
        text: str,
        language: str,
        voice_id: str,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> list[AudioChunk]:
        validate_upstream_url(endpoint)
        self.tts_calls += 1
        if self.tts_calls <= self.tts_failures_before_success:
            raise UpstreamProviderError(
                f"Simulated upstream R02 HTTP {self.tts_status_code}",
                status_code=self.tts_status_code,
                retryable=True,
                provider="r02_tts",
            )
        return [
            AudioChunk(
                sequence=0,
                sample_rate=16000,
                channels=1,
                sample_width_bytes=2,
                pcm_bytes=generate_pcm16_speech_like(20),
                duration_ms=20.0,
                is_final=True,
                ttfa_ms=12.5,
                encoding="pcm16",
            )
        ]

    async def parse_voice_command(
        self,
        endpoint: str,
        *,
        transcript: str,
        language: str | None,
        tenant_id: str,
        correlation_id: str,
        timeout_seconds: float,
    ) -> VoiceCommandIntent:
        validate_upstream_url(endpoint)
        self.cmd_calls += 1
        if self.cmd_calls <= self.cmd_failures_before_success:
            raise UpstreamProviderError(
                f"Simulated upstream R10 HTTP {self.cmd_status_code}",
                status_code=self.cmd_status_code,
                retryable=True,
                provider="r10_voice_command",
            )
        return VoiceCommandIntent(
            action="pause",
            language=language or "en",
            confidence=0.99,
            raw_text=transcript,
            matched_keyword="upstream_pause",
            source="upstream_r10",
        )

    async def close(self) -> None:
        self.closed = True


async def _noop_sleep(_seconds: float) -> None:
    return None


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "user-1",
    roles: str = "operator",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Subject": subject,
        "X-Roles": roles,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


# ---------------------------------------------------------------------------
# 1. OWN-09 Schema Validation Tests
# ---------------------------------------------------------------------------


def test_own09_schema_file_loads_and_validates_contract_metadata() -> None:
    assert SCHEMA_PATH.is_file()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["contract"]["const"] == CONTRACT_ID
    assert schema["properties"]["owner"]["const"] == OWNER
    assert schema["properties"]["ownership_domain"]["const"] == OWNERSHIP_DOMAIN
    assert schema["properties"]["feature_id"]["const"] == FEATURE_ID


def test_own09_schema_validator_detects_missing_and_invalid_fields() -> None:
    bad_event: dict[str, Any] = {
        "specversion": "2.0",
        "type": "wrong.type",
        "data": {"mode": "invalid_mode"},
    }
    errors = validate_cloudevent_against_own09_schema(bad_event)
    assert any("specversion" in e for e in errors)
    assert any("type" in e for e in errors)
    assert any("missing required property" in e for e in errors)


# ---------------------------------------------------------------------------
# 2. Silero-Compatible VAD Endpointing Tests
# ---------------------------------------------------------------------------


def test_vad_detects_speech_and_hangover_silence_endpointing() -> None:
    vad = SileroCompatibleVAD(VadConfig(min_speech_ms=60, hangover_ms=200))
    # 100ms leading silence + 200ms speech + 260ms trailing silence
    pcm = (
        generate_pcm16_silence(100)
        + generate_pcm16_speech_like(200, fundamental_hz=220.0, amplitude=0.5)
        + generate_pcm16_silence(260)
    )
    res = vad.endpoint_pcm16(pcm)
    assert res.total_frames == 28  # 560ms / 20ms
    assert res.speech_frames >= 8
    assert res.silence_frames >= 16
    assert res.speech_start_ms == 100
    assert res.speech_end_ms == 300
    assert res.endpoint_detected is True
    assert res.peak_rms > 0.1
    assert 0.0 < res.mean_zcr < 0.45


def test_vad_pure_silence_and_empty_audio() -> None:
    vad = SileroCompatibleVAD()
    empty_res = vad.endpoint_pcm16(b"")
    assert empty_res.total_frames == 0
    assert empty_res.endpoint_detected is False
    assert empty_res.speech_start_ms is None

    silence_res = vad.endpoint_pcm16(generate_pcm16_silence(300))
    assert silence_res.total_frames == 15
    assert silence_res.speech_frames == 0
    assert silence_res.endpoint_detected is False
    assert silence_res.peak_rms == 0.0


def test_vad_no_endpoint_when_trailing_silence_shorter_than_hangover() -> None:
    vad = SileroCompatibleVAD(VadConfig(min_speech_ms=60, hangover_ms=240))
    pcm = generate_pcm16_speech_like(160) + generate_pcm16_silence(100)
    res = vad.endpoint_pcm16(pcm)
    assert res.speech_start_ms == 0
    assert res.speech_end_ms == 160
    assert res.endpoint_detected is False


# ---------------------------------------------------------------------------
# 3. Deterministic Streaming PCM16/WAV Synthesizer & <220ms TTFA SLA
# ---------------------------------------------------------------------------


async def test_streaming_pcm16_synthesizer_meets_ttfa_sla_and_is_deterministic() -> None:
    synth = DeterministicPcmTtsSynthesizer()
    chunks_a = await synth.synthesize_all("Download started for lecture video", language="en")
    chunks_b = await synth.synthesize_all("Download started for lecture video", language="en")

    assert len(chunks_a) >= 3
    assert chunks_a[0].ttfa_ms < TTFA_SLA_MS
    assert len(chunks_a[0].pcm_bytes) == PCM_FRAME_BYTES
    assert [c.pcm_bytes for c in chunks_a] == [c.pcm_bytes for c in chunks_b]
    assert chunks_a[-1].is_final is True


async def test_wav_header_encoding_is_valid_riff_wave() -> None:
    pcm = generate_pcm16_speech_like(40)
    wav = build_wav_bytes(pcm, sample_rate=16000)
    assert wav[:4] == b"RIFF"
    assert wav[8:12] == b"WAVE"
    assert wav[36:40] == b"data"
    data_len = struct.unpack("<I", wav[40:44])[0]
    assert data_len == len(pcm)

    synth = DeterministicPcmTtsSynthesizer()
    wav_chunks = await synth.synthesize_all("नमस्ते डाउनलोड शुरू", language="hi", encoding="wav")
    assert wav_chunks[0].pcm_bytes[:4] == b"RIFF"
    assert wav_chunks[0].ttfa_ms < TTFA_SLA_MS


# ---------------------------------------------------------------------------
# 4. Multilingual Voice Command Intent Parser (en, hi, bn, es, fr, zh, ar)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("utterance", "lang_hint", "expected_lang", "expected_action", "expected_url"),
    [
        ("Please pause download #42", None, "en", "pause", None),
        ("Resume download now", "en", "en", "resume", None),
        ("Check download status", "en", "en", "status", None),
        (
            "Download https://cdn.example.com/video.mp4",
            None,
            "en",
            "add_url",
            "https://cdn.example.com/video.mp4",
        ),
        ("डाउनलोड रोको", None, "hi", "pause", None),
        ("डाउनलोड जारी रखो", None, "hi", "resume", None),
        ("डाउनलोड स्थिति बताओ", None, "hi", "status", None),
        ("ডাউনলোড থামাও", None, "bn", "pause", None),
        ("ডাউনলোড চালু করো", None, "bn", "resume", None),
        ("pausar la descarga", None, "es", "pause", None),
        ("descargar https://video.example.org/clip.mp4", None, "es", "add_url", "https://video.example.org/clip.mp4"),
        ("mettre en pause le téléchargement", None, "fr", "pause", None),
        ("reprendre le téléchargement", None, "fr", "resume", None),
        ("暂停下载", None, "zh", "pause", None),
        ("查看进度", None, "zh", "status", None),
        ("إيقاف مؤقت للتحميل", None, "ar", "pause", None),
        ("استئناف التحميل", None, "ar", "resume", None),
        ("hello weather tomorrow", "en", "en", "unknown", None),
    ],
)
def test_multilingual_voice_command_parser(
    utterance: str,
    lang_hint: str | None,
    expected_lang: str,
    expected_action: str,
    expected_url: str | None,
) -> None:
    parser = MultilingualVoiceCommandParser()
    intent = parser.parse(utterance, language=lang_hint)
    assert intent.language == expected_lang
    assert intent.action == expected_action
    assert intent.extracted_url == expected_url


# ---------------------------------------------------------------------------
# 5. SSRF Protection Tests [SES-1]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/_test",
        "http://localhost:8080/tts",
        "http://127.0.0.1/tts",
        "http://[::1]/tts",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/r02",
        "http://172.16.0.10/r02",
        "http://192.168.1.20/r10",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://tts.service.local/v1",
        "https://user:pass@public.example.com/tts",
        "https://public.example.com:99999/tts",
    ],
)
def test_ssrf_blocks_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_upstream_url(bad_url)


def test_ssrf_allows_public_https_endpoint() -> None:
    url = "https://r02-tts.aether.example.com/v1/synthesize"
    assert validate_upstream_url(url) == url


# ---------------------------------------------------------------------------
# 6. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_read_cache_and_fail_closed_writes() -> None:
    now = [1000.0]
    calls = {"count": 0}

    def _checker(principal: RbacPrincipal, permission: str, target_tenant: str) -> bool:
        calls["count"] += 1
        if principal.subject == "boom":
            raise RuntimeError("authorizer unreachable")
        return permission == "audio:read" and "viewer" in principal.roles

    rbac = RbacAuthorizer(
        zed_token_ttl_seconds=60.0,
        enable_zedtoken_cache=True,
        fail_closed_writes=True,
        clock=lambda: now[0],
        external_checker=_checker,
    )
    viewer = RbacPrincipal(
        subject="u-viewer",
        tenant_id="tenant-a",
        roles=frozenset({"viewer"}),
        zed_token="zed-tok-123",
    )

    # First read populates cache
    rbac.authorize_read(viewer, "tenant-a")
    assert calls["count"] == 1
    assert rbac.cache_misses == 1
    assert rbac.cache_hits == 0

    # Second read within 60s hits cache
    now[0] += 30.0
    rbac.authorize_read(viewer, "tenant-a")
    assert calls["count"] == 1
    assert rbac.cache_hits == 1

    # After 60s TTL expires -> cache miss
    now[0] += 35.0
    rbac.authorize_read(viewer, "tenant-a")
    assert calls["count"] == 2
    assert rbac.cache_misses == 2

    # Viewer cannot write (fail-closed)
    with pytest.raises(RbacError) as exc_info:
        rbac.authorize_write(viewer, "tenant-a")
    assert exc_info.value.status == 403

    # Authorizer exception on write fails closed with 403
    boom_user = RbacPrincipal(subject="boom", tenant_id="tenant-a", roles=frozenset({"admin"}))
    with pytest.raises(RbacError) as boom_exc:
        rbac.authorize_write(boom_user, "tenant-a")
    assert boom_exc.value.status == 403

    # Missing principal returns 401
    with pytest.raises(RbacError) as unauth_exc:
        rbac.authorize_write(None, "tenant-a")
    assert unauth_exc.value.status == 401


# ---------------------------------------------------------------------------
# 7. Circuit Breaker (5 fails / 30s) + Jittered Retries + <500ms Fallback [SES-2]
# ---------------------------------------------------------------------------


def test_circuit_breaker_opens_after_5_failures_and_recovers_after_30s() -> None:
    now = [100.0]
    cb = CircuitBreaker(
        CircuitBreakerConfig(failure_threshold=5, recovery_timeout_seconds=30.0),
        clock=lambda: now[0],
    )
    for _ in range(4):
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    now[0] += 29.9
    assert cb.state == CircuitState.OPEN
    now[0] += 0.2
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0


async def test_upstream_retries_and_fallback_envelope_under_500ms() -> None:
    stub = _StubUpstreamAudioClient(tts_failures_before_success=10, tts_status_code=429)
    adapter = R02MultilingualTtsR10VoiceCommandAdapter(
        config=AdapterConfig(
            r02_tts_endpoint="https://r02-tts.aether.example.com/v1/synthesize",
            retry=RetryConfig(max_retries=3, base_delay_ms=1.0, max_delay_ms=5.0),
            circuit_breaker=CircuitBreakerConfig(failure_threshold=5, recovery_timeout_seconds=30.0),
        ),
        upstream_client=stub,
        sleep_fn=_noop_sleep,
    )
    try:
        start = time.perf_counter()
        chunks, provider, err = await adapter.execute_tts(
            text="Fallback speech synthesis test",
            language="en",
            voice_id="r02-en",
            encoding="pcm16",
            tenant_id="tenant-a",
            correlation_id="corr-fallback-1",
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        # 1 initial + 3 retries = 4 calls
        assert stub.tts_calls == 4
        assert provider == "local_pcm16_fallback"
        assert len(chunks) >= 3
        assert elapsed_ms < FALLBACK_SLA_MS
        assert chunks[0].ttfa_ms < TTFA_SLA_MS
        assert err is not None
        assert err.code == PROVIDER_UNAVAILABLE_CODE
        assert err.retryable is True
        assert err.degraded_fallback_used is True
        assert err.correlation_id == "corr-fallback-1"

        # 1 more failure trips the 5-failure circuit breaker
        await adapter.execute_tts(
            text="Trip breaker",
            language="en",
            voice_id="r02-en",
            encoding="pcm16",
            tenant_id="tenant-a",
            correlation_id="corr-fallback-2",
        )
        assert adapter.circuit_breaker.state == CircuitState.OPEN
        calls_when_open = stub.tts_calls

        # Subsequent call short-circuits immediately without hitting upstream
        chunks2, provider2, err2 = await adapter.execute_tts(
            text="Short circuited fallback",
            language="en",
            voice_id="r02-en",
            encoding="pcm16",
            tenant_id="tenant-a",
            correlation_id="corr-fallback-3",
        )
        assert stub.tts_calls == calls_when_open
        assert provider2 == "local_pcm16_fallback"
        assert len(chunks2) >= 3
        assert err2 is not None
        assert err2.code == PROVIDER_UNAVAILABLE_CODE
        assert err2.details["circuit_state"] == "OPEN"
    finally:
        await adapter.close()


async def test_upstream_recovers_after_transient_429_retries() -> None:
    stub = _StubUpstreamAudioClient(tts_failures_before_success=2, tts_status_code=503)
    adapter = R02MultilingualTtsR10VoiceCommandAdapter(
        config=AdapterConfig(
            r02_tts_endpoint="https://r02-tts.aether.example.com/v1/synthesize",
            retry=RetryConfig(max_retries=3, base_delay_ms=1.0, max_delay_ms=5.0),
        ),
        upstream_client=stub,
        sleep_fn=_noop_sleep,
    )
    try:
        chunks, provider, err = await adapter.execute_tts(
            text="Retry succeeds on attempt 3",
            language="en",
            voice_id="r02-en",
            encoding="pcm16",
            tenant_id="tenant-a",
            correlation_id="corr-retry-ok",
        )
        assert stub.tts_calls == 3
        assert provider == "r02_upstream"
        assert err is None
        assert len(chunks) == 1
        assert adapter.circuit_breaker.state == CircuitState.CLOSED
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer Tests [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_events() -> None:
    emitter = OtelRingBufferEmitter(capacity=1000, enabled=True)
    for i in range(1050):
        emitter.emit(
            OtelSpan(
                trace_id=f"trace-{i}",
                span_id=f"span-{i:04d}",
                name="r13_f29.test",
                start_time_utc="2026-12-18T00:00:00+00:00",
                duration_ms=1.2,
                status="OK",
                attributes={"seq": i},
            )
        )
    assert emitter.capacity == 1000
    assert emitter.count == 1000
    snap = emitter.snapshot()
    assert snap[0]["attributes"]["seq"] == 50
    assert snap[-1]["attributes"]["seq"] == 1049


# ---------------------------------------------------------------------------
# 9. aiohttp REST + Idempotency (201/200/409) + IDOR (404) + SSE Streaming
# ---------------------------------------------------------------------------


async def test_rest_session_idempotency_201_200_409_and_cross_tenant_idor_404() -> None:
    app = create_voice_web_app()
    assert ADAPTER_APP_KEY in app

    async with TestClient(TestServer(app)) as client:
        pcm_audio = generate_pcm16_speech_like(120) + generate_pcm16_silence(260)
        body = {
            "mode": "hybrid",
            "language": "hi",
            "text": "डाउनलोड रोका गया है",
            "transcript": "डाउनलोड रोको",
            "audio_pcm16_b64": base64.b64encode(pcm_audio).decode("ascii"),
        }
        headers = _auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-001")

        # First POST -> 201 Created
        resp1 = await client.post(API_BASE_PATH, json=body, headers=headers)
        assert resp1.status == 201
        assert resp1.headers["X-Idempotent-Replay"] == "false"
        ev1 = await resp1.json()
        assert validate_cloudevent_against_own09_schema(ev1) == []
        assert ev1["data"]["language"] == "hi"
        assert ev1["data"]["voice_command"]["action"] == "pause"
        assert ev1["data"]["vad_result"]["endpoint_detected"] is True
        assert ev1["data"]["tts_summary"]["ttfa_ms"] < TTFA_SLA_MS

        # Verify audit_checksum using app/checksum.py helper
        assert verify_audit_checksum(
            {
                "session_id": ev1["data"]["session_id"],
                "tenant_id": "tenant-alpha",
                "idempotency_key": "idem-001",
                "mode": "hybrid",
                "language": "hi",
                "status": ev1["data"]["status"],
                "degraded_fallback_used": ev1["data"]["degraded_fallback_used"],
            },
            ev1["data"]["audit_checksum"],
        )

        # Replay with identical Idempotency-Key & payload -> 200 OK
        resp2 = await client.post(API_BASE_PATH, json=body, headers=headers)
        assert resp2.status == 200
        assert resp2.headers["X-Idempotent-Replay"] == "true"
        ev2 = await resp2.json()
        assert ev2["data"]["session_id"] == ev1["data"]["session_id"]

        # Reuse Idempotency-Key with DIFFERENT payload -> 409 Conflict
        mutated = dict(body, text="अलग संदेश")
        resp3 = await client.post(API_BASE_PATH, json=mutated, headers=headers)
        assert resp3.status == 409

        # Same tenant GET -> 200 OK
        session_id = ev1["data"]["session_id"]
        get_ok = await client.get(
            f"{API_BASE_PATH}/{session_id}",
            headers=_auth_headers(tenant_id="tenant-alpha", roles="viewer", zed_token="zt-1"),
        )
        assert get_ok.status == 200
        fetched = await get_ok.json()
        assert fetched["data"]["session_id"] == session_id

        # Cross-tenant IDOR GET -> 404 Not Found
        get_idor = await client.get(
            f"{API_BASE_PATH}/{session_id}",
            headers=_auth_headers(tenant_id="tenant-beta", roles="admin", zed_token="zt-2"),
        )
        assert get_idor.status == 404


async def test_rest_ssrf_override_blocked_and_fallback_disabled_returns_503() -> None:
    stub = _StubUpstreamAudioClient(tts_failures_before_success=5, tts_status_code=503)
    adapter = R02MultilingualTtsR10VoiceCommandAdapter(
        config=AdapterConfig(
            r02_tts_endpoint="https://r02-tts.aether.example.com/v1/synthesize",
            retry=RetryConfig(max_retries=1, base_delay_ms=1.0, max_delay_ms=2.0),
            feature_flags=FeatureFlags(enable_local_pcm_fallback=False),
        ),
        upstream_client=stub,
        sleep_fn=_noop_sleep,
    )
    app = create_voice_web_app(adapter)

    async with TestClient(TestServer(app)) as client:
        # SSRF attempt in request body -> 400
        ssrf_resp = await client.post(
            API_BASE_PATH,
            json={
                "mode": "tts",
                "text": "hello",
                "r02_endpoint": "http://169.254.169.254/latest/meta-data/",
            },
            headers=_auth_headers(idempotency_key="idem-ssrf"),
        )
        assert ssrf_resp.status == 400
        ssrf_json = await ssrf_resp.json()
        assert ssrf_json["code"] == "OWN09_SSRF_BLOCKED"

        # Upstream failure with fallback disabled -> 503 with OWN09_PROVIDER_UNAVAILABLE
        fail_resp = await client.post(
            API_BASE_PATH,
            json={"mode": "tts", "text": "hello"},
            headers=_auth_headers(idempotency_key="idem-503"),
        )
        assert fail_resp.status == 503
        fail_json = await fail_resp.json()
        assert validate_cloudevent_against_own09_schema(fail_json) == []
        assert fail_json["data"]["error"]["code"] == PROVIDER_UNAVAILABLE_CODE
        assert fail_json["data"]["error"]["degraded_fallback_used"] is False


async def test_sse_streaming_endpoint_streams_audio_chunks_and_command_intent() -> None:
    app = create_voice_web_app()
    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            f"{API_BASE_PATH}/stream",
            json={
                "text": "Download resumed successfully",
                "transcript": "resume download #99",
                "language": "en",
                "encoding": "pcm16",
            },
            headers=_auth_headers(tenant_id="tenant-sse", roles="operator"),
        )
        assert resp.status == 200
        assert resp.headers["Content-Type"].startswith("text/event-stream")
        raw_sse = await resp.text()

        events: list[tuple[str, dict[str, Any]]] = []
        for block in raw_sse.strip().split("\n\n"):
            lines = block.strip().splitlines()
            ev_name = ""
            ev_data = "{}"
            for line in lines:
                if line.startswith("event: "):
                    ev_name = line[len("event: ") :]
                elif line.startswith("data: "):
                    ev_data = line[len("data: ") :]
            if ev_name:
                events.append((ev_name, json.loads(ev_data)))

        event_names = [name for name, _ in events]
        assert "progress" in event_names
        assert "command_intent" in event_names
        assert "audio_chunk" in event_names
        assert event_names[-1] == "done"

        audio_events = [data for name, data in events if name == "audio_chunk"]
        assert len(audio_events) >= 3
        assert audio_events[0]["ttfa_ms"] < TTFA_SLA_MS
        assert len(base64.b64decode(audio_events[0]["audio_b64"])) == PCM_FRAME_BYTES

        # Telemetry endpoint shows emitted spans
        tel_resp = await client.get(
            f"{API_BASE_PATH}/telemetry/spans",
            headers=_auth_headers(tenant_id="tenant-sse", roles="viewer", zed_token="zt-sse"),
        )
        assert tel_resp.status == 200
        tel_data = await tel_resp.json()
        assert tel_data["capacity"] == 1000
        assert tel_data["count"] >= 1


async def test_dedicated_vad_and_command_parse_endpoints() -> None:
    app = create_voice_web_app()
    async with TestClient(TestServer(app)) as client:
        pcm = generate_pcm16_speech_like(140) + generate_pcm16_silence(260)
        vad_resp = await client.post(
            f"{API_BASE_PATH}/vad",
            json={"audio_pcm16_b64": base64.b64encode(pcm).decode("ascii")},
            headers=_auth_headers(roles="viewer", zed_token="zt-vad"),
        )
        assert vad_resp.status == 200
        vad_data = await vad_resp.json()
        assert vad_data["endpoint_detected"] is True

        cmd_resp = await client.post(
            f"{API_BASE_PATH}/commands/parse",
            json={"transcript": "添加链接 https://media.example.com/movie.mkv", "language": "zh"},
            headers=_auth_headers(roles="viewer", zed_token="zt-cmd"),
        )
        assert cmd_resp.status == 200
        cmd_data = await cmd_resp.json()
        assert cmd_data["voice_command"]["action"] == "add_url"
        assert cmd_data["voice_command"]["language"] == "zh"
        assert cmd_data["voice_command"]["extracted_url"] == "https://media.example.com/movie.mkv"
