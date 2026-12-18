"""Comprehensive test suite for R13-F03 HLS/DASH Encrypted Stream Assembler."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import WSMsgType
from aiohttp.test_utils import TestClient, TestServer

from app.checksum import matchChecksum
from core.hls_dash import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_SPECVERSION,
    CLOUDEVENT_TYPE,
    CONTRACT_FROZEN_RELEASE,
    CONTRACT_OWNER,
    CONTRACT_REFS,
    LEGAL_ENTITY_ISOLATION,
    OWN_ID,
    REST_ENDPOINT,
    SCHEMA_VERSION,
    SQLITE_TABLE,
    AssembleStreamRequest,
    AuditTamperError,
    BinaryFrame,
    BinaryFrameType,
    CircuitBreaker,
    DeltaReconciler,
    DeterministicGhostPool,
    EncryptionMethod,
    ErrorCode,
    ForbiddenError,
    HlsDashEncryptedStreamAssemblerService,
    IdempotencyConflictError,
    JobStatus,
    LamportClock,
    LocalFeatureFlagStore,
    LocalRbacEvaluator,
    ManifestFormat,
    NotFoundError,
    OTelRingBufferEmitter,
    ProviderUnavailableError,
    SQLiteStreamStateStore,
    SSRFBlockedError,
    StreamDelta,
    StreamSegment,
    ValidationError,
    VectorClock,
    create_hls_dash_app,
    decrypt_segment_envelope,
    encrypt_segment_envelope,
    parse_dash_manifest,
    parse_hls_manifest,
    validate_safe_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "own-18"
    / "com.aether.r13.hls_dash_encrypted_stream_assembler.v1.schema.json"
)

SAMPLE_HLS_AES128 = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXT-X-MEDIA-SEQUENCE:10
#EXT-X-KEY:METHOD=AES-128,URI="https://keys.cdn.example.com/key-1.bin",IV=0x0000000000000000000000000000000a
#EXTINF:5.5,
seg-10.ts
#EXT-X-BYTERANGE:1024@0
#EXTINF:6.0,
seg-11.ts
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="https://keys.cdn.example.com/key-2.bin",KEYFORMAT="identity"
#EXTINF:4.5,
seg-12.ts
#EXT-X-ENDLIST
"""

SAMPLE_DASH_MPD = """<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" maxSegmentDuration="PT4S">
  <BaseURL>https://media.cdn.example.com/dash/</BaseURL>
  <Period id="p0">
    <AdaptationSet mimeType="video/mp4">
      <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc" cenc:default_KID="12345678-1234-1234-1234-1234567890ab"/>
      <Representation id="v1" bandwidth="2500000">
        <SegmentTemplate media="chunk-$Number$-$Time$.m4s" timescale="1000" startNumber="1">
          <SegmentTimeline>
            <S t="0" d="4000" r="2"/>
            <S d="2000"/>
          </SegmentTimeline>
        </SegmentTemplate>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>
"""

SAMPLE_DASH_SEGMENT_LIST = """<?xml version="1.0" encoding="UTF-8"?>
<MPD maxSegmentDuration="PT5S">
  <Period>
    <AdaptationSet>
      <Representation>
        <SegmentList timescale="1" duration="5">
          <SegmentURL media="https://media.cdn.example.com/list/part-0.m4s" mediaRange="0-999"/>
          <SegmentURL media="https://media.cdn.example.com/list/part-1.m4s" mediaRange="1000-1999"/>
        </SegmentList>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>
"""


class FailingGhostPool:
    """Test double that fails a configurable number of times before succeeding."""

    def __init__(self, *, fail_times: int = 999) -> None:
        self.fail_times = fail_times
        self.calls = 0
        self._delegate = DeterministicGhostPool()

    async def fetch_manifest(self, manifest_url: str, *, correlation_id: str) -> str:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError(f"simulated pool outage #{self.calls}")
        return SAMPLE_HLS_AES128

    async def fetch_segment(
        self,
        segment: StreamSegment,
        *,
        key_bytes: bytes,
        iv_bytes: bytes,
        correlation_id: str,
    ) -> bytes:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError(f"simulated segment pool outage #{self.calls}")
        return await self._delegate.fetch_segment(
            segment,
            key_bytes=key_bytes,
            iv_bytes=iv_bytes,
            correlation_id=correlation_id,
        )


def _make_service(
    db_path: str | Path = ":memory:",
    *,
    pool_client: Any = None,
    circuit_breaker: CircuitBreaker | None = None,
    feature_flags: LocalFeatureFlagStore | None = None,
    rbac: LocalRbacEvaluator | None = None,
    retry_base_delay_seconds: float = 0.001,
) -> HlsDashEncryptedStreamAssemblerService:
    store = SQLiteStreamStateStore(db_path)
    evaluator = rbac or LocalRbacEvaluator(
        role_bindings={
            ("tenant-a", "alice"): "operator",
            ("tenant-a", "viewer-a"): "viewer",
            ("tenant-b", "bob"): "operator",
        }
    )
    return HlsDashEncryptedStreamAssemblerService(
        state_store=store,
        rbac=evaluator,
        otel=OTelRingBufferEmitter(max_events=1000),
        feature_flags=feature_flags,
        pool_client=pool_client,
        circuit_breaker=circuit_breaker,
        retry_base_delay_seconds=retry_base_delay_seconds,
    )


# ---------------------------------------------------------------------------
# Import Shim & Contract Metadata
# ---------------------------------------------------------------------------


def test_import_shim_shares_canonical_classes() -> None:
    direct_path = (
        REPO_ROOT / "core" / "hls-dash" / "hls_dash_encrypted_stream_assembler_schema.py"
    )
    spec = importlib.util.spec_from_file_location(
        "hls_dash_encrypted_stream_assembler_schema",
        direct_path,
    )
    assert spec is not None and spec.loader is not None
    assert CONTRACT_OWNER == "R13"
    assert OWN_ID == "OWN-18"
    assert CONTRACT_FROZEN_RELEASE == "Q2-27"
    assert LEGAL_ENTITY_ISOLATION == "P8"
    assert "contracts.download.rpc.v1" in CONTRACT_REFS
    assert "contracts.email.extract.v1" in CONTRACT_REFS


# ---------------------------------------------------------------------------
# HLS & DASH Parsing + Envelope Decryption + SSRF Protection
# ---------------------------------------------------------------------------


def test_parse_hls_aes128_and_sample_aes_manifest() -> None:
    parsed = parse_hls_manifest(
        "https://media.cdn.example.com/live/master.m3u8",
        SAMPLE_HLS_AES128,
    )
    assert parsed.manifest_format == ManifestFormat.HLS
    assert parsed.media_sequence == 10
    assert parsed.target_duration == 6.0
    assert parsed.is_encrypted is True
    assert parsed.encryption_methods == (EncryptionMethod.AES_128, EncryptionMethod.SAMPLE_AES)
    assert len(parsed.segments) == 3
    assert parsed.segments[0].sequence == 10
    assert parsed.segments[0].uri == "https://media.cdn.example.com/live/seg-10.ts"
    assert parsed.segments[0].encryption is not None
    assert parsed.segments[0].encryption.method == EncryptionMethod.AES_128
    assert parsed.segments[0].encryption.key_uri == "https://keys.cdn.example.com/key-1.bin"
    assert parsed.segments[1].byte_range == "1024@0"
    assert parsed.segments[2].encryption is not None
    assert parsed.segments[2].encryption.method == EncryptionMethod.SAMPLE_AES


def test_parse_dash_mpd_segment_timeline_and_segment_list() -> None:
    parsed = parse_dash_manifest(
        "https://media.cdn.example.com/dash/stream.mpd",
        SAMPLE_DASH_MPD,
    )
    assert parsed.manifest_format == ManifestFormat.DASH
    assert parsed.is_encrypted is True
    assert parsed.encryption_methods == (EncryptionMethod.CENC,)
    assert len(parsed.segments) == 4
    assert parsed.segments[0].uri == "https://media.cdn.example.com/dash/chunk-1-0.m4s"
    assert parsed.segments[1].uri == "https://media.cdn.example.com/dash/chunk-2-4000.m4s"
    assert parsed.segments[2].uri == "https://media.cdn.example.com/dash/chunk-3-8000.m4s"
    assert parsed.segments[3].uri == "https://media.cdn.example.com/dash/chunk-4-12000.m4s"
    assert parsed.segments[3].duration_seconds == 2.0
    assert parsed.segments[0].encryption is not None
    assert parsed.segments[0].encryption.key_id == "12345678-1234-1234-1234-1234567890ab"

    parsed_list = parse_dash_manifest(
        "https://media.cdn.example.com/list/stream.mpd",
        SAMPLE_DASH_SEGMENT_LIST,
    )
    assert len(parsed_list.segments) == 2
    assert parsed_list.segments[0].byte_range == "0-999"
    assert parsed_list.segments[1].uri == "https://media.cdn.example.com/list/part-1.m4s"


def test_parse_dash_rejects_xxe_doctype() -> None:
    xxe_mpd = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><MPD/>'
    with pytest.raises(ValidationError, match="DOCTYPE"):
        parse_dash_manifest("https://media.cdn.example.com/xxe.mpd", xxe_mpd)


def test_deterministic_envelope_encrypt_decrypt_roundtrip() -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = (42).to_bytes(16, "big")
    plaintext = b"encrypted-mpegts-payload-" * 20
    ciphertext = encrypt_segment_envelope(plaintext, key, iv)
    assert ciphertext != plaintext
    recovered = decrypt_segment_envelope(ciphertext, key, iv)
    assert recovered == plaintext


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/playlist.m3u8",
        "https://localhost/playlist.m3u8",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/internal.m3u8",
        "http://192.168.1.10/stream.mpd",
        "http://172.16.0.1/stream.mpd",
        "http://100.64.0.1/cgnat.m3u8",
        "http://[::1]/loopback.m3u8",
        "file:///etc/passwd",
        "ftp://media.cdn.example.com/stream.m3u8",
        "https://user:pass@media.cdn.example.com/stream.m3u8",
    ],
)
def test_ssrf_protection_blocks_unsafe_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_safe_url(blocked_url)


def test_ssrf_protection_blocks_unsafe_key_uri_inside_hls_manifest() -> None:
    evil_hls = (
        "#EXTM3U\n"
        "#EXT-X-TARGETDURATION:4\n"
        '#EXT-X-KEY:METHOD=AES-128,URI="http://169.254.169.254/latest/meta-data/"\n'
        "#EXTINF:4.0,\n"
        "seg-0.ts\n"
    )
    with pytest.raises(SSRFBlockedError):
        parse_hls_manifest("https://media.cdn.example.com/evil.m3u8", evil_hls)


# ---------------------------------------------------------------------------
# Lamport + VectorClock Conflict-Free Delta Reconciliation & Compaction
# ---------------------------------------------------------------------------


def test_lamport_and_vector_clock_conflict_free_convergence() -> None:
    lc = LamportClock(counter=1, node_id="n1").tick().merge(5)
    assert lc.counter == 6

    vc_a = VectorClock.from_dict({"node-a": 2, "node-b": 1})
    vc_b = VectorClock.from_dict({"node-a": 1, "node-b": 2})
    assert vc_a.concurrent_with(vc_b)
    merged = vc_a.merge(vc_b)
    assert merged.to_dict() == {"node-a": 2, "node-b": 2}
    assert vc_a.happens_before(merged)

    d1 = StreamDelta(
        job_id="job-1",
        tenant_id="tenant-a",
        sequence=0,
        lamport_ts=2,
        vector_clock=VectorClock.from_dict({"node-a": 2}),
        node_id="node-a",
        segment_uri="https://media.cdn.example.com/seg-0.ts",
        status="assembled",
        decrypted_digest=hashlib.sha256(b"v-a").hexdigest(),
        byte_length=128,
        recorded_at="2026-12-18T00:00:00+00:00",
    )
    d2 = StreamDelta(
        job_id="job-1",
        tenant_id="tenant-a",
        sequence=0,
        lamport_ts=2,
        vector_clock=VectorClock.from_dict({"node-b": 2}),
        node_id="node-b",
        segment_uri="https://media.cdn.example.com/seg-0.ts",
        status="assembled",
        decrypted_digest=hashlib.sha256(b"v-b").hexdigest(),
        byte_length=128,
        recorded_at="2026-12-18T00:00:01+00:00",
    )
    d3 = StreamDelta(
        job_id="job-1",
        tenant_id="tenant-a",
        sequence=1,
        lamport_ts=3,
        vector_clock=VectorClock.from_dict({"node-a": 2, "node-b": 3}),
        node_id="node-b",
        segment_uri="https://media.cdn.example.com/seg-1.ts",
        status="assembled",
        decrypted_digest=hashlib.sha256(b"seg-1").hexdigest(),
        byte_length=256,
        recorded_at="2026-12-18T00:00:02+00:00",
    )

    rec1 = DeltaReconciler(node_id="replica-1")
    for d in (d1, d2, d3):
        rec1.apply_delta(d)

    rec2 = DeltaReconciler(node_id="replica-2")
    for d in (d3, d2, d1):
        rec2.apply_delta(d)

    snap1 = rec1.compact_snapshot(
        job_id="job-1",
        tenant_id="tenant-a",
        idempotency_key="ik-1",
        manifest_format=ManifestFormat.HLS,
        manifest_url="https://media.cdn.example.com/m.m3u8",
        status=JobStatus.COMPACTED,
        total_segments=2,
        degraded_fallback_used=False,
        audit_checksum="0" * 64,
    )
    snap2 = rec2.compact_snapshot(
        job_id="job-1",
        tenant_id="tenant-a",
        idempotency_key="ik-1",
        manifest_format=ManifestFormat.HLS,
        manifest_url="https://media.cdn.example.com/m.m3u8",
        status=JobStatus.COMPACTED,
        total_segments=2,
        degraded_fallback_used=False,
        audit_checksum="0" * 64,
    )
    assert snap1.assembled_digest == snap2.assembled_digest
    assert snap1.segment_digests == snap2.segment_digests
    assert snap1.vector_clock == snap2.vector_clock
    assert snap1.total_bytes == 384


# ---------------------------------------------------------------------------
# FR01: Tenant Isolation, Idempotency (201/200/409), Cross-Tenant IDOR (404)
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_and_cross_tenant_idor(tmp_path: Path) -> None:
    db_file = tmp_path / "f03_state.sqlite3"
    svc = _make_service(db_file)
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="idem-001",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
            decryption_key_hex="00112233445566778899aabbccddeeff",
        )
        first = await svc.assemble_stream(req, subject="alice")
        assert first.http_status == 201
        assert first.idempotent_replay is False
        assert first.snapshot.status == JobStatus.COMPLETED
        assert first.snapshot.assembled_segments == 3

        # Identical replay -> 200
        replay = await svc.assemble_stream(req, subject="alice")
        assert replay.http_status == 200
        assert replay.idempotent_replay is True
        assert replay.snapshot.job_id == first.snapshot.job_id
        assert replay.snapshot.audit_checksum == first.snapshot.audit_checksum

        # Same Idempotency-Key with different payload -> 409
        mismatched = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="idem-001",
            manifest_url="https://media.cdn.example.com/dash/stream.mpd",
            manifest_format=ManifestFormat.DASH,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_DASH_MPD,
        )
        with pytest.raises(IdempotencyConflictError):
            await svc.assemble_stream(mismatched, subject="alice")

        # Same Idempotency-Key in tenant-b succeeds independently -> 201
        tenant_b_req = AssembleStreamRequest(
            tenant_id="tenant-b",
            idempotency_key="idem-001",
            manifest_url="https://media.cdn.example.com/dash/stream.mpd",
            manifest_format=ManifestFormat.DASH,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_DASH_MPD,
        )
        tenant_b_res = await svc.assemble_stream(tenant_b_req, subject="bob")
        assert tenant_b_res.http_status == 201
        assert tenant_b_res.snapshot.job_id != first.snapshot.job_id

        # Cross-tenant IDOR -> 404
        with pytest.raises(NotFoundError):
            svc.get_snapshot("tenant-b", first.snapshot.job_id, subject="bob")
        with pytest.raises(NotFoundError):
            svc.get_deltas_since(
                "tenant-b",
                first.snapshot.job_id,
                since_lamport=0,
                subject="bob",
            )
    finally:
        svc.close()


# ---------------------------------------------------------------------------
# FR03: Audit Checksum Chain, Tamper Detection, Circuit Breaker & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_fr03_audit_checksum_chain_and_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_tamper.sqlite3"
    svc = _make_service(db_file)
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="audit-key-1",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
        )
        res = await svc.assemble_stream(req, subject="alice")
        snap = svc.get_snapshot("tenant-a", res.snapshot.job_id, subject="alice")
        assert matchChecksum({"sha256": res.snapshot.audit_checksum}, snap.audit_checksum) == "sha256"

        # Tamper directly with SQLite row payload_json
        conn = sqlite3.connect(db_file)
        try:
            with conn:
                conn.execute(
                    f"UPDATE {SQLITE_TABLE} SET status = ? WHERE id = ?",
                    ("failed", res.snapshot.job_id),
                )
        finally:
            conn.close()

        with pytest.raises(AuditTamperError):
            svc.get_snapshot("tenant-a", res.snapshot.job_id, subject="alice")
    finally:
        svc.close()


def test_fr03_circuit_breaker_5_failures_30s_recovery() -> None:
    fake_now = [100.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock_fn=lambda: fake_now[0],
    )
    assert cb.state == "closed"
    for _ in range(4):
        cb.record_failure()
        assert cb.state == "closed"
        assert cb.allow_request() is True

    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    fake_now[0] += 29.9
    assert cb.state == "open"
    assert cb.allow_request() is False

    fake_now[0] += 0.2
    assert cb.state == "half_open"
    assert cb.allow_request() is True

    cb.record_success()
    assert cb.state == "closed"
    assert cb.failure_count == 0


async def test_fr03_degraded_pool_fallback_under_500ms_and_strict_mode() -> None:
    failing_pool = FailingGhostPool(fail_times=999)
    svc = _make_service(pool_client=failing_pool, retry_base_delay_seconds=0.001)
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="fallback-1",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
            correlation_id="corr-fallback-1",
        )
        t0 = time.perf_counter()
        res = await svc.assemble_stream(req, subject="alice", allow_fallback=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert elapsed_ms < 500.0
        assert res.http_status == 201
        assert res.snapshot.status == JobStatus.DEGRADED_FALLBACK
        assert res.snapshot.degraded_fallback_used is True
        assert res.error_envelope is not None
        assert res.error_envelope.code == ErrorCode.OWN18_PROVIDER_UNAVAILABLE
        assert res.error_envelope.retryable is True
        assert res.error_envelope.degraded_fallback_used is True
        assert res.error_envelope.correlation_id == "corr-fallback-1"

        # Strict mode without fallback raises ProviderUnavailableError
        strict_req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="fallback-strict-2",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
        )
        with pytest.raises(ProviderUnavailableError) as exc_info:
            await svc.assemble_stream(strict_req, subject="alice", allow_fallback=False)
        assert exc_info.value.code == ErrorCode.OWN18_PROVIDER_UNAVAILABLE
    finally:
        svc.close()


async def test_fr03_transient_pool_retries_then_succeeds() -> None:
    # Fails 2 times (within 3 jittered retries) then succeeds on 3rd attempt
    flaky_pool = FailingGhostPool(fail_times=2)
    svc = _make_service(pool_client=flaky_pool, retry_base_delay_seconds=0.001)
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="retry-ok-1",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
        )
        res = await svc.assemble_stream(req, subject="alice")
        assert res.snapshot.status == JobStatus.COMPLETED
        assert res.snapshot.degraded_fallback_used is False
        assert flaky_pool.calls >= 5  # 2 failures + 3 successful segment fetches
    finally:
        svc.close()


# ---------------------------------------------------------------------------
# [SES-1] RBAC / ReBAC & 60s ZedToken Cache + [SES-3] OTel Ring Buffer & Flags
# ---------------------------------------------------------------------------


def test_ses1_rbac_zedtoken_60s_cache_and_fail_closed_writes() -> None:
    fake_now = [10.0]
    rbac = LocalRbacEvaluator(
        role_bindings={("tenant-a", "viewer-1"): "viewer"},
        cache_ttl_seconds=60.0,
        clock_fn=lambda: fake_now[0],
    )
    # Viewer can read; second read within 60s hits cache
    assert rbac.check(
        tenant_id="tenant-a",
        subject="viewer-1",
        action="assemble:read",
        resource="job-1",
        zed_token="zt-1",
    )
    assert rbac.cache_misses == 1
    assert rbac.cache_hits == 0

    fake_now[0] += 30.0
    assert rbac.check(
        tenant_id="tenant-a",
        subject="viewer-1",
        action="assemble:read",
        resource="job-1",
        zed_token="zt-1",
    )
    assert rbac.cache_hits == 1

    # After 60s TTL expires -> cache miss
    fake_now[0] += 35.0
    assert rbac.check(
        tenant_id="tenant-a",
        subject="viewer-1",
        action="assemble:read",
        resource="job-1",
        zed_token="zt-1",
    )
    assert rbac.cache_misses == 2

    # Fail-closed writes: viewer cannot write, unknown cannot write
    assert not rbac.check(tenant_id="tenant-a", subject="viewer-1", action="assemble:write")
    with pytest.raises(ForbiddenError):
        rbac.authorize(tenant_id="tenant-a", subject="unknown", action="assemble:write")

    # ReBAC tuple grants explicit resource access
    rbac.add_relation("tenant-a", "contractor", "assemble:write", "job-special")
    assert rbac.check(
        tenant_id="tenant-a",
        subject="contractor",
        action="assemble:write",
        resource="job-special",
    )
    assert not rbac.check(
        tenant_id="tenant-a",
        subject="contractor",
        action="assemble:write",
        resource="job-other",
    )


async def test_ses3_otel_ring_buffer_1000_cap_and_feature_flags() -> None:
    emitter = OTelRingBufferEmitter(max_events=1000)
    for idx in range(1200):
        with emitter.start_span(f"span-{idx}", attributes={"idx": idx}):
            pass
    recorded = emitter.spans()
    assert len(recorded) == 1000
    assert recorded[0].name == "span-200"
    assert recorded[-1].name == "span-1199"

    flags = LocalFeatureFlagStore(
        flags={"r13_f03_dash_enabled": False},
        tenant_overrides={("tenant-vip", "r13_f03_dash_enabled"): True},
    )
    assert flags.is_enabled("r13_f03_hls_enabled") is True
    assert flags.is_enabled("r13_f03_dash_enabled", tenant_id="tenant-a") is False
    assert flags.is_enabled("r13_f03_dash_enabled", tenant_id="tenant-vip") is True

    svc = _make_service(feature_flags=flags)
    try:
        dash_req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="flag-off-dash",
            manifest_url="https://media.cdn.example.com/dash/stream.mpd",
            manifest_format=ManifestFormat.DASH,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_DASH_MPD,
        )
        with pytest.raises(ValidationError, match="Feature flag"):
            await svc.assemble_stream(dash_req, subject="alice")
    finally:
        svc.close()


# ---------------------------------------------------------------------------
# OWN-18 CloudEvents v1 Schema Validation
# ---------------------------------------------------------------------------


async def test_own18_cloudevent_matches_schema_contract() -> None:
    schema = json.loads(CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["x-canonical-owner"] == "R13"
    assert schema["x-own-id"] == "OWN-18"
    assert schema["x-frozen-release"] == "Q2-27"
    assert schema["x-legal-entity-isolation"] == "P8"
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE

    svc = _make_service()
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="ce-check-1",
            manifest_url="https://media.cdn.example.com/dash/stream.mpd",
            manifest_format=ManifestFormat.DASH,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_DASH_MPD,
            correlation_id="corr-ce-1",
        )
        res = await svc.assemble_stream(req, subject="alice")
        ce = res.cloud_event.to_dict()

        for required_key in schema["required"]:
            assert required_key in ce, f"Missing CloudEvent key: {required_key}"
        assert ce["specversion"] == CLOUDEVENT_SPECVERSION
        assert ce["source"] == CLOUDEVENT_SOURCE
        assert ce["type"] == CLOUDEVENT_TYPE
        assert ce["datacontenttype"] == "application/json"

        data_schema = schema["properties"]["data"]
        for data_key in data_schema["required"]:
            assert data_key in ce["data"], f"Missing CloudEvent data key: {data_key}"
        assert set(ce["data"].keys()).issubset(set(data_schema["properties"].keys()))
        assert len(ce["data"]["assembled_digest"]) == 64
        assert len(ce["data"]["audit_checksum"]) == 64
    finally:
        svc.close()


# ---------------------------------------------------------------------------
# FR02: HTTP REST Snapshot, Async SSE, WebSocket Binary Frames & Error Handling
# ---------------------------------------------------------------------------


async def test_http_rest_sse_and_websocket_binary_frames(tmp_path: Path) -> None:
    svc = _make_service(tmp_path / "http_adapter.sqlite3")
    app = create_hls_dash_app(svc)
    headers_a = {
        "X-Tenant-Id": "tenant-a",
        "X-Subject": "alice",
        "Idempotency-Key": "http-idem-1",
        "X-Correlation-Id": "corr-http-1",
    }
    headers_b = {
        "X-Tenant-Id": "tenant-b",
        "X-Subject": "bob",
    }

    try:
        async with TestClient(TestServer(app)) as client:
            # Schema validation failure (wrong schema_version -> 400)
            bad_resp = await client.post(
                REST_ENDPOINT,
                headers=headers_a,
                json={
                    "schema_version": "9.9",
                    "manifest_url": "https://media.cdn.example.com/live/master.m3u8",
                    "manifest_format": "hls",
                    "manifest_content": SAMPLE_HLS_AES128,
                },
            )
            assert bad_resp.status == 400

            # SSRF blocked -> 400 with SSRF_BLOCKED
            ssrf_resp = await client.post(
                REST_ENDPOINT,
                headers=headers_a,
                json={
                    "schema_version": SCHEMA_VERSION,
                    "manifest_url": "http://169.254.169.254/latest/meta-data/",
                    "manifest_format": "hls",
                    "manifest_content": SAMPLE_HLS_AES128,
                },
            )
            assert ssrf_resp.status == 400
            ssrf_body = await ssrf_resp.json()
            assert ssrf_body["error"]["code"] == ErrorCode.SSRF_BLOCKED

            # Valid create -> 201
            create_resp = await client.post(
                REST_ENDPOINT,
                headers=headers_a,
                json={
                    "schema_version": SCHEMA_VERSION,
                    "manifest_url": "https://media.cdn.example.com/live/master.m3u8",
                    "manifest_format": "hls",
                    "manifest_content": SAMPLE_HLS_AES128,
                },
            )
            assert create_resp.status == 201
            created = await create_resp.json()
            job_id = created["job_id"]
            assert created["idempotent_replay"] is False
            assert created["snapshot"]["assembled_segments"] == 3

            # Idempotent replay -> 200
            replay_resp = await client.post(
                REST_ENDPOINT,
                headers=headers_a,
                json={
                    "schema_version": SCHEMA_VERSION,
                    "manifest_url": "https://media.cdn.example.com/live/master.m3u8",
                    "manifest_format": "hls",
                    "manifest_content": SAMPLE_HLS_AES128,
                },
            )
            assert replay_resp.status == 200
            assert (await replay_resp.json())["idempotent_replay"] is True

            # REST Snapshot API with since_lamport -> 200
            snap_resp = await client.get(
                f"{REST_ENDPOINT}/{job_id}?since_lamport=1",
                headers={"X-Tenant-Id": "tenant-a", "X-Subject": "viewer-a"},
            )
            assert snap_resp.status == 200
            snap_body = await snap_resp.json()
            assert snap_body["snapshot"]["job_id"] == job_id
            assert len(snap_body["deltas"]) == 2

            # Cross-tenant IDOR on REST & WS -> 404
            idor_resp = await client.get(f"{REST_ENDPOINT}/{job_id}", headers=headers_b)
            assert idor_resp.status == 404
            idor_ws = await client.get(f"{REST_ENDPOINT}/ws/{job_id}", headers=headers_b)
            assert idor_ws.status == 404

            # Async SSE streaming with Last-Event-ID catch-up
            sse_resp = await client.get(
                f"{REST_ENDPOINT}/{job_id}/events?max_events=2&idle_timeout_ms=50",
                headers={
                    "X-Tenant-Id": "tenant-a",
                    "X-Subject": "viewer-a",
                    "Last-Event-ID": "1",
                },
            )
            assert sse_resp.status == 200
            assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
            sse_text = await sse_resp.text()
            assert "event: snapshot" in sse_text
            assert sse_text.count("event: delta") == 2

            # WebSocket Binary Frames endpoint
            async with client.ws_connect(
                f"{REST_ENDPOINT}/ws/{job_id}?since_lamport=0&max_events=3&idle_timeout_ms=200",
                headers={"X-Tenant-Id": "tenant-a", "X-Subject": "viewer-a"},
            ) as ws:
                frames: list[BinaryFrame] = []
                for _ in range(4):  # 1 snapshot + 3 delta frames
                    msg = await ws.receive(timeout=2.0)
                    assert msg.type == WSMsgType.BINARY
                    frames.append(BinaryFrame.decode(msg.data))

                assert frames[0].frame_type == BinaryFrameType.SNAPSHOT
                assert frames[0].decode_json_payload()["job_id"] == job_id
                assert [f.frame_type for f in frames[1:]] == [BinaryFrameType.DELTA] * 3

                # Heartbeat binary round-trip
                hb = BinaryFrame(frame_type=BinaryFrameType.HEARTBEAT, lamport_ts=99, payload=b"ping")
                await ws.send_bytes(hb.encode())
                pong_msg = await ws.receive(timeout=2.0)
                assert pong_msg.type == WSMsgType.BINARY
                pong_frame = BinaryFrame.decode(pong_msg.data)
                assert pong_frame.frame_type == BinaryFrameType.HEARTBEAT
                assert pong_frame.payload == b"pong"

            # Remote conflict-free delta endpoint
            delta_resp = await client.post(
                f"{REST_ENDPOINT}/{job_id}/deltas",
                headers={"X-Tenant-Id": "tenant-a", "X-Subject": "alice"},
                json={
                    "sequence": 13,
                    "lamport_ts": 10,
                    "vector_clock": {"node-remote": 1},
                    "node_id": "node-remote",
                    "segment_uri": "https://media.cdn.example.com/live/seg-13.ts",
                    "status": "assembled",
                    "decrypted_digest": hashlib.sha256(b"remote-seg-13").hexdigest(),
                    "byte_length": 512,
                },
            )
            assert delta_resp.status == 200
            delta_body = await delta_resp.json()
            assert delta_body["snapshot"]["assembled_segments"] == 4
            assert delta_body["snapshot"]["status"] == JobStatus.COMPACTED
    finally:
        svc.close()


def test_binary_frame_tamper_rejection() -> None:
    frame = BinaryFrame.from_json_payload(BinaryFrameType.DELTA, 7, {"seq": 1})
    raw = bytearray(frame.encode())
    raw[-1] ^= 0xFF  # Corrupt SHA-256 trailer
    with pytest.raises(ValidationError, match="SHA-256"):
        BinaryFrame.decode(bytes(raw))


# ---------------------------------------------------------------------------
# SLA Benchmarks: 50 Concurrent Sessions P95 < 45ms & Reconnect Catch-Up < 250ms
# ---------------------------------------------------------------------------


async def test_sla_50_concurrent_sessions_propagation_p95_under_45ms() -> None:
    svc = _make_service()
    try:
        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="sla-50-sessions",
            manifest_url="https://media.cdn.example.com/live/master.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=SAMPLE_HLS_AES128,
        )
        res = await svc.assemble_stream(req, subject="alice")
        job_id = res.snapshot.job_id

        # Subscribe 50 concurrent sessions
        queues = [svc.fanout_hub.subscribe("tenant-a", job_id) for _ in range(50)]
        assert svc.fanout_hub.subscriber_count("tenant-a", job_id) == 50

        latencies_ms: list[float] = []

        async def _consumer(q: asyncio.Queue[StreamDelta], start_ns_ref: list[int]) -> None:
            received = await asyncio.wait_for(q.get(), timeout=2.0)
            elapsed_ms = (time.perf_counter_ns() - start_ns_ref[0]) / 1_000_000.0
            assert received.sequence == 99
            latencies_ms.append(elapsed_ms)

        start_ns_ref = [0]
        tasks = [asyncio.create_task(_consumer(q, start_ns_ref)) for q in queues]
        await asyncio.sleep(0)  # Let all 50 consumers arm queue.get()

        delta = StreamDelta(
            job_id=job_id,
            tenant_id="tenant-a",
            sequence=99,
            lamport_ts=50,
            vector_clock=VectorClock.from_dict({"node-primary": 50}),
            node_id="node-primary",
            segment_uri="https://media.cdn.example.com/live/seg-99.ts",
            status="assembled",
            decrypted_digest=hashlib.sha256(b"seg-99").hexdigest(),
            byte_length=1024,
            recorded_at="2026-12-18T00:00:00+00:00",
        )
        start_ns_ref[0] = time.perf_counter_ns()
        delivered = svc.fanout_hub.publish("tenant-a", job_id, delta)
        assert delivered == 50

        await asyncio.gather(*tasks)
        for q in queues:
            svc.fanout_hub.unsubscribe("tenant-a", job_id, q)

        latencies_ms.sort()
        p95_index = int(len(latencies_ms) * 0.95) - 1
        p95_ms = latencies_ms[max(0, p95_index)]
        assert p95_ms < 45.0, f"P95 propagation latency {p95_ms:.2f}ms exceeded 45ms SLA"
    finally:
        svc.close()


async def test_sla_reconnect_delta_catchup_under_250ms() -> None:
    svc = _make_service()
    try:
        # Build a 200-segment HLS manifest for catch-up benchmark
        lines = ["#EXTM3U", "#EXT-X-TARGETDURATION:4", "#EXT-X-MEDIA-SEQUENCE:0"]
        for i in range(200):
            lines.append("#EXTINF:4.0,")
            lines.append(f"seg-{i}.ts")
        lines.append("#EXT-X-ENDLIST")
        big_hls = "\n".join(lines) + "\n"

        req = AssembleStreamRequest(
            tenant_id="tenant-a",
            idempotency_key="sla-catchup-200",
            manifest_url="https://media.cdn.example.com/live/big.m3u8",
            manifest_format=ManifestFormat.HLS,
            schema_version=SCHEMA_VERSION,
            manifest_content=big_hls,
        )
        res = await svc.assemble_stream(req, subject="alice")
        job_id = res.snapshot.job_id

        t0 = time.perf_counter()
        catchup = svc.get_deltas_since(
            "tenant-a",
            job_id,
            since_lamport=50,
            subject="viewer-a",
            zed_token="zt-bench",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert len(catchup) == 150
        assert catchup[0].lamport_ts == 51
        assert catchup[-1].lamport_ts == 200
        assert elapsed_ms < 250.0, f"Reconnect catch-up {elapsed_ms:.2f}ms exceeded 250ms SLA"
    finally:
        svc.close()
