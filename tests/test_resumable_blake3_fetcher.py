"""Comprehensive test suite for R13-F02 Resumable BLAKE3 Weight/Dataset Fetcher.

Covers:
- FR01: Tenant isolation, Idempotency-Key (201/200/409), cross-tenant IDOR (404)
- FR02: Schema validation, SSRF blocking, async SSE streaming, gRPC-style bidirectional frames
- FR03: Checksummed SHA-256 audit chain, tamper detection, [SES-2] <500ms degraded fallback & circuit breaker
- Resumable chunk checkpointing, BLAKE3/BLAKE2b/SHA-256 Merkle verification, app.checksum integration
- Content-addressed cache-hit determinism (>=99.5%) & tenant cache isolation
- Zero-copy ring buffer & adaptive backpressure under 5x burst
- OWN-18 CloudEvents v1.0 schema compliance
- [SES-1] Local RBAC/ReBAC fail-closed writes + 60s ZedToken read cache
- [SES-3] Non-blocking OTel 1000-event ring buffer + static local feature flags
- SLA: P95 batch turnaround < 650ms, fallback < 500ms
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import time
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from core.resumable import (
    CLOUDEVENT_TYPE,
    CONTRACT_FROZEN_WINDOW,
    CONTRACT_OWNER,
    ENDPOINT_PATH,
    FEATURE_ID,
    SCHEMA_VERSION,
    SQLITE_TABLE,
    AdaptiveBackpressureController,
    AuditTamperError,
    AuthorizationError,
    ByteRange,
    ChunkedMerkleHasher,
    CircuitBreaker,
    ContentAddressedCache,
    FetchRequest,
    GhostDownloaderPoolProvider,
    HashAlgorithm,
    IdempotencyConflictError,
    JobStatus,
    LocalFeatureFlagStore,
    LocalRBACEvaluator,
    NotFoundError,
    OfflineFallbackProvider,
    OTelSpanRingBuffer,
    PermissionAction,
    Principal,
    ProviderUnavailableError,
    ResumableBlake3FetcherService,
    RetryPolicy,
    SQLiteFetcherRepository,
    SSRFBlockedError,
    StreamFrame,
    StreamFrameType,
    ValidationError,
    ZeroCopyRingBuffer,
    create_resumable_fetcher_app,
    encode_grpc_request_frame,
    validate_safe_url,
    verify_artifact_file_checksum,
)


class FakeClock:
    """Deterministic monotonic clock for TTL and circuit breaker testing."""

    def __init__(self, start: float = 1000.0) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


class InMemoryChunkProvider:
    """Deterministic in-memory Ghost Downloader 3 pool provider for unit & integration tests."""

    def __init__(self, blobs: dict[str, bytes] | None = None, *, fail_times: int = 0, always_fail: bool = False) -> None:
        self._blobs = dict(blobs) if blobs else {}
        self._fail_remaining = fail_times
        self._always_fail = always_fail
        self.probe_calls = 0
        self.chunk_calls = 0

    async def probe_size(self, url: str, *, correlation_id: str) -> int:
        self.probe_calls += 1
        if self._always_fail or self._fail_remaining > 0:
            if self._fail_remaining > 0:
                self._fail_remaining -= 1
            raise ProviderUnavailableError("Simulated Ghost Downloader 3 pool outage")
        if url not in self._blobs:
            raise ProviderUnavailableError(f"Unknown artifact URL: {url}")
        return len(self._blobs[url])

    async def fetch_chunk(self, url: str, offset: int, length: int, *, correlation_id: str) -> bytes:
        self.chunk_calls += 1
        if self._always_fail or self._fail_remaining > 0:
            if self._fail_remaining > 0:
                self._fail_remaining -= 1
            raise ProviderUnavailableError("Simulated Ghost Downloader 3 chunk failure")
        data = self._blobs[url]
        return data[offset : offset + length]

    async def aclose(self) -> None:
        return None


async def _noop_sleep(_seconds: float) -> None:
    await asyncio.sleep(0)


def _decode_all_grpc_frames(raw: bytes) -> list[StreamFrame]:
    frames: list[StreamFrame] = []
    pos = 0
    header_struct = struct.Struct(">BI")
    while pos < len(raw):
        _compressed, length = header_struct.unpack_from(raw, pos)
        end = pos + header_struct.size + length
        frames.append(StreamFrame.from_grpc_frame(raw[pos:end]))
        pos = end
    return frames


def _build_service(
    *,
    blobs: dict[str, bytes] | None = None,
    always_fail: bool = False,
    fail_times: int = 0,
    clock: FakeClock | None = None,
    storage_dir: Path | None = None,
    feature_flags: LocalFeatureFlagStore | None = None,
    db_path: str | Path = ":memory:",
) -> ResumableBlake3FetcherService:
    default_blobs = blobs or {
        "https://weights.example.org/models/qwen-7b.safetensors": bytes(range(256)) * 128,  # 32 KiB
        "https://datasets.example.org/corpus/shard-001.parquet": b"PAR1" + (b"DATASET-ROW-0123" * 1024),
    }
    clk = clock if clock is not None else time.monotonic
    return ResumableBlake3FetcherService(
        repository=SQLiteFetcherRepository(db_path),
        provider=InMemoryChunkProvider(default_blobs, fail_times=fail_times, always_fail=always_fail),
        fallback_provider=OfflineFallbackProvider(),
        rbac=LocalRBACEvaluator(zed_token_ttl_seconds=60.0, clock=clk),
        circuit_breaker=CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=clk),
        retry_policy=RetryPolicy(max_retries=3, base_delay_seconds=0.001, max_jitter_seconds=0.001),
        cache=ContentAddressedCache(),
        otel=OTelSpanRingBuffer(maxlen=1000),
        feature_flags=feature_flags or LocalFeatureFlagStore(),
        clock=clk,
        sleep_fn=_noop_sleep,
        storage_dir=storage_dir,
    )


# ---------------------------------------------------------------------------
# FR01: Tenant Isolation, Idempotency (201/200/409) & Cross-Tenant IDOR (404)
# ---------------------------------------------------------------------------


async def test_fr01_idempotency_201_200_409_and_tenant_isolation() -> None:
    service = _build_service()
    app = create_resumable_fetcher_app(service)
    try:
        async with TestClient(TestServer(app)) as client:
            headers_a = {
                "X-Tenant-Id": "tenant-alpha",
                "X-Subject-Id": "user-a",
                "X-Roles": "operator",
                "Idempotency-Key": "idem-shared-001",
                "X-Correlation-Id": "corr-001",
            }
            payload_1 = {
                "schema_version": "1.0",
                "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                "destination_name": "qwen-7b.safetensors",
                "hash_algorithm": "blake3",
                "chunk_size": 4096,
            }

            # First submit -> 201 Created
            r1 = await client.post(ENDPOINT_PATH, headers=headers_a, json=payload_1)
            assert r1.status == 201
            assert r1.headers["X-Contract-Owner"] == CONTRACT_OWNER
            b1 = await r1.json()
            job_a_id = b1["job"]["id"]
            assert b1["job"]["status"] == "COMPLETED"
            assert b1["job"]["tenant_id"] == "tenant-alpha"

            # Same Idempotency-Key + same payload -> 200 OK replay
            r2 = await client.post(ENDPOINT_PATH, headers=headers_a, json=payload_1)
            assert r2.status == 200
            b2 = await r2.json()
            assert b2["job"]["id"] == job_a_id
            assert b2["job"]["audit_checksum"] == b1["job"]["audit_checksum"]

            # Same Idempotency-Key + different payload -> 409 Conflict
            payload_diff = {**payload_1, "chunk_size": 8192}
            r3 = await client.post(ENDPOINT_PATH, headers=headers_a, json=payload_diff)
            assert r3.status == 409
            b3 = await r3.json()
            assert b3["error"]["code"] == "OWN18_IDEMPOTENCY_CONFLICT"

            # Tenant B using the exact same Idempotency-Key -> isolated 201 Created
            headers_b = {
                "X-Tenant-Id": "tenant-beta",
                "X-Subject-Id": "user-b",
                "X-Roles": "operator",
                "Idempotency-Key": "idem-shared-001",
            }
            r4 = await client.post(ENDPOINT_PATH, headers=headers_b, json=payload_1)
            assert r4.status == 201
            b4 = await r4.json()
            assert b4["job"]["id"] != job_a_id
            assert b4["job"]["tenant_id"] == "tenant-beta"

            # Cross-tenant IDOR: Tenant B attempting to GET or STREAM Tenant A's job -> 404
            r_idor_get = await client.get(f"{ENDPOINT_PATH}/jobs/{job_a_id}", headers=headers_b)
            assert r_idor_get.status == 404
            r_idor_sse = await client.get(f"{ENDPOINT_PATH}/jobs/{job_a_id}/stream", headers=headers_b)
            assert r_idor_sse.status == 404

            # Tenant A can read its own job -> 200
            r_own = await client.get(f"{ENDPOINT_PATH}/jobs/{job_a_id}", headers=headers_a)
            assert r_own.status == 200
            b_own = await r_own.json()
            assert b_own["job"]["id"] == job_a_id
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# FR02: Schema Validation, SSRF Protection, Async SSE & gRPC-Style Framing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/model.bin",
        "http://localhost/model.bin",
        "http://localhost.localdomain/model.bin",
        "http://10.0.0.1/internal.bin",
        "http://172.16.0.5/private.bin",
        "http://192.168.1.10/lan.bin",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/cgnat.bin",
        "http://[::1]/loopback6.bin",
        "http://[::ffff:127.0.0.1]/mapped.bin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.local/weights.bin",
        "http://intranet/weights.bin",
        "http://2130706433/decimal-loopback.bin",
        "http://0x7f000001/hex-loopback.bin",
        "http://0177.0.0.1/octal-loopback.bin",
        "file:///etc/passwd",
        "ftp://weights.example.org/model.bin",
        "gopher://weights.example.org:70/1",
        "https://user:pass@weights.example.org/model.bin",
        "https://weights.example.org/bad\r\nheader",
    ],
)
def test_fr02_ssrf_protection_blocks_unsafe_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_safe_url(blocked_url)


async def test_fr02_schema_validation_errors_via_http() -> None:
    service = _build_service()
    app = create_resumable_fetcher_app(service)
    try:
        async with TestClient(TestServer(app)) as client:
            base_headers = {
                "X-Tenant-Id": "tenant-val",
                "X-Subject-Id": "user-val",
                "X-Roles": "operator",
                "Idempotency-Key": "idem-val-1",
            }
            # Wrong schema_version
            r_ver = await client.post(
                ENDPOINT_PATH,
                headers=base_headers,
                json={
                    "schema_version": "2.0",
                    "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                    "destination_name": "model.bin",
                },
            )
            assert r_ver.status == 400

            # SSRF URL via HTTP
            r_ssrf = await client.post(
                ENDPOINT_PATH,
                headers={**base_headers, "Idempotency-Key": "idem-val-2"},
                json={
                    "schema_version": "1.0",
                    "source_url": "http://169.254.169.254/latest/meta-data/",
                    "destination_name": "meta.bin",
                },
            )
            assert r_ssrf.status == 400
            assert (await r_ssrf.json())["error"]["code"] == "OWN18_SSRF_BLOCKED"

            # Invalid chunk size & inverted byte range
            r_chunk = await client.post(
                ENDPOINT_PATH,
                headers={**base_headers, "Idempotency-Key": "idem-val-3"},
                json={
                    "schema_version": "1.0",
                    "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                    "destination_name": "model.bin",
                    "chunk_size": 128,
                },
            )
            assert r_chunk.status == 400

            r_range = await client.post(
                ENDPOINT_PATH,
                headers={**base_headers, "Idempotency-Key": "idem-val-4"},
                json={
                    "schema_version": "1.0",
                    "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                    "destination_name": "model.bin",
                    "byte_range": {"start": 500, "end": 100},
                },
            )
            assert r_range.status == 400

            # Missing Idempotency-Key header
            r_no_idem = await client.post(
                ENDPOINT_PATH,
                headers={"X-Tenant-Id": "tenant-val", "X-Subject-Id": "user-val"},
                json={
                    "schema_version": "1.0",
                    "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                    "destination_name": "model.bin",
                },
            )
            assert r_no_idem.status == 400

            # Missing X-Tenant-Id header
            r_no_tenant = await client.post(
                ENDPOINT_PATH,
                headers={"X-Subject-Id": "user-val", "Idempotency-Key": "k1"},
                json={},
            )
            assert r_no_tenant.status == 400

            # Invalid JSON body
            r_bad_json = await client.post(
                ENDPOINT_PATH,
                headers={**base_headers, "Idempotency-Key": "idem-val-5"},
                data=b"not-valid-json",
            )
            assert r_bad_json.status == 400
    finally:
        await service.aclose()


async def test_fr02_async_sse_streaming_and_grpc_bidirectional_frames() -> None:
    service = _build_service()
    app = create_resumable_fetcher_app(service)
    try:
        async with TestClient(TestServer(app)) as client:
            headers = {
                "X-Tenant-Id": "tenant-stream",
                "X-Subject-Id": "user-stream",
                "X-Roles": "operator",
                "Idempotency-Key": "idem-stream-1",
            }
            resp = await client.post(
                ENDPOINT_PATH,
                headers=headers,
                json={
                    "schema_version": "1.0",
                    "source_url": "https://weights.example.org/models/qwen-7b.safetensors",
                    "destination_name": "qwen-7b.safetensors",
                    "chunk_size": 4096,
                },
            )
            assert resp.status == 201
            job_id = (await resp.json())["job"]["id"]

            # Async SSE endpoint
            sse_resp = await client.get(f"{ENDPOINT_PATH}/jobs/{job_id}/stream", headers=headers)
            assert sse_resp.status == 200
            assert "text/event-stream" in sse_resp.headers["Content-Type"]
            sse_text = await sse_resp.text()
            assert "event: start" in sse_text
            assert "event: checkpoint" in sse_text
            assert "event: merkle_verified" in sse_text
            assert "event: completed" in sse_text

            # gRPC-style bidirectional binary frame endpoint (STATUS)
            status_cmd = encode_grpc_request_frame({"op": "STATUS", "job_id": job_id})
            grpc_resp = await client.post(
                f"{ENDPOINT_PATH}/rpc/stream",
                headers=headers,
                data=status_cmd,
            )
            assert grpc_resp.status == 200
            assert grpc_resp.headers["Content-Type"] == "application/grpc+json"
            frames = _decode_all_grpc_frames(await grpc_resp.read())
            assert len(frames) >= 4
            assert frames[0].frame_type == StreamFrameType.START
            assert frames[-1].frame_type == StreamFrameType.COMPLETED

            # gRPC-style FETCH command
            fetch_cmd = encode_grpc_request_frame(
                {
                    "op": "FETCH",
                    "idempotency_key": "idem-grpc-fetch-1",
                    "payload": {
                        "schema_version": "1.0",
                        "source_url": "https://datasets.example.org/corpus/shard-001.parquet",
                        "destination_name": "shard-001.parquet",
                        "chunk_size": 4096,
                    },
                }
            )
            grpc_fetch_resp = await client.post(
                f"{ENDPOINT_PATH}/rpc/stream",
                headers=headers,
                data=fetch_cmd,
            )
            assert grpc_fetch_resp.status == 200
            fetch_frames = _decode_all_grpc_frames(await grpc_fetch_resp.read())
            assert fetch_frames[-1].status == JobStatus.COMPLETED

            # Health endpoint
            health_resp = await client.get(f"{ENDPOINT_PATH}/health")
            assert health_resp.status == 200
            health = await health_resp.json()
            assert health["feature_id"] == FEATURE_ID
            assert health["contract_owner"] == CONTRACT_OWNER
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# FR03: Audit Checksum Chain, Tamper Detection & [SES-2] Degraded Fallback + CB
# ---------------------------------------------------------------------------


async def test_fr03_audit_checksum_chain_and_tamper_detection() -> None:
    service = _build_service()
    try:
        principal = Principal(subject_id="ops-1", tenant_id="tenant-audit", roles=frozenset({"operator"}))
        req = FetchRequest(
            tenant_id="tenant-audit",
            idempotency_key="idem-audit-1",
            source_url="https://weights.example.org/models/qwen-7b.safetensors",
            destination_name="qwen-7b.safetensors",
            chunk_size=4096,
        )
        record, status, _ce = await service.submit_fetch(req, principal)
        assert status == 201
        assert len(record.audit_checksum) == 64

        payload = record.payload_dict()
        # PENDING -> RUNNING -> COMPLETED means 2 prior transitions in audit_chain
        assert len(payload["audit_chain"]) == 2
        assert payload["audit_chain"][0]["status"] == "PENDING"
        assert payload["audit_chain"][1]["status"] == "RUNNING"
        assert service.repository.verify_record_integrity(record) is True

        # Directly tamper with SQLite row to simulate state corruption
        service.repository._conn.execute(  # noqa: SLF001 - intentional tamper test
            f"UPDATE {SQLITE_TABLE} SET status = 'FAILED' WHERE id = ?",
            (record.id,),
        )
        service.repository._conn.commit()  # noqa: SLF001

        with pytest.raises(AuditTamperError) as exc_info:
            service.get_job(record.id, principal)
        assert exc_info.value.code == "OWN18_AUDIT_TAMPER_DETECTED"
    finally:
        await service.aclose()


async def test_fr03_ses2_degraded_fallback_under_500ms_and_circuit_breaker() -> None:
    fake_clock = FakeClock(start=5000.0)
    service = _build_service(always_fail=True, clock=fake_clock)
    try:
        principal = Principal(subject_id="ops-fb", tenant_id="tenant-fb", roles=frozenset({"operator"}))
        wall_start = time.perf_counter()
        req = FetchRequest(
            tenant_id="tenant-fb",
            idempotency_key="idem-fb-1",
            source_url="https://weights.example.org/models/outage-model.bin",
            destination_name="outage-model.bin",
            chunk_size=1024,
            correlation_id="corr-fallback-01",
        )
        record, status, ce = await service.submit_fetch(req, principal)
        wall_elapsed_ms = (time.perf_counter() - wall_start) * 1000.0

        assert status == 201
        assert wall_elapsed_ms < 500.0
        assert record.status == JobStatus.DEGRADED_COMPLETED

        payload = record.payload_dict()
        assert payload["degraded_fallback_used"] is True
        err = payload["error"]
        assert err["code"] == "OWN18_PROVIDER_UNAVAILABLE"
        assert err["retryable"] is True
        assert err["degraded_fallback_used"] is True
        assert err["correlation_id"] == "corr-fallback-01"
        assert isinstance(err["details"], dict)
        assert ce.data["degraded_fallback_used"] is True

        # Trigger one more failure to hit 5 consecutive failures -> Circuit Breaker OPEN
        req2 = FetchRequest(
            tenant_id="tenant-fb",
            idempotency_key="idem-fb-2",
            source_url="https://weights.example.org/models/outage-model-2.bin",
            destination_name="outage-model-2.bin",
            chunk_size=1024,
        )
        await service.submit_fetch(req2, principal)
        assert service.circuit_breaker.state == "OPEN"
        assert service.circuit_breaker.allow_request() is False

        # Before 30s -> still OPEN
        fake_clock.advance(29.0)
        assert service.circuit_breaker.state == "OPEN"

        # After 30s -> HALF_OPEN, recovers to CLOSED on success
        fake_clock.advance(2.0)
        assert service.circuit_breaker.state == "HALF_OPEN"
        assert service.circuit_breaker.allow_request() is True
        service.circuit_breaker.record_success()
        assert service.circuit_breaker.state == "CLOSED"
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# Resumable Checkpointing, Merkle Verification & Cache-Hit Determinism (>=99.5%)
# ---------------------------------------------------------------------------


async def test_resumable_range_merkle_verification_and_app_checksum(tmp_path: Path) -> None:
    blob = bytes((i * 31) % 256 for i in range(16384))
    url = "https://weights.example.org/models/checkpointed.bin"
    service = _build_service(blobs={url: blob}, storage_dir=tmp_path)
    try:
        principal = Principal(subject_id="ml-eng", tenant_id="tenant-ml", roles=frozenset({"operator"}))
        # Slice [1024..9215] with resume_offset 1024 => effective bytes [2048..9215] (7168 bytes)
        effective_slice = blob[2048:9216]
        expected_b3_root, expected_cps = ChunkedMerkleHasher(HashAlgorithm.BLAKE3).hash_bytes(effective_slice, 2048)

        req = FetchRequest(
            tenant_id="tenant-ml",
            idempotency_key="idem-resume-b3",
            source_url=url,
            destination_name="checkpointed.bin",
            hash_algorithm=HashAlgorithm.BLAKE3,
            expected_checksum=expected_b3_root,
            chunk_size=2048,
            byte_range=ByteRange(start=1024, end=9215),
            resume_offset=1024,
        )
        record, status, _ce = await service.submit_fetch(req, principal)
        assert status == 201
        payload = record.payload_dict()
        assert payload["verified"] is True
        assert payload["merkle_root"] == expected_b3_root
        assert payload["bytes_downloaded"] == len(effective_slice)
        assert payload["chunks_completed"] == len(expected_cps)

        # Verify SHA-256 via app.checksum.toChecksum / matchChecksum on disk
        expected_sha256 = hashlib.sha256(blob).hexdigest()
        req_sha = FetchRequest(
            tenant_id="tenant-ml",
            idempotency_key="idem-sha256",
            source_url=url,
            destination_name="checkpointed-sha.bin",
            hash_algorithm=HashAlgorithm.SHA256,
            expected_checksum=expected_sha256,
            chunk_size=4096,
        )
        rec_sha, _, _ = await service.submit_fetch(req_sha, principal)
        assert rec_sha.payload_dict()["verified"] is True

        # Verify direct verify_artifact_file_checksum for BLAKE2b
        sample_file = tmp_path / "sample.bin"
        sample_file.write_bytes(blob)
        expected_b2b = hashlib.blake2b(blob).hexdigest()
        ok_b2b, actual_b2b = await verify_artifact_file_checksum(
            sample_file,
            HashAlgorithm.BLAKE2B,
            expected_b2b,
            chunk_size=4096,
        )
        assert ok_b2b is True
        assert actual_b2b == expected_b2b

        # Mismatched expected checksum raises ValidationError
        req_bad = FetchRequest(
            tenant_id="tenant-ml",
            idempotency_key="idem-bad-checksum",
            source_url=url,
            destination_name="bad.bin",
            hash_algorithm=HashAlgorithm.BLAKE3,
            expected_checksum="0" * 64,
            chunk_size=4096,
        )
        with pytest.raises(ValidationError) as exc_info:
            await service.submit_fetch(req_bad, principal)
        assert exc_info.value.code == "OWN18_CHECKSUM_MISMATCH"
    finally:
        await service.aclose()


async def test_cache_hit_determinism_above_99_5_percent_and_tenant_scoping() -> None:
    service = _build_service()
    try:
        principal_a = Principal(subject_id="u-a", tenant_id="tenant-cache-a", roles=frozenset({"operator"}))
        principal_b = Principal(subject_id="u-b", tenant_id="tenant-cache-b", roles=frozenset({"operator"}))
        url = "https://weights.example.org/models/qwen-7b.safetensors"

        # 250 identical inputs (distinct idempotency keys) -> 1 miss + 249 hits = 99.6% >= 99.5%
        roots: set[str] = set()
        for i in range(250):
            req = FetchRequest(
                tenant_id="tenant-cache-a",
                idempotency_key=f"idem-cache-{i}",
                source_url=url,
                destination_name="qwen-7b.safetensors",
                chunk_size=8192,
            )
            rec, status, _ce = await service.submit_fetch(req, principal_a)
            assert status == 201
            payload = rec.payload_dict()
            roots.add(payload["merkle_root"])
            if i == 0:
                assert payload["cache_hit"] is False
            else:
                assert payload["cache_hit"] is True

        assert len(roots) == 1
        assert service.cache.hit_rate >= 0.995

        # Tenant B must NOT hit Tenant A's cache entry
        req_b = FetchRequest(
            tenant_id="tenant-cache-b",
            idempotency_key="idem-cache-b-0",
            source_url=url,
            destination_name="qwen-7b.safetensors",
            chunk_size=8192,
        )
        rec_b, _, _ = await service.submit_fetch(req_b, principal_b)
        assert rec_b.payload_dict()["cache_hit"] is False
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# Zero-Copy Ring Buffer, Adaptive Backpressure & 5x Burst SLA (<650ms P95)
# ---------------------------------------------------------------------------


def test_zero_copy_ring_buffer_and_adaptive_backpressure() -> None:
    ring = ZeroCopyRingBuffer(slot_size=1024, slot_count=4)
    assert ring.allocated_bytes == 4096
    slots = [ring.acquire() for _ in range(4)]
    assert all(s is not None for s in slots)
    assert ring.acquire() is None  # Bounded, never allocates beyond capacity
    assert ring.peak_in_use == 4

    view = ring.write_view(slots[0], b"A" * 512)  # type: ignore[arg-type]
    assert isinstance(view, memoryview)
    assert len(view) == 512
    assert bytes(view) == b"A" * 512
    view.release()
    for s in slots:
        ring.release(s)  # type: ignore[arg-type]

    ctrl = AdaptiveBackpressureController(initial_window=8, min_window=1, max_window=16)
    # High queue pressure -> shrink window
    w1 = ctrl.record_sample(queue_depth=9, queue_capacity=10, chunk_bytes=4096, latency_ms=10.0)
    assert w1 == 4
    # High latency -> shrink again
    w2 = ctrl.record_sample(queue_depth=1, queue_capacity=10, chunk_bytes=4096, latency_ms=80.0)
    assert w2 == 2
    # Low queue pressure & low latency -> grow window
    w3 = ctrl.record_sample(queue_depth=1, queue_capacity=10, chunk_bytes=4096, latency_ms=5.0)
    assert w3 == 3
    assert ctrl.adjustments == 3
    assert ctrl.throughput_bps > 0.0


async def test_5x_burst_and_sla_p95_under_650ms() -> None:
    service = _build_service()
    try:
        principal = Principal(subject_id="burst-ops", tenant_id="tenant-burst", roles=frozenset({"operator"}))
        url = "https://weights.example.org/models/qwen-7b.safetensors"

        latencies_ms: list[float] = []

        async def _run_one(idx: int) -> None:
            t0 = time.perf_counter()
            req = FetchRequest(
                tenant_id="tenant-burst",
                idempotency_key=f"burst-key-{idx}",
                source_url=url,
                destination_name=f"qwen-burst-{idx}.safetensors",
                chunk_size=4096,
                max_concurrency=4,
            )
            rec, status, _ce = await service.submit_fetch(req, principal)
            assert status == 201
            assert rec.status == JobStatus.COMPLETED
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        # 5x burst: 25 concurrent jobs
        await asyncio.gather(*(_run_one(i) for i in range(25)))

        latencies_ms.sort()
        p95_index = int(len(latencies_ms) * 0.95) - 1
        p95_ms = latencies_ms[max(0, p95_index)]
        assert p95_ms < 650.0
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# OWN-18 CloudEvents Schema Compliance
# ---------------------------------------------------------------------------


async def test_own18_cloudevents_schema_compliance() -> None:
    schema_path = (
        Path(__file__).resolve().parents[1]
        / "contracts"
        / "own-18"
        / "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE
    assert schema["properties"]["aetherowner"]["const"] == CONTRACT_OWNER
    assert schema["properties"]["aetherfeature"]["const"] == FEATURE_ID
    assert schema["properties"]["aethercontractversion"]["const"] == CONTRACT_FROZEN_WINDOW
    assert schema["properties"]["source"]["const"] == ENDPOINT_PATH

    service = _build_service()
    try:
        principal = Principal(subject_id="ce-user", tenant_id="tenant-ce", roles=frozenset({"operator"}))
        req = FetchRequest(
            tenant_id="tenant-ce",
            idempotency_key="idem-ce-1",
            source_url="https://weights.example.org/models/qwen-7b.safetensors",
            destination_name="qwen-7b.safetensors",
            chunk_size=8192,
            correlation_id="corr-ce-1",
        )
        _rec, _status, envelope = await service.submit_fetch(req, principal)
        ce_dict = envelope.to_dict()

        # Verify all required top-level fields and consts from the OWN-18 schema
        for req_field in schema["required"]:
            assert req_field in ce_dict
        assert ce_dict["specversion"] == "1.0"
        assert ce_dict["type"] == CLOUDEVENT_TYPE
        assert ce_dict["source"] == ENDPOINT_PATH
        assert ce_dict["aetherowner"] == CONTRACT_OWNER
        assert ce_dict["aetherfeature"] == FEATURE_ID
        assert ce_dict["aethercontractversion"] == CONTRACT_FROZEN_WINDOW
        assert ce_dict["aethertenantid"] == "tenant-ce"
        assert len(ce_dict["aetherauditchecksum"]) == 64

        # Verify all required data fields
        for data_field in schema["properties"]["data"]["required"]:
            assert data_field in ce_dict["data"]
        assert ce_dict["data"]["schema_version"] == SCHEMA_VERSION
    finally:
        await service.aclose()


# ---------------------------------------------------------------------------
# [SES-1] RBAC Fail-Closed + 60s ZedToken Cache & [SES-3] OTel Ring Buffer
# ---------------------------------------------------------------------------


def test_ses1_rbac_fail_closed_and_60s_zed_token_cache() -> None:
    clock = FakeClock(start=2000.0)
    rbac = LocalRBACEvaluator(zed_token_ttl_seconds=60.0, clock=clock)

    viewer = Principal(subject_id="v-1", tenant_id="t-1", roles=frozenset({"viewer"}))
    other_tenant = Principal(subject_id="v-2", tenant_id="t-2", roles=frozenset({"admin"}))
    minimal = Principal(subject_id="m-1", tenant_id="t-1", roles=frozenset())

    # Viewer can READ and hits 60s ZedToken cache on second call
    assert rbac.authorize(viewer, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-1", zed_token="zt-1")
    assert rbac.cache_misses == 1
    assert rbac.authorize(viewer, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-1", zed_token="zt-1")
    assert rbac.cache_hits == 1

    # Advance past 60s TTL -> cache expires
    clock.advance(61.0)
    assert rbac.authorize(viewer, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-1", zed_token="zt-1")
    assert rbac.cache_misses == 2

    # Fail-closed writes: viewer cannot WRITE, cross-tenant admin cannot WRITE, None principal denied
    with pytest.raises(AuthorizationError):
        rbac.authorize(viewer, PermissionAction.WRITE, resource_tenant_id="t-1", zed_token="zt-1")
    with pytest.raises(AuthorizationError):
        rbac.authorize(other_tenant, PermissionAction.WRITE, resource_tenant_id="t-1")
    with pytest.raises(AuthorizationError):
        rbac.authorize(None, PermissionAction.WRITE, resource_tenant_id="t-1")

    # ReBAC relationship grant & revoke
    with pytest.raises(AuthorizationError):
        rbac.authorize(minimal, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-99")
    rbac.grant_relation("m-1", "reader", "job-99")
    assert rbac.authorize(minimal, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-99")
    rbac.revoke_relation("m-1", "reader", "job-99")
    with pytest.raises(AuthorizationError):
        rbac.authorize(minimal, PermissionAction.READ, resource_tenant_id="t-1", resource_id="job-99")


def test_ses3_otel_1000_event_ring_buffer_and_feature_flags() -> None:
    otel = OTelSpanRingBuffer(maxlen=1000)
    for i in range(1250):
        with otel.span(f"op-{i}", attributes={"idx": i}):
            pass
    assert otel.total_emitted == 1250
    buffered = otel.snapshot()
    assert len(buffered) == 1000
    assert buffered[0].name == "op-250"
    assert buffered[-1].name == "op-1249"

    flags = LocalFeatureFlagStore()
    assert flags.is_enabled("r13_f02_merkle_verification") is True
    assert flags.is_enabled("r13_f02_offline_fallback") is True
    assert flags.is_enabled("nonexistent_flag", default=False) is False


async def test_ghost_downloader_pool_provider_http_range_fetch() -> None:
    payload = b"0123456789ABCDEF" * 256  # 4096 bytes

    async def _head(request: web.Request) -> web.Response:
        return web.Response(status=200, headers={"Content-Length": str(len(payload))})

    async def _get(request: web.Request) -> web.Response:
        rng = request.headers.get("Range", "bytes=0-1023")
        start_s, end_s = rng.removeprefix("bytes=").split("-")
        start, end = int(start_s), int(end_s)
        return web.Response(status=206, body=payload[start : end + 1])

    origin_app = web.Application()
    origin_app.router.add_head("/weights.bin", _head)
    origin_app.router.add_get("/weights.bin", _get, allow_head=False)

    provider = GhostDownloaderPoolProvider(timeout_seconds=5.0)
    try:
        async with TestServer(origin_app) as server:
            url = str(server.make_url("/weights.bin"))
            size = await provider.probe_size(url, correlation_id="corr-origin-1")
            assert size == len(payload)
            chunk = await provider.fetch_chunk(url, 1024, 1024, correlation_id="corr-origin-1")
            assert chunk == payload[1024:2048]
    finally:
        await provider.aclose()
