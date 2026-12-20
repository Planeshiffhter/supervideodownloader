"""Comprehensive pytest suite for R13-F03 (HLS/DASH Encrypted Stream Assembler)."""

from __future__ import annotations

import hmac
from pathlib import Path

import pytest

from core.prod_batch9.f03_hls_dash_assembler import (
    CLOUDEVENT_TYPE,
    HlsDashAssemblerService,
)
from core.prod_batch9.repositories import (
    AdaptiveTenantRateLimiter,
    Batch9SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
    SSRFBlockedError,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
    sha256_hex,
)

SIGNING_SECRET = "test-signing-secret-r13-f03"
ENCRYPTION_KEY = "test-encryption-key-r13-f03"
VALID_HLS_URL = "https://cdn.example.com/streams/live/master.m3u8"
VALID_DASH_URL = "https://cdn.example.com/streams/vod/manifest.mpd"


def _build_service(
    tmp_path: Path,
    *,
    rate_limiter: AdaptiveTenantRateLimiter | None = None,
    circuit_breaker: SlidingWindowCircuitBreaker | None = None,
) -> tuple[Batch9SqliteDatabase, HlsDashAssemblerService]:
    db = Batch9SqliteDatabase(
        tmp_path / "batch9_f03.sqlite3",
        signing_secret=SIGNING_SECRET,
        encryption_key=ENCRYPTION_KEY,
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return db, HlsDashAssemblerService(db)


def test_create_list_get_delete_session_and_key_fingerprint(tmp_path: Path) -> None:
    db, svc = _build_service(tmp_path)

    status_code, created = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
        stream_format="hls",
    )
    assert status_code == 201
    session = created["session"]
    session_id = session["id"]
    assert session["status"] == "initialized"
    assert session["lamport_clock"] == 0
    assert session["compacted_segments"] == 0
    assert session["version"] == 1
    assert session["deltas"] == []
    assert len(session["audit_checksum"]) == 64

    expected_fp = pbkdf2_sha256_hex(
        ENCRYPTION_KEY,
        f"tenant-a|{session_id}|{VALID_HLS_URL}".encode(),
    )
    assert session["key_fingerprint"] == expected_fp

    event = created["event"]
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["tenant_id"] == "tenant-a"
    assert event["subject"] == session_id

    listed = svc.list_sessions(tenant_id="tenant-a")
    assert len(listed) == 1
    assert listed[0]["id"] == session_id

    fetched = svc.get_session(tenant_id="tenant-a", session_id=session_id)
    assert fetched["id"] == session_id
    assert fetched["deltas"] == []

    # Append two deltas and verify hard cascading delete removes them too.
    svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=0,
        incoming_lamport_clock=1,
        segment_bytes=b"seg-0",
    )
    svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=1,
        incoming_lamport_clock=2,
        segment_bytes=b"seg-1",
    )

    deleted = svc.delete_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_deltas"] == 2
    assert deleted["event"]["type"] == CLOUDEVENT_TYPE

    with pytest.raises(ResourceNotFoundError):
        svc.get_session(tenant_id="tenant-a", session_id=session_id)

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b9_f03_stream_deltas WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    assert remaining["cnt"] == 0

    # Verify usage ledger entries were recorded.
    with db.connect() as conn:
        ops = [
            r["operation"]
            for r in conn.execute(
                "SELECT operation FROM svd_b9_usage_ledger WHERE tenant_id = ? ORDER BY created_at",
                ("tenant-a",),
            ).fetchall()
        ]
    assert ops.count("create_session") == 1
    assert ops.count("append_delta") == 2
    assert ops.count("delete_session") == 1


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://cdn.example.com/master.m3u8",
        "https://localhost/master.m3u8",
        "https://127.0.0.1/master.m3u8",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal.mpd",
        "https://service.internal/manifest.m3u8",
    ],
)
def test_ssrf_blocked_manifest_urls(tmp_path: Path, bad_url: str) -> None:
    _, svc = _build_service(tmp_path)
    with pytest.raises(SSRFBlockedError):
        svc.create_session(
            tenant_id="tenant-a",
            actor_id="actor-1",
            manifest_url=bad_url,
            stream_format="hls",
        )


def test_invalid_stream_format_rejected(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_session(
            tenant_id="tenant-a",
            actor_id="actor-1",
            manifest_url=VALID_DASH_URL,
            stream_format="rtmp",
        )
    assert exc_info.value.code == "INVALID_STREAM_FORMAT"


def test_lamport_clock_monotonic_ordering_and_hmac_verification(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    _, created = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_DASH_URL,
        stream_format="dash",
    )
    session_id = created["session"]["id"]

    payload_0 = b"\x00\x01segment-zero"
    res_0 = svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=0,
        incoming_lamport_clock=5,
        segment_bytes=payload_0,
    )
    # max(0, 5) + 1 = 6
    assert res_0["lamport_clock"] == 6
    assert res_0["status"] == "assembling"
    delta_0 = res_0["delta"]
    assert delta_0["segment_sha256"] == sha256_hex(payload_0)
    expected_mac_0 = hmac_sha256_hex(
        SIGNING_SECRET,
        f"tenant-a|{session_id}|0|6|{sha256_hex(payload_0)}|{len(payload_0)}",
    )
    assert hmac.compare_digest(delta_0["mac_hmac"], expected_mac_0)

    # Stale incoming clock (2 < 6) still advances monotonically: max(6, 2) + 1 = 7
    payload_1 = b"\x02\x03segment-one"
    res_1 = svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=1,
        incoming_lamport_clock=2,
        segment_bytes=payload_1,
    )
    assert res_1["lamport_clock"] == 7

    # Higher incoming clock jumps ahead: max(7, 20) + 1 = 21
    payload_2 = b"\x04\x05segment-two"
    res_2 = svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=2,
        incoming_lamport_clock=20,
        segment_bytes=payload_2,
    )
    assert res_2["lamport_clock"] == 21

    session = svc.get_session(tenant_id="tenant-a", session_id=session_id)
    assert session["lamport_clock"] == 21
    assert [d["lamport_clock"] for d in session["deltas"]] == [6, 7, 21]
    assert [d["sequence_num"] for d in session["deltas"]] == [0, 1, 2]


def test_append_delta_validation_errors(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    _, created = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
    )
    session_id = created["session"]["id"]

    with pytest.raises(DomainValidationError):
        svc.append_delta(
            tenant_id="tenant-a",
            actor_id="actor-1",
            session_id=session_id,
            sequence_num=-1,
            incoming_lamport_clock=1,
            segment_bytes=b"abc",
        )
    with pytest.raises(DomainValidationError):
        svc.append_delta(
            tenant_id="tenant-a",
            actor_id="actor-1",
            session_id=session_id,
            sequence_num=0,
            incoming_lamport_clock=-1,
            segment_bytes=b"abc",
        )
    with pytest.raises(DomainValidationError):
        svc.append_delta(
            tenant_id="tenant-a",
            actor_id="actor-1",
            session_id=session_id,
            sequence_num=0,
            incoming_lamport_clock=0,
            segment_bytes=b"",
        )


def test_compact_snapshot_and_optimistic_lock_conflict(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    _, created = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
    )
    session_id = created["session"]["id"]

    svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=0,
        incoming_lamport_clock=0,
        segment_bytes=b"chunk-0",
    )
    res_1 = svc.append_delta(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        sequence_num=1,
        incoming_lamport_clock=1,
        segment_bytes=b"chunk-1",
    )
    current_version = res_1["version"]
    assert current_version == 3

    # Stale expected_version raises OptimisticLockError (maps to HTTP 409).
    with pytest.raises(OptimisticLockError) as exc_info:
        svc.compact_snapshot(
            tenant_id="tenant-a",
            actor_id="actor-1",
            session_id=session_id,
            expected_version=current_version - 1,
        )
    assert exc_info.value.current_version == current_version

    compacted = svc.compact_snapshot(
        tenant_id="tenant-a",
        actor_id="actor-1",
        session_id=session_id,
        expected_version=current_version,
    )
    assert compacted["newly_compacted"] == 2
    assert compacted["compacted_segments"] == 2
    assert compacted["session"]["status"] == "compacted"
    assert compacted["session"]["version"] == current_version + 1
    assert compacted["event"]["type"] == CLOUDEVENT_TYPE

    fetched = svc.get_session(tenant_id="tenant-a", session_id=session_id)
    assert all(d["compacted"] is True for d in fetched["deltas"])


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    _, created = svc.create_session(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
    )
    session_id = created["session"]["id"]

    assert svc.list_sessions(tenant_id="tenant-beta") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_session(tenant_id="tenant-beta", session_id=session_id)
    with pytest.raises(ResourceNotFoundError):
        svc.append_delta(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            session_id=session_id,
            sequence_num=0,
            incoming_lamport_clock=1,
            segment_bytes=b"unauthorized",
        )
    with pytest.raises(ResourceNotFoundError):
        svc.compact_snapshot(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            session_id=session_id,
            expected_version=1,
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_session(
            tenant_id="tenant-beta",
            actor_id="actor-2",
            session_id=session_id,
        )


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    _, svc = _build_service(tmp_path)
    code_1, res_1 = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
        stream_format="hls",
        idempotency_key="idem-key-001",
    )
    code_2, res_2 = svc.create_session(
        tenant_id="tenant-a",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
        stream_format="hls",
        idempotency_key="idem-key-001",
    )
    assert code_1 == 201
    assert code_2 == 201
    assert res_1["session"]["id"] == res_2["session"]["id"]
    assert len(svc.list_sessions(tenant_id="tenant-a")) == 1

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_session(
            tenant_id="tenant-a",
            actor_id="actor-1",
            manifest_url=VALID_DASH_URL,
            stream_format="dash",
            idempotency_key="idem-key-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_rate_limiter_and_circuit_breaker_enforcement(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(
        capacity=1.0, refill_per_sec=0.0, clock=lambda: 100.0
    )
    _, svc = _build_service(tmp_path, rate_limiter=limiter)

    svc.create_session(
        tenant_id="tenant-limited",
        actor_id="actor-1",
        manifest_url=VALID_HLS_URL,
    )
    with pytest.raises(RateLimitExceededError):
        svc.list_sessions(tenant_id="tenant-limited")

    breaker = SlidingWindowCircuitBreaker(failure_threshold=1, cooldown_seconds=30.0)
    _, svc_cb = _build_service(tmp_path / "cb", circuit_breaker=breaker)
    breaker.record_failure("tenant-open")
    with pytest.raises(CircuitOpenError):
        svc_cb.list_sessions(tenant_id="tenant-open")
