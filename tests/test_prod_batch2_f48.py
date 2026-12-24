"""Comprehensive positive and negative tests for R13-F48 Growing-File Live Stream Ingest."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from core.prod_batch2.f48_live_ingest import (
    EVENT_TYPE,
    FEATURE_ID,
    LiveStreamIngestService,
    build_mp4_moof_segment,
    detect_moof_qc_glitch,
    parse_mp4_moof_segment,
)
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    sha256_hex,
)

VALID_URL = "https://ingest.example.com/live/studio-a.m3u8"
VALID_TOKEN = "live_stream_secret_token_2026_xyz"


def _make_db(tmp_path: Path) -> Batch2SqliteDatabase:
    return Batch2SqliteDatabase(
        tmp_path / "f48_test.sqlite3",
        signing_secret="test-signing-secret-f48-key",
    )


def retained(db, ingest):
    return b"".join(
        row[0]
        for row in db.conn.execute(
            "SELECT p.payload FROM svd_b2_f48_retained_segments p JOIN svd_b2_live_segments s ON p.segment_id=s.segment_id WHERE s.ingest_id=? ORDER BY s.moof_sequence",
            (ingest,),
        )
    )


def test_build_and_parse_mp4_moof_segment_valid_and_corrupt() -> None:
    payload = b"\x01\x02\x03\x04video-h264-nal-unit-frame"
    seg = build_mp4_moof_segment(7, payload)

    # Verify big-endian ISO-BMFF binary structure: moof(24) -> mfhd(16) + mdat(8 + len)
    moof_size, moof_type = struct.unpack(">I4s", seg[0:8])
    mfhd_size, mfhd_type, version_flags, seq_num = struct.unpack(">I4sII", seg[8:24])
    mdat_size, mdat_type = struct.unpack(">I4s", seg[24:32])
    assert moof_size == 24
    assert moof_type == b"moof"
    assert mfhd_size == 16
    assert mfhd_type == b"mfhd"
    assert version_flags == 0
    assert seq_num == 7
    assert mdat_size == 8 + len(payload)
    assert mdat_type == b"mdat"
    assert seg[32:] == payload

    ok, parsed_seq, fmt = parse_mp4_moof_segment(seg)
    assert ok is True
    assert parsed_seq == 7
    assert fmt == "iso_bmff_moof"

    # Truncated mdat box -> corrupted_mp4_moof_box
    assert parse_mp4_moof_segment(seg[:-3]) == (False, None, "corrupted_mp4_moof_box")

    # Truncated moof box -> corrupted_mp4_moof_box
    assert parse_mp4_moof_segment(seg[:12]) == (False, None, "corrupted_mp4_moof_box")

    # Extra trailing bytes past mdat -> corrupted_mp4_moof_box
    assert parse_mp4_moof_segment(seg + b"extra") == (
        False,
        None,
        "corrupted_mp4_moof_box",
    )

    # moof without mdat -> corrupted_mp4_moof_box
    assert parse_mp4_moof_segment(seg[:24]) == (False, None, "corrupted_mp4_moof_box")

    # moof missing mfhd child -> corrupted_mp4_moof_box
    bogus_child = struct.pack(">I4s", 16, b"traf") + b"\x00" * 8
    bogus_moof = struct.pack(">I4s", 24, b"moof") + bogus_child
    bogus_mdat = struct.pack(">I4s", 12, b"mdat") + b"1234"
    assert parse_mp4_moof_segment(bogus_moof + bogus_mdat) == (
        False,
        None,
        "corrupted_mp4_moof_box",
    )

    # Non-MP4 raw bytes (>= 8 bytes) -> raw_segment
    assert parse_mp4_moof_segment(b"raw-non-mp4-segment-bytes") == (
        False,
        None,
        "raw_segment",
    )

    # Short payload (< 8 bytes) -> truncated_segment
    assert parse_mp4_moof_segment(b"short") == (False, None, "truncated_segment")

    # Out-of-range sequence rejected by builder
    with pytest.raises(DomainValidationError) as exc_info:
        build_mp4_moof_segment(-1, payload)
    assert exc_info.value.code == "INVALID_MOOF_SEQUENCE"


def test_detect_moof_qc_glitch_positive_and_negative() -> None:
    flagged, note = detect_moof_qc_glitch(b"moof-valid-chunk-0001")
    assert flagged is False
    assert note == ""

    short_flagged, short_note = detect_moof_qc_glitch(b"1234", expected_min_bytes=8)
    assert short_flagged is True
    assert "Truncated" in short_note

    zero_flagged, zero_note = detect_moof_qc_glitch(b"\x00" * 16)
    assert zero_flagged is True
    assert "All-zero" in zero_note

    ff_flagged, ff_note = detect_moof_qc_glitch(b"\xff" * 16)
    assert ff_flagged is True
    assert "0xFF" in ff_note


def test_create_ingest_hashes_token_and_never_stores_plaintext(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        status, rec = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="studio_cam_01",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        assert status == 201
        assert rec["tenant_id"] == "tenant-alpha"
        assert rec["stream_name"] == "studio_cam_01"
        assert "source_url" not in rec
        assert rec["moof_sequence"] == 0
        assert rec["committed_bytes"] == 0
        assert rec["checkpoint_sha256"] == sha256_hex(b"")
        assert rec["status"] == "local_held"
        assert rec["version"] == 1
        assert "token_hash" not in rec
        assert VALID_TOKEN not in str(rec)

        raw_row = db.conn.execute(
            "SELECT * FROM svd_b2_live_ingests WHERE ingest_id = ?",
            (rec["ingest_id"],),
        ).fetchone()
        assert raw_row is not None
        assert raw_row["token_hash"] == hmac_sha256_hex(db.signing_secret, VALID_TOKEN)
        assert VALID_TOKEN not in str(dict(raw_row))

        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        assert len(events) == 1
        assert VALID_TOKEN not in str(events[0])

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["units_consumed"] == 0
        assert usage["bytes_transferred"] == 0
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://ingest.example.com/live/insecure",
        "https://127.0.0.1/internal/stream",
        "https://localhost/stream",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.42/private-feed",
        "https://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_create_ingest_blocks_ssrf_urls(tmp_path: Path, bad_url: str) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        with pytest.raises(SSRFBlockedError):
            svc.create_ingest(
                "tenant-alpha",
                "actor-1",
                stream_name="studio_cam_01",
                source_url=bad_url,
                stream_token=VALID_TOKEN,
            )
    finally:
        db.close()


def test_create_ingest_rejects_weak_token_and_path_traversal(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        with pytest.raises(DomainValidationError) as weak_exc:
            svc.create_ingest(
                "tenant-alpha",
                "actor-1",
                stream_name="studio_cam_01",
                source_url=VALID_URL,
                stream_token="short_token_123",
            )
        assert weak_exc.value.code == "WEAK_STREAM_TOKEN"

        with pytest.raises(DomainValidationError) as traversal_exc:
            svc.create_ingest(
                "tenant-alpha",
                "actor-1",
                stream_name="../etc/passwd",
                source_url=VALID_URL,
                stream_token=VALID_TOKEN,
            )
        assert traversal_exc.value.code == "INVALID_STREAM_NAME"

        with pytest.raises(DomainValidationError):
            svc.create_ingest(
                "tenant-alpha",
                "actor-1",
                stream_name="   ",
                source_url=VALID_URL,
                stream_token=VALID_TOKEN,
            )
    finally:
        db.close()


def test_chained_moof_checkpoints_and_monotonic_sequence(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        _, created = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="live_broadcast_hd",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = created["ingest_id"]
        sha0 = created["checkpoint_sha256"]

        chunk1 = build_mp4_moof_segment(1, b"fixture-1")
        rec1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=chunk1,
            moof_sequence=1,
            expected_version=1,
        )
        expected_sha1 = sha256_hex(f"{sha0}:1:".encode() + chunk1)
        assert rec1["moof_sequence"] == 1
        assert rec1["committed_bytes"] == len(chunk1)
        assert rec1["checkpoint_sha256"] == expected_sha1
        assert rec1["ingest_to_edit_ms"] is None
        assert rec1["qc_glitch_flagged"] is False
        assert rec1["version"] == 2

        chunk2 = build_mp4_moof_segment(2, b"fixture-2")
        rec2 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=chunk2,
            moof_sequence=2,
            expected_version=2,
        )
        expected_sha2 = sha256_hex(f"{expected_sha1}:2:".encode() + chunk2)
        assert rec2["moof_sequence"] == 2
        assert rec2["committed_bytes"] == len(chunk1) + len(chunk2)
        assert rec2["checkpoint_sha256"] == expected_sha2
        assert rec2["version"] == 3

        with pytest.raises(DomainValidationError) as seq_exc:
            svc.append_moof_checkpoint(
                "tenant-alpha",
                "actor-1",
                ingest_id,
                stream_token=VALID_TOKEN,
                payload_bytes=b"moof-duplicate-seq-payload",
                moof_sequence=2,
                expected_version=3,
            )
        assert seq_exc.value.code == "NON_MONOTONIC_MOOF_SEQUENCE"

        usage = db.sum_usage_ledger(tenant_id="tenant-alpha", feature_id=FEATURE_ID)
        assert usage["bytes_transferred"] == 0
        assert usage["units_consumed"] == 0
    finally:
        db.close()


def test_real_iso_bmff_retained_fragment_bytes_and_segments(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        _, created = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="studio_fmp4_live",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = created["ingest_id"]
        assert retained(db, ingest_id) == b""

        seg1 = build_mp4_moof_segment(1, b"frame-0001-keyframe-idr-bytes")
        seg2 = build_mp4_moof_segment(2, b"frame-0002-pframe-delta-bytes-extended")

        rec1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=seg1,
            moof_sequence=1,
            expected_version=1,
        )
        assert retained(db, ingest_id)
        assert retained(db, ingest_id) == seg1

        rec2 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=seg2,
            moof_sequence=2,
            expected_version=rec1["version"],
        )
        assert rec2["committed_bytes"] == len(seg1) + len(seg2)

        on_disk = retained(db, ingest_id)
        assert on_disk == seg1 + seg2
        # No leftover staging .tmp files

        segments = svc.list_segments("tenant-alpha", ingest_id, actor_id="actor-1")
        assert len(segments) == 2

        assert segments[0]["moof_sequence"] == 1
        assert segments[0]["byte_offset"] == 0
        assert segments[0]["byte_length"] == len(seg1)
        assert segments[0]["box_format"] == "iso_bmff_moof"
        assert segments[0]["segment_sha256"] == sha256_hex(seg1)
        assert segments[0]["qc_passed"] is True

        assert segments[1]["moof_sequence"] == 2
        assert segments[1]["byte_offset"] == len(seg1)
        assert segments[1]["byte_length"] == len(seg2)
        assert segments[1]["box_format"] == "iso_bmff_moof"
        assert segments[1]["segment_sha256"] == sha256_hex(seg2)
        assert segments[1]["qc_passed"] is True

        # Verify byte ranges in growing file match segment records
        for seg_rec, expected_raw in zip(segments, [seg1, seg2], strict=True):
            start = seg_rec["byte_offset"]
            end = start + seg_rec["byte_length"]
            assert on_disk[start:end] == expected_raw
    finally:
        db.close()


def test_truncated_mp4_moof_rejection_and_zero_retention_corruption(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        breaker = TenantSlidingCircuitBreaker(
            failure_threshold=2,
            window_seconds=30.0,
            cooldown_seconds=30.0,
        )
        svc = LiveStreamIngestService(db, breaker=breaker)
        _, created = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="studio_fmp4_corruption_test",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = created["ingest_id"]

        seg1 = build_mp4_moof_segment(1, b"valid-first-fmp4-segment-payload")
        rec1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=seg1,
            moof_sequence=1,
            expected_version=1,
        )
        assert retained(db, ingest_id) == seg1

        # Truncated MP4 moof+mdat box must be rejected with zero disk modification
        truncated_seg2 = build_mp4_moof_segment(2, b"second-segment-payload")[:-5]
        rec_bad1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=truncated_seg2,
            moof_sequence=2,
            expected_version=rec1["version"],
        )
        assert rec_bad1["qc_glitch_flagged"] is True
        assert "Invalid fragment structure" in rec_bad1["qc_notes"]
        assert rec_bad1["committed_bytes"] == len(seg1)
        assert rec_bad1["moof_sequence"] == 1
        assert retained(db, ingest_id) == seg1
        assert (
            len(svc.list_segments("tenant-alpha", ingest_id, actor_id="actor-1")) == 1
        )

        # mfhd sequence mismatch must also be rejected without modifying disk and trips breaker
        mismatched_seg = build_mp4_moof_segment(99, b"mismatched-seq-payload")
        rec_bad2 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=mismatched_seg,
            moof_sequence=2,
            expected_version=rec_bad1["version"],
        )
        assert rec_bad2["qc_glitch_flagged"] is True
        assert rec_bad2["status"] == "degraded"
        assert rec_bad2["committed_bytes"] == len(seg1)
        assert breaker.is_degraded("tenant-alpha") is True
        assert retained(db, ingest_id) == seg1
        assert (
            len(svc.list_segments("tenant-alpha", ingest_id, actor_id="actor-1")) == 1
        )
    finally:
        db.close()


def test_corrupt_tail_atomic_rollback_and_circuit_breaker(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        breaker = TenantSlidingCircuitBreaker(
            failure_threshold=2,
            window_seconds=30.0,
            cooldown_seconds=30.0,
        )
        svc = LiveStreamIngestService(db, breaker=breaker)
        _, created = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="live_qc_stream",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = created["ingest_id"]

        good_chunk = build_mp4_moof_segment(1, b"fixture-good")
        rec1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=good_chunk,
            moof_sequence=1,
            expected_version=1,
        )
        assert retained(db, ingest_id) == good_chunk

        # First corrupt tail: rolls back bytes/checkpoint, increments version, flags QC glitch
        rec_corrupt1 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=b"corrupt-tail-bytes-should-not-commit",
            moof_sequence=2,
            expected_version=rec1["version"],
            corrupt_tail=True,
        )
        assert rec_corrupt1["committed_bytes"] == len(good_chunk)
        assert rec_corrupt1["moof_sequence"] == 1
        assert rec_corrupt1["checkpoint_sha256"] == rec1["checkpoint_sha256"]
        assert rec_corrupt1["qc_glitch_flagged"] is True
        assert rec_corrupt1["version"] == 3
        assert breaker.is_degraded("tenant-alpha") is False
        assert retained(db, ingest_id) == good_chunk

        # Second glitch via truncated payload trips circuit breaker (threshold=2)
        rec_corrupt2 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-1",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=b"bad",
            moof_sequence=2,
            expected_version=rec_corrupt1["version"],
        )
        assert rec_corrupt2["committed_bytes"] == len(good_chunk)
        assert rec_corrupt2["qc_glitch_flagged"] is True
        assert rec_corrupt2["status"] == "degraded"
        assert rec_corrupt2["version"] == 4
        assert breaker.is_degraded("tenant-alpha") is True
        assert retained(db, ingest_id) == good_chunk

        events = db.list_cloudevents(tenant_id="tenant-alpha", event_type=EVENT_TYPE)
        assert len(events) == 4
        assert events[0]["data"]["action"] == "moof_rollback"
        assert events[0]["data"]["circuit_degraded"] is True
    finally:
        db.close()


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        status1, rec1 = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="idempotent_stream",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
            idempotency_key="idem-key-001",
        )
        status2, rec2 = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="idempotent_stream",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
            idempotency_key="idem-key-001",
        )
        assert status1 == 201
        assert status2 == 201
        assert rec1 == rec2
        assert len(svc.list_ingests("tenant-alpha", actor_id="actor-1")) == 1

        with pytest.raises(DomainValidationError) as conflict_exc:
            svc.create_ingest(
                "tenant-alpha",
                "actor-1",
                stream_name="different_stream_name",
                source_url=VALID_URL,
                stream_token=VALID_TOKEN,
                idempotency_key="idem-key-001",
            )
        assert conflict_exc.value.code == "IDEMPOTENCY_CONFLICT"
    finally:
        db.close()


def test_optimistic_lock_409_and_rate_limit_429(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock_now = 100.0
        limiter = TenantTokenBucketLimiter(
            capacity=2.0,
            refill_per_second=0.1,
            clock=lambda: clock_now,
        )
        svc = LiveStreamIngestService(db, limiter=limiter)
        _, created = svc.create_ingest(
            "tenant-alpha",
            "actor-1",
            stream_name="lock_and_rate_stream",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = created["ingest_id"]

        with pytest.raises(OptimisticLockError) as lock_exc:
            svc.append_moof_checkpoint(
                "tenant-alpha",
                "actor-1",
                ingest_id,
                stream_token=VALID_TOKEN,
                payload_bytes=b"moof-stale-version-payload",
                moof_sequence=1,
                expected_version=99,
            )
        assert lock_exc.value.code == "VERSION_CONFLICT"
        assert lock_exc.value.current_version == 1

        # Bucket now has 0 tokens (1 for create, 1 for append attempt) -> next call raises 429
        with pytest.raises(RateLimitExceededError) as rate_exc:
            svc.append_moof_checkpoint(
                "tenant-alpha",
                "actor-1",
                ingest_id,
                stream_token=VALID_TOKEN,
                payload_bytes=b"moof-rate-limited-payload",
                moof_sequence=1,
                expected_version=1,
            )
        assert rate_exc.value.code == "RATE_LIMIT_EXCEEDED"
        assert rate_exc.value.retry_after_seconds > 0
    finally:
        db.close()


def test_cross_tenant_isolation_and_soft_delete_preserves_ledger(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        svc = LiveStreamIngestService(db)
        _, rec_a = svc.create_ingest(
            "tenant-alpha",
            "actor-a",
            stream_name="alpha_stream",
            source_url=VALID_URL,
            stream_token=VALID_TOKEN,
        )
        ingest_id = rec_a["ingest_id"]

        chunk = build_mp4_moof_segment(1, b"alpha-committed-chunk-001")
        rec_a2 = svc.append_moof_checkpoint(
            "tenant-alpha",
            "actor-a",
            ingest_id,
            stream_token=VALID_TOKEN,
            payload_bytes=chunk,
            moof_sequence=1,
            expected_version=1,
        )
        assert retained(db, ingest_id)
        assert retained(db, ingest_id) == chunk

        # Tenant beta cannot view, list, read segments, append, or delete tenant alpha's ingest
        assert svc.list_ingests("tenant-beta", actor_id="actor-b") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_ingest("tenant-beta", ingest_id, actor_id="actor-b")
        with pytest.raises(ResourceNotFoundError):
            svc.list_segments("tenant-beta", ingest_id, actor_id="actor-b")
        with pytest.raises(ResourceNotFoundError):
            svc.append_moof_checkpoint(
                "tenant-beta",
                "actor-b",
                ingest_id,
                stream_token=VALID_TOKEN,
                payload_bytes=b"moof-cross-tenant-attack",
                moof_sequence=2,
                expected_version=rec_a2["version"],
            )
        with pytest.raises(ResourceNotFoundError):
            svc.delete_ingest(
                "tenant-beta",
                "actor-b",
                ingest_id,
                expected_version=rec_a2["version"],
            )

        ledger_before = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )
        assert ledger_before["bytes_transferred"] == 0
        assert ledger_before["units_consumed"] == 0

        # Wrong version on delete raises OptimisticLockError and keeps file intact
        with pytest.raises(OptimisticLockError):
            svc.delete_ingest(
                "tenant-alpha",
                "actor-a",
                ingest_id,
                expected_version=1,
            )
        assert retained(db, ingest_id)

        deleted_res = svc.delete_ingest(
            "tenant-alpha",
            "actor-a",
            ingest_id,
            expected_version=rec_a2["version"],
        )
        assert deleted_res == {"deleted": True, "ingest_id": ingest_id}
        assert retained(db, ingest_id) == b""
        assert svc.list_ingests("tenant-alpha", actor_id="actor-a") == []
        with pytest.raises(ResourceNotFoundError):
            svc.get_ingest("tenant-alpha", ingest_id, actor_id="actor-a")
        with pytest.raises(ResourceNotFoundError):
            svc.list_segments("tenant-alpha", ingest_id, actor_id="actor-a")

        # Soft delete must preserve immutable usage ledger without refunding
        ledger_after = db.sum_usage_ledger(
            tenant_id="tenant-alpha", feature_id=FEATURE_ID
        )
        assert ledger_after == ledger_before
    finally:
        db.close()
