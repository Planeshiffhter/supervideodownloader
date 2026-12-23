"""Tests for R13-F08 Malware Hash & Quarantine Scanner (Batch 10)."""

from __future__ import annotations

import sqlite3
from io import BytesIO
from pathlib import Path

import pytest

from core.prod_batch10.f08_malware_quarantine import (
    CLOUD_EVENT_TYPE,
    EICAR_MARKER,
    RECORDS_TABLE,
    MalwareQuarantineScannerService,
)
from core.prod_batch10.repositories import (
    AdaptiveTenantRateLimiter,
    Batch10SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    SlidingWindowCircuitBreaker,
    hmac_sha256_hex,
    sha256_hex,
)


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: AdaptiveTenantRateLimiter | None = None,
    circuit_breaker: SlidingWindowCircuitBreaker | None = None,
) -> tuple[Batch10SqliteDatabase, MalwareQuarantineScannerService]:
    db = Batch10SqliteDatabase(
        tmp_path / "batch10_f08.sqlite3",
        signing_secret="test-signing-secret-f08",
        encryption_key="test-encryption-key-f08",
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return db, MalwareQuarantineScannerService(db)


def test_crud_idempotency_and_cloudevents(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    blocked_hash = sha256_hex(b"known-bad-payload")

    status, created = svc.create_scanner(
        tenant_id="tenant-a",
        actor_id="actor-1",
        scanner_name="edge-av-1",
        cpu_quota_ms=1000,
        ram_quota_mb=512,
        blocked_hashes=[blocked_hash.upper()],
        idempotency_key="idem-f08-1",
    )
    assert status == 201
    assert created["id"].startswith("scn_")
    assert created["tenant_id"] == "tenant-a"
    assert created["blocked_hashes"] == [blocked_hash]
    assert created["version"] == 1
    assert created["status"] == "active"

    # Idempotent replay returns identical status and payload.
    replay_status, replay = svc.create_scanner(
        tenant_id="tenant-a",
        actor_id="actor-1",
        scanner_name="edge-av-1",
        cpu_quota_ms=1000,
        ram_quota_mb=512,
        blocked_hashes=[blocked_hash.upper()],
        idempotency_key="idem-f08-1",
    )
    assert replay_status == 201
    assert replay["id"] == created["id"]

    # Reusing idempotency key with a different payload raises conflict.
    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_scanner(
            tenant_id="tenant-a",
            actor_id="actor-1",
            scanner_name="different-name",
            idempotency_key="idem-f08-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

    listed = svc.list_scanners(tenant_id="tenant-a")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    fetched = svc.get_scanner(tenant_id="tenant-a", scanner_id=created["id"])
    assert fetched["id"] == created["id"]
    assert fetched["records"] == []

    # CloudEvent emitted with expected type.
    with db.connect() as conn:
        events = conn.execute(
            "SELECT event_type, tenant_id FROM svd_b10_cloudevents_outbox WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchall()
        usage = conn.execute(
            "SELECT operation FROM svd_b10_usage_ledger WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchall()
    assert len(events) == 1
    assert events[0]["event_type"] == CLOUD_EVENT_TYPE
    assert [u["operation"] for u in usage] == ["create_scanner"]


@pytest.mark.parametrize(
    ("cpu_quota_ms", "ram_quota_mb", "blocked_hashes"),
    [
        (49, 256, None),
        (30001, 256, None),
        (500, 31, None),
        (500, 4097, None),
        (500, 256, ["not-a-sha256"]),
        (500, 256, ["a" * 63]),
        (500, 256, ["g" * 64]),
    ],
)
def test_quota_and_hash_validation_rejects_invalid_inputs(
    tmp_path: Path,
    cpu_quota_ms: int,
    ram_quota_mb: int,
    blocked_hashes: list[str] | None,
) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(DomainValidationError):
        svc.create_scanner(
            tenant_id="tenant-val",
            actor_id="actor-val",
            scanner_name="invalid-scanner",
            cpu_quota_ms=cpu_quota_ms,
            ram_quota_mb=ram_quota_mb,
            blocked_hashes=blocked_hashes,
        )


def test_scan_artifact_clean_eicar_polyglot_and_custom_sha256_hmac(
    tmp_path: Path,
) -> None:
    db, svc = _make_service(tmp_path)
    bad_payload = b"custom-malware-sample-bytes"
    bad_digest = sha256_hex(bad_payload)

    _, scanner = svc.create_scanner(
        tenant_id="tenant-scan",
        actor_id="actor-scan",
        scanner_name="prod-scanner",
        blocked_hashes=[bad_digest],
    )
    scanner_id = scanner["id"]

    # Clean artifact.
    clean = svc.scan_artifact(
        tenant_id="tenant-scan",
        actor_id="actor-scan",
        scanner_id=scanner_id,
        artifact_name="hello.mp4",
        artifact_bytes=b"benign-video-stream",
    )
    assert clean["verdict"] == "clean"
    assert clean["quarantined"] == 0
    assert clean["matched_rule"] is None
    assert clean["artifact_sha256"] == sha256_hex(b"benign-video-stream")

    # EICAR test string.
    eicar_bytes = b"prefix-" + EICAR_MARKER + b"-suffix"
    eicar = svc.scan_artifact(
        tenant_id="tenant-scan",
        actor_id="actor-scan",
        scanner_id=scanner_id,
        artifact_name="eicar.bin",
        artifact_bytes=eicar_bytes,
    )
    assert eicar["verdict"] == "quarantined"
    assert eicar["quarantined"] == 1
    assert eicar["matched_rule"] == "eicar_test_signature"

    # Suspicious polyglot marker.
    polyglot = svc.scan_artifact(
        tenant_id="tenant-scan",
        actor_id="actor-scan",
        scanner_id=scanner_id,
        artifact_name="thumb.svg",
        artifact_bytes=b"<svg><SCRIPT>EVAL(atob('x'))</script></svg>",
    )
    assert polyglot["verdict"] == "quarantined"
    assert polyglot["quarantined"] == 1
    assert polyglot["matched_rule"] == "suspicious_polyglot_script_eval"

    # Custom blocked SHA-256 hash.
    blocked = svc.scan_artifact(
        tenant_id="tenant-scan",
        actor_id="actor-scan",
        scanner_id=scanner_id,
        artifact_name="dropper.bin",
        artifact_bytes=bad_payload,
    )
    assert blocked["verdict"] == "quarantined"
    assert blocked["quarantined"] == 1
    assert blocked["matched_rule"] == f"blocked_sha256:{bad_digest}"

    # Verify HMAC receipt signature for every persisted record.
    for rec in (clean, eicar, polyglot, blocked):
        expected_msg = (
            f"{rec['record_id']}|{rec['scanner_id']}|{rec['tenant_id']}|{rec['artifact_name']}|"
            f"{rec['artifact_sha256']}|{rec['verdict']}|{rec['matched_rule'] or ''}|{rec['created_at']}"
        )
        assert rec["receipt_hmac"] == hmac_sha256_hex(db.signing_secret, expected_msg)

    fetched = svc.get_scanner(tenant_id="tenant-scan", scanner_id=scanner_id)
    assert len(fetched["records"]) == 4


def test_optimistic_lock_conflict_and_status_enforcement(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)
    _, created = svc.create_scanner(
        tenant_id="tenant-lock",
        actor_id="actor-1",
        scanner_name="lock-scanner",
    )
    scanner_id = created["id"]

    updated = svc.update_scanner(
        tenant_id="tenant-lock",
        actor_id="actor-2",
        scanner_id=scanner_id,
        expected_version=1,
        cpu_quota_ms=2000,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["cpu_quota_ms"] == 2000
    assert updated["status"] == "paused"

    # Stale expected_version raises OptimisticLockError (HTTP 409).
    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_scanner(
            tenant_id="tenant-lock",
            actor_id="actor-3",
            scanner_id=scanner_id,
            expected_version=1,
            ram_quota_mb=1024,
        )
    assert exc_info.value.current_version == 2

    # Paused scanner refuses scans.
    with pytest.raises(DomainValidationError):
        svc.scan_artifact(
            tenant_id="tenant-lock",
            actor_id="actor-2",
            scanner_id=scanner_id,
            artifact_name="sample.mp4",
            artifact_bytes=b"hello",
        )


def test_cross_tenant_isolation_and_held_record_retention(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, scanner_a = svc.create_scanner(
        tenant_id="tenant-a",
        actor_id="actor-a",
        scanner_name="scanner-a",
    )
    scanner_id = scanner_a["id"]
    svc.scan_artifact(
        tenant_id="tenant-a",
        actor_id="actor-a",
        scanner_id=scanner_id,
        artifact_name="file.bin",
        artifact_bytes=EICAR_MARKER,
    )

    assert svc.list_scanners(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_scanner(tenant_id="tenant-b", scanner_id=scanner_id)
    with pytest.raises(ResourceNotFoundError):
        svc.update_scanner(
            tenant_id="tenant-b",
            actor_id="actor-b",
            scanner_id=scanner_id,
            expected_version=1,
            cpu_quota_ms=1000,
        )
    with pytest.raises(ResourceNotFoundError):
        svc.scan_artifact(
            tenant_id="tenant-b",
            actor_id="actor-b",
            scanner_id=scanner_id,
            artifact_name="cross.bin",
            artifact_bytes=b"x",
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_scanner(
            tenant_id="tenant-b", actor_id="actor-b", scanner_id=scanner_id
        )

    with pytest.raises(DomainValidationError, match="retention"):
        svc.delete_scanner(
            tenant_id="tenant-a", actor_id="actor-a", scanner_id=scanner_id
        )
    assert (
        svc.get_scanner(tenant_id="tenant-a", scanner_id=scanner_id)["id"] == scanner_id
    )
    with db.connect() as conn:
        remaining = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM {RECORDS_TABLE} WHERE scanner_id = ?",
            (scanner_id,),
        ).fetchone()
    assert remaining["cnt"] == 1

    _, empty = svc.create_scanner(
        tenant_id="tenant-a", actor_id="actor-a", scanner_name="empty"
    )
    assert (
        svc.delete_scanner(
            tenant_id="tenant-a", actor_id="actor-a", scanner_id=empty["id"]
        )["deleted_records"]
        == 0
    )


def test_rate_limiter_and_circuit_breaker_guards(tmp_path: Path) -> None:
    limiter = AdaptiveTenantRateLimiter(capacity=1.0, refill_per_sec=0.0)
    _, svc_rl = _make_service(tmp_path / "rl", rate_limiter=limiter)
    svc_rl.create_scanner(tenant_id="tenant-rl", actor_id="a", scanner_name="s1")
    with pytest.raises(RateLimitExceededError):
        svc_rl.list_scanners(tenant_id="tenant-rl")

    breaker = SlidingWindowCircuitBreaker(failure_threshold=1, cooldown_seconds=60.0)
    _, svc_cb = _make_service(tmp_path / "cb", circuit_breaker=breaker)
    breaker.record_failure("tenant-cb")
    with pytest.raises(CircuitOpenError):
        svc_cb.list_scanners(tenant_id="tenant-cb")


def test_scan_budget_rejects_oversized_input_without_creating_a_verdict(tmp_path):
    db, svc = _make_service(tmp_path)
    identity = {"tenant_id": "budget", "actor_id": "operator"}
    _, scanner = svc.create_scanner(
        **identity, scanner_name="size-bound", ram_quota_mb=32
    )
    args = identity | {"scanner_id": scanner["id"], "artifact_name": "fixture.bin"}
    with pytest.raises(DomainValidationError) as oversized:
        svc.scan_artifact(**args, artifact_bytes=b"x" * (16 * 1024**2 + 1))
    assert oversized.value.code == "SCAN_INPUT_TOO_LARGE"
    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_f08_quarantine_records"
            ).fetchone()[0]
            == 0
        )
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'scan_artifact'"
            ).fetchone()[0]
            == 0
        )
    assert (
        svc.scan_artifact(**args, artifact_bytes=b"short fixture")["verdict"] == "clean"
    )


def test_stream_scan_classifies_a_real_file_in_bounded_reads(tmp_path, monkeypatch):
    from core.prod_batch10 import f08_malware_quarantine as scanner_module

    db, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-stream", "actor_id": "worker"}
    _, scanner = svc.create_scanner(**identity, scanner_name="test scanner")
    data = b"prefix-" + EICAR_MARKER + b"-suffix"
    file = tmp_path / "artifact.bin"
    file.write_bytes(data)
    monkeypatch.setattr(scanner_module, "SCAN_CHUNK_BYTES", 5)
    monkeypatch.setattr(scanner_module, "MAX_INLINE_SCAN_BYTES", 4)
    args = dict(**identity, scanner_id=scanner["id"], artifact_name=file.name)
    with pytest.raises(DomainValidationError) as inline:
        svc.scan_artifact(**args, artifact_bytes=data)
    assert inline.value.code == "SCAN_INPUT_TOO_LARGE"
    for declared in (len(data) - 1, len(data) + 1):
        with file.open("rb") as artifact:
            with pytest.raises(DomainValidationError) as bad_length:
                svc.scan_stream(**args, artifact=artifact, size_bytes=declared)
        assert bad_length.value.code == "SCAN_LENGTH_MISMATCH"
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 0
    with file.open("rb") as artifact:
        verdict = svc.scan_stream(**args, artifact=artifact, size_bytes=len(data))
    assert verdict["verdict"] == "quarantined"
    assert verdict["matched_rule"] == "eicar_test_signature"
    assert verdict["artifact_sha256"] == sha256_hex(data)


def test_stream_scan_rejects_a_policy_change_before_recording_verdict(tmp_path):
    db, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-stream", "actor_id": "worker"}
    _, scanner = svc.create_scanner(**identity, scanner_name="test scanner")

    class ChangedPolicyStream(BytesIO):
        def read(self, size=-1):
            if self.tell() == 0:
                svc.update_scanner(
                    **identity,
                    scanner_id=scanner["id"],
                    expected_version=scanner["version"],
                    status="paused",
                )
            return super().read(size)

    with pytest.raises(OptimisticLockError):
        svc.scan_stream(
            **identity,
            scanner_id=scanner["id"],
            artifact_name="example.bin",
            artifact=ChangedPolicyStream(b"example"),
            size_bytes=7,
        )
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 0


def test_scan_outbox_failure_does_not_commit_a_verdict_or_usage(tmp_path):
    db, svc = _make_service(tmp_path)
    identity = {"tenant_id": "tenant-stream", "actor_id": "worker"}
    _, scanner = svc.create_scanner(**identity, scanner_name="test scanner")
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_scan_outbox BEFORE INSERT ON svd_b10_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced scan outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="forced scan outbox failure"):
        svc.scan_artifact(
            **identity,
            scanner_id=scanner["id"],
            artifact_name="example.bin",
            artifact_bytes=b"example",
        )
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 0
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'scan_artifact'"
            ).fetchone()[0]
            == 0
        )


def test_verified_stream_binds_digest_policy_and_retry_atomically(tmp_path):
    db, svc = _make_service(tmp_path)
    _, scanner = svc.create_scanner(
        tenant_id="tenant", actor_id="operator", scanner_name="fixture"
    )
    data = b"authorized fixture bytes"
    args = dict(
        tenant_id="tenant",
        actor_id="operator",
        scanner_id=scanner["id"],
        artifact_name="artifact-1",
        size_bytes=len(data),
        expected_sha256=sha256_hex(data),
        expected_policy_version=scanner["version"],
        idempotency_key="transfer-job-policy1",
    )
    with pytest.raises(DomainValidationError) as mismatch:
        svc.scan_stream(**args, artifact=BytesIO(b"x" * len(data)))
    assert mismatch.value.code == "SCAN_DIGEST_MISMATCH"
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 0
        conn.execute("""
          CREATE TRIGGER fail_verified_scan_event BEFORE INSERT ON svd_b10_cloudevents_outbox
          BEGIN SELECT RAISE(ABORT, 'fixture failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError):
        svc.scan_stream(**args, artifact=BytesIO(data))
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 0
        conn.execute("DROP TRIGGER fail_verified_scan_event")
    first = svc.scan_stream(**args, artifact=BytesIO(data))
    assert first["policy_version"] == 1 and first["artifact_size_bytes"] == len(data)
    assert svc.scan_stream(**args, artifact=BytesIO(data)) == first
    with pytest.raises(DomainValidationError) as conflict:
        svc.scan_stream(
            **(args | {"artifact_name": "different"}), artifact=BytesIO(data)
        )
    assert conflict.value.code == "IDEMPOTENCY_CONFLICT"
    with db.connect() as conn:
        assert conn.execute(f"SELECT count(*) FROM {RECORDS_TABLE}").fetchone()[0] == 1
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation = 'scan_artifact'"
            ).fetchone()[0]
            == 1
        )
    updated = svc.update_scanner(
        tenant_id="tenant",
        actor_id="operator",
        scanner_id=scanner["id"],
        expected_version=1,
        blocked_hashes=[sha256_hex(data)],
    )
    with pytest.raises(OptimisticLockError):
        svc.scan_stream(**args, artifact=BytesIO(data))
    new_args = args | {
        "expected_policy_version": updated["version"],
        "idempotency_key": "transfer-job-policy2",
    }
    assert (
        svc.scan_stream(**new_args, artifact=BytesIO(data))["verdict"] == "quarantined"
    )
