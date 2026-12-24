"""Comprehensive pytest suite for R13-F53 Pre-Transfer Media & Malware Gate."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from core.prod_batch3.f53_malware_gate import (
    EICAR_SIGNATURE,
    EVENT_TYPE,
    FEATURE_ID,
    PreTransferMalwareGateService,
    inspect_media_header,
)
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
)

MP4_SAMPLE = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
WEBM_SAMPLE = b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01"
PNG_SAMPLE = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
PDF_SAMPLE = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
ZIP_SAMPLE = b"PK\x03\x04\x14\x00\x00\x00\x08\x00"
ELF_SAMPLE = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"
PE_EXE_SAMPLE = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00"


@pytest.fixture()
def db(tmp_path: Path) -> Iterator[Batch3SqliteDatabase]:
    database = Batch3SqliteDatabase(
        tmp_path / "f53_test.sqlite3",
        signing_secret="test-signing-secret-f53",
    )
    yield database
    database.close()


@pytest.fixture()
def service(db: Batch3SqliteDatabase) -> PreTransferMalwareGateService:
    return PreTransferMalwareGateService(db)


def test_inspect_media_header_magic_bytes() -> None:
    assert inspect_media_header(MP4_SAMPLE) == "mp4"
    assert inspect_media_header(WEBM_SAMPLE) == "webm"
    assert inspect_media_header(PNG_SAMPLE) == "png"
    assert inspect_media_header(PDF_SAMPLE) == "pdf"
    assert inspect_media_header(ZIP_SAMPLE) == "zip"
    assert inspect_media_header(ELF_SAMPLE) == "elf"
    assert inspect_media_header(PE_EXE_SAMPLE) == "pe_exe"
    assert inspect_media_header(b"hello world\nline 2\t!") == "text"
    assert inspect_media_header(b"") == "unknown"
    assert inspect_media_header(b"\xff\xfe\x00\x01\x02") == "unknown"


def test_mp4_and_webm_held_with_local_telemetry(
    db: Batch3SqliteDatabase, service: PreTransferMalwareGateService
) -> None:
    status, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Video Ingest Gate",
        allowed_containers=["MP4", "webm"],
        max_scan_budget_ms=250,
    )
    assert status == 201
    assert policy["policy_name"] == "Video Ingest Gate"
    assert policy["allowed_containers"] == ["mp4", "webm"]
    assert policy["version"] == 1

    after_mp4 = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="clip.mp4",
        file_bytes=MP4_SAMPLE,
        expected_version=1,
    )
    assert after_mp4["version"] == 2
    assert after_mp4["total_scanned"] == 1
    assert after_mp4["total_quarantined"] == 0
    assert after_mp4["latest_verdict"]["verdict"] == "held_pending_scan"
    assert after_mp4["latest_verdict"]["detected_container"] == "mp4"
    assert after_mp4["latest_verdict"]["matched_rules"] == []
    assert after_mp4["latest_verdict"]["sha256_hex"] == sha256_hex(MP4_SAMPLE)
    assert after_mp4["latest_verdict"]["scan_duration_ms"] >= 0.0

    after_webm = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="stream.webm",
        file_bytes=WEBM_SAMPLE,
        expected_version=2,
    )
    assert after_webm["version"] == 3
    assert after_webm["total_scanned"] == 2
    assert after_webm["total_quarantined"] == 0
    assert after_webm["latest_verdict"]["verdict"] == "held_pending_scan"
    assert after_webm["latest_verdict"]["detected_container"] == "webm"

    verdicts = service.list_verdicts(
        "tenant-a", policy["policy_id"], actor_id="actor-1"
    )
    assert len(verdicts) == 2

    usage = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert usage["units_consumed"] == 0
    assert usage["bytes_transferred"] == 0
    assert usage["bytes_saved"] == 0

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert len(events) == 3
    assert all(ev["type"] == EVENT_TYPE for ev in events)


def test_eicar_quarantine(service: PreTransferMalwareGateService) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="EICAR Gate",
        allowed_containers=["mp4", "text"],
    )
    result = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="eicar.txt",
        file_bytes=EICAR_SIGNATURE,
        expected_version=1,
    )
    assert result["total_scanned"] == 1
    assert result["total_quarantined"] == 1
    assert result["latest_verdict"]["verdict"] == "quarantine"
    assert "rule:eicar_malware" in result["latest_verdict"]["matched_rules"]


def test_elf_and_pe_executable_quarantine(
    service: PreTransferMalwareGateService,
) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Exec Gate",
        allowed_containers=["mp4", "elf", "pe_exe"],
    )
    elf_res = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="payload.bin",
        file_bytes=ELF_SAMPLE,
        expected_version=1,
    )
    assert elf_res["latest_verdict"]["verdict"] == "quarantine"
    assert elf_res["latest_verdict"]["detected_container"] == "elf"
    assert "rule:disallowed_executable" in elf_res["latest_verdict"]["matched_rules"]
    assert elf_res["total_quarantined"] == 1

    pe_res = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="dropper.exe",
        file_bytes=PE_EXE_SAMPLE,
        expected_version=2,
    )
    assert pe_res["latest_verdict"]["verdict"] == "quarantine"
    assert pe_res["latest_verdict"]["detected_container"] == "pe_exe"
    assert "rule:disallowed_executable" in pe_res["latest_verdict"]["matched_rules"]
    assert pe_res["total_quarantined"] == 2


def test_yara_pattern_quarantine(service: PreTransferMalwareGateService) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="YARA Gate",
        allowed_containers=["mp4"],
        yara_patterns=["SUSPICIOUS_SHELL_PAYLOAD", "eval(base64_decode"],
    )
    tainted_mp4 = MP4_SAMPLE + b"metadata SUSPICIOUS_SHELL_PAYLOAD tail"
    res = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="tainted.mp4",
        file_bytes=tainted_mp4,
        expected_version=1,
    )
    assert res["latest_verdict"]["verdict"] == "quarantine"
    assert res["latest_verdict"]["detected_container"] == "mp4"
    assert "rule:literal_marker:1" in res["latest_verdict"]["matched_rules"]
    assert not res["latest_verdict"]["full_malware_scan"]
    assert res["total_quarantined"] == 1


def test_sha256_blocklist_quarantine(service: PreTransferMalwareGateService) -> None:
    bad_hash = sha256_hex(MP4_SAMPLE)
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Hash Blocklist Gate",
        allowed_containers=["mp4"],
        blocked_hashes=[bad_hash.upper()],
    )
    assert policy["blocked_hashes"] == [bad_hash]

    res = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="blocked.mp4",
        file_bytes=MP4_SAMPLE,
        expected_version=1,
    )
    assert res["latest_verdict"]["verdict"] == "quarantine"
    assert "rule:blocked_sha256" in res["latest_verdict"]["matched_rules"]
    assert res["total_quarantined"] == 1


def test_disallowed_container_reject(service: PreTransferMalwareGateService) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Video Only Gate",
        allowed_containers=["mp4", "webm"],
    )
    res = service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="poster.png",
        file_bytes=PNG_SAMPLE,
        expected_version=1,
    )
    assert res["latest_verdict"]["verdict"] == "reject"
    assert res["latest_verdict"]["detected_container"] == "png"
    assert res["latest_verdict"]["matched_rules"] == ["rule:disallowed_container:png"]
    assert res["total_scanned"] == 1
    assert res["total_quarantined"] == 0


def test_validation_errors(service: PreTransferMalwareGateService) -> None:
    with pytest.raises(DomainValidationError):
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="   ",
            allowed_containers=["mp4"],
        )

    with pytest.raises(DomainValidationError):
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="Empty Containers",
            allowed_containers=[],
        )

    with pytest.raises(DomainValidationError):
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="Bad Hash",
            allowed_containers=["mp4"],
            blocked_hashes=["not-a-valid-sha256"],
        )

    with pytest.raises(DomainValidationError):
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="Budget Too Low",
            allowed_containers=["mp4"],
            max_scan_budget_ms=0,
        )

    with pytest.raises(DomainValidationError):
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="Budget Too High",
            allowed_containers=["mp4"],
            max_scan_budget_ms=5001,
        )

    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Valid Gate",
        allowed_containers=["mp4"],
    )
    with pytest.raises(DomainValidationError):
        service.scan_file_bytes(
            "tenant-a",
            "actor-1",
            policy["policy_id"],
            filename="   ",
            file_bytes=MP4_SAMPLE,
            expected_version=1,
        )


def test_idempotency_replay_and_conflict(
    service: PreTransferMalwareGateService,
) -> None:
    status_1, body_1 = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Idempotent Gate",
        allowed_containers=["mp4"],
        idempotency_key="idem-f53-001",
    )
    status_2, body_2 = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Idempotent Gate",
        allowed_containers=["mp4"],
        idempotency_key="idem-f53-001",
    )
    assert status_1 == 201
    assert status_2 == 201
    assert body_1["policy_id"] == body_2["policy_id"]
    assert len(service.list_policies("tenant-a", "actor-1")) == 1

    with pytest.raises(DomainValidationError) as exc_info:
        service.create_policy(
            "tenant-a",
            "actor-1",
            policy_name="Different Gate",
            allowed_containers=["mp4"],
            idempotency_key="idem-f53-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflict_409(service: PreTransferMalwareGateService) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Lock Gate",
        allowed_containers=["mp4"],
    )
    service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="v1.mp4",
        file_bytes=MP4_SAMPLE,
        expected_version=1,
    )

    with pytest.raises(OptimisticLockError) as scan_exc:
        service.scan_file_bytes(
            "tenant-a",
            "actor-1",
            policy["policy_id"],
            filename="stale.mp4",
            file_bytes=MP4_SAMPLE,
            expected_version=1,
        )
    assert scan_exc.value.code == "OPTIMISTIC_LOCK_CONFLICT"
    assert scan_exc.value.current_version == 2

    with pytest.raises(OptimisticLockError) as del_exc:
        service.delete_policy(
            "tenant-a",
            "actor-1",
            policy["policy_id"],
            expected_version=1,
        )
    assert del_exc.value.code == "OPTIMISTIC_LOCK_CONFLICT"
    assert del_exc.value.current_version == 2


def test_cross_tenant_isolation(service: PreTransferMalwareGateService) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-a",
        policy_name="Tenant A Secret Gate",
        allowed_containers=["mp4"],
    )
    service.scan_file_bytes(
        "tenant-a",
        "actor-a",
        policy["policy_id"],
        filename="private.mp4",
        file_bytes=MP4_SAMPLE,
        expected_version=1,
    )

    assert service.list_policies("tenant-b", "actor-b") == []
    assert (
        service.list_verdicts("tenant-b", policy["policy_id"], actor_id="actor-b") == []
    )

    with pytest.raises(ResourceNotFoundError):
        service.get_policy("tenant-b", policy["policy_id"], actor_id="actor-b")

    with pytest.raises(ResourceNotFoundError):
        service.scan_file_bytes(
            "tenant-b",
            "actor-b",
            policy["policy_id"],
            filename="probe.mp4",
            file_bytes=MP4_SAMPLE,
            expected_version=2,
        )

    with pytest.raises(ResourceNotFoundError):
        service.delete_policy(
            "tenant-b",
            "actor-b",
            policy["policy_id"],
            expected_version=2,
        )


def test_cascading_delete_preserves_immutable_usage_ledger(
    db: Batch3SqliteDatabase, service: PreTransferMalwareGateService
) -> None:
    _, policy = service.create_policy(
        "tenant-a",
        "actor-1",
        policy_name="Disposable Gate",
        allowed_containers=["mp4"],
    )
    service.scan_file_bytes(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        filename="eicar.bin",
        file_bytes=EICAR_SIGNATURE,
        expected_version=1,
    )
    assert (
        len(service.list_verdicts("tenant-a", policy["policy_id"], actor_id="actor-1"))
        == 1
    )
    usage_before = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert usage_before["units_consumed"] == 0
    assert usage_before["bytes_saved"] == 0

    deleted = service.delete_policy(
        "tenant-a",
        "actor-1",
        policy["policy_id"],
        expected_version=2,
    )
    assert deleted == {"deleted": True, "policy_id": policy["policy_id"]}

    assert service.list_policies("tenant-a", "actor-1") == []
    assert (
        service.list_verdicts("tenant-a", policy["policy_id"], actor_id="actor-1") == []
    )
    with pytest.raises(ResourceNotFoundError):
        service.get_policy("tenant-a", policy["policy_id"], actor_id="actor-1")

    row = db.conn.execute(
        "SELECT COUNT(*) AS cnt FROM svd_b3_scan_verdicts WHERE policy_id = ?",
        (policy["policy_id"],),
    ).fetchone()
    assert int(row["cnt"]) == 0

    usage_after = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert usage_after == usage_before

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert any(ev["data"].get("action") == "policy_deleted" for ev in events)


def test_rate_limit_429(db: Batch3SqliteDatabase) -> None:
    now = 1000.0
    strict_limiter = TenantTokenBucketLimiter(
        capacity=1.0,
        refill_per_second=0.0,
        clock=lambda: now,
    )
    svc = PreTransferMalwareGateService(db, limiter=strict_limiter)

    status, _ = svc.create_policy(
        "tenant-rl",
        "actor-1",
        policy_name="First Allowed",
        allowed_containers=["mp4"],
    )
    assert status == 201

    with pytest.raises(RateLimitExceededError) as exc_info:
        svc.create_policy(
            "tenant-rl",
            "actor-1",
            policy_name="Second Blocked",
            allowed_containers=["mp4"],
        )
    assert exc_info.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_info.value.retry_after_seconds >= 1
