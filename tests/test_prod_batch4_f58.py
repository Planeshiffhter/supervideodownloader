"""Production tests for R13-F58: Zero-Copy Direct-to-NVMe Writer."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch4.f58_nvme_writer import (
    EVENT_TYPE,
    FEATURE_ID,
    VALID_SECTOR_SIZES,
    DirectNvmeWriterService,
)
from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
)


@pytest.fixture()
def db(tmp_path: Path) -> Batch4SqliteDatabase:
    database = Batch4SqliteDatabase(
        tmp_path / "batch4_f58.db",
        signing_secret="test-signing-secret-f58",
        storage_root=tmp_path / "storage",
    )
    yield database
    database.close()


@pytest.fixture()
def service(db: Batch4SqliteDatabase) -> DirectNvmeWriterService:
    return DirectNvmeWriterService(db)


def test_4k_aligned_direct_write_and_disk_readback_verify(
    db: Batch4SqliteDatabase, service: DirectNvmeWriterService
) -> None:
    status, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="capture.mkv",
        prealloc_bytes=8192,
        sector_size_bytes=4096,
    )
    assert status == 201
    writer_id = created["writer_id"]
    assert created["status"] == "allocated"
    assert created["io_mode"] == "direct_aligned"
    assert created["version"] == 1

    disk_path = service.get_file_path("tenant-a", writer_id)
    assert disk_path.exists()
    assert disk_path.stat().st_size == 8192

    block_one = b"A" * 4096
    updated_one = service.write_extent(
        "tenant-a",
        "actor-1",
        writer_id,
        offset_bytes=0,
        payload_bytes=block_one,
        expected_version=1,
    )
    assert updated_one["io_mode"] == "direct_aligned"
    assert updated_one["status"] == "writing"
    assert updated_one["bytes_written"] == 4096
    assert updated_one["version"] == 2
    assert updated_one["extent"]["aligned_4k"] is True
    assert updated_one["extent"]["io_mode"] == "direct_aligned"
    assert updated_one["extent"]["sha256_hex"] == sha256_hex(block_one)

    block_two = b"B" * 4096
    updated_two = service.write_extent(
        "tenant-a",
        "actor-1",
        writer_id,
        offset_bytes=4096,
        payload_bytes=block_two,
        expected_version=2,
    )
    assert updated_two["status"] == "completed"
    assert updated_two["bytes_written"] == 8192
    assert updated_two["version"] == 3

    verified_one = service.verify_extent_on_disk(
        "tenant-a",
        writer_id,
        offset_bytes=0,
        length_bytes=4096,
        expected_sha256=sha256_hex(block_one),
    )
    assert verified_one == {
        "verified": True,
        "writer_id": writer_id,
        "offset_bytes": 0,
        "length_bytes": 4096,
        "sha256_hex": sha256_hex(block_one),
    }

    verified_two = service.verify_extent_on_disk(
        "tenant-a",
        writer_id,
        offset_bytes=4096,
        length_bytes=4096,
        expected_sha256=sha256_hex(block_two),
    )
    assert verified_two["verified"] is True

    extents = service.list_extents("tenant-a", writer_id)
    assert len(extents) == 2
    assert [e["offset_bytes"] for e in extents] == [0, 4096]

    ledger = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert ledger["bytes_transferred"] == 8192
    assert ledger["units_consumed"] == 3

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert len(events) == 3
    assert all(ev["type"] == EVENT_TYPE for ev in events)


def test_unaligned_automatic_buffered_fallback(
    service: DirectNvmeWriterService,
) -> None:
    _, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="partial.bin",
        prealloc_bytes=8192,
        sector_size_bytes=4096,
    )
    writer_id = created["writer_id"]

    payload = b"unaligned-payload-bytes-123"
    updated = service.write_extent(
        "tenant-a",
        "actor-1",
        writer_id,
        offset_bytes=13,
        payload_bytes=payload,
        expected_version=1,
    )
    assert updated["io_mode"] == "buffered_fallback"
    assert updated["extent"]["io_mode"] == "buffered_fallback"
    assert updated["extent"]["aligned_4k"] is False
    assert updated["status"] == "writing"

    verified = service.verify_extent_on_disk(
        "tenant-a",
        writer_id,
        offset_bytes=13,
        length_bytes=len(payload),
        expected_sha256=sha256_hex(payload),
    )
    assert verified["verified"] is True


def test_out_of_bounds_and_invalid_creation_rejected(
    service: DirectNvmeWriterService,
) -> None:
    with pytest.raises(DomainValidationError) as bad_name:
        service.create_writer(
            "tenant-a",
            "actor-1",
            target_filename="../escape.bin",
            prealloc_bytes=4096,
        )
    assert bad_name.value.code == "INVALID_FILENAME"

    with pytest.raises(DomainValidationError) as slash_name:
        service.create_writer(
            "tenant-a",
            "actor-1",
            target_filename="sub/file.bin",
            prealloc_bytes=4096,
        )
    assert slash_name.value.code == "INVALID_FILENAME"

    with pytest.raises(DomainValidationError) as bad_sector:
        service.create_writer(
            "tenant-a",
            "actor-1",
            target_filename="ok.bin",
            prealloc_bytes=4096,
            sector_size_bytes=1024,
        )
    assert bad_sector.value.code == "INVALID_SECTOR_SIZE"
    assert 1024 not in VALID_SECTOR_SIZES

    with pytest.raises(DomainValidationError) as bad_size:
        service.create_writer(
            "tenant-a",
            "actor-1",
            target_filename="ok.bin",
            prealloc_bytes=0,
        )
    assert bad_size.value.code == "INVALID_PREALLOC_BYTES"

    _, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="bounded.bin",
        prealloc_bytes=4096,
    )
    writer_id = created["writer_id"]

    with pytest.raises(DomainValidationError) as oob_end:
        service.write_extent(
            "tenant-a",
            "actor-1",
            writer_id,
            offset_bytes=4090,
            payload_bytes=b"0123456789",
            expected_version=1,
        )
    assert oob_end.value.code == "EXTENT_OUT_OF_BOUNDS"

    with pytest.raises(DomainValidationError) as oob_neg:
        service.write_extent(
            "tenant-a",
            "actor-1",
            writer_id,
            offset_bytes=-1,
            payload_bytes=b"abc",
            expected_version=1,
        )
    assert oob_neg.value.code == "EXTENT_OUT_OF_BOUNDS"

    with pytest.raises(DomainValidationError) as oob_empty:
        service.write_extent(
            "tenant-a",
            "actor-1",
            writer_id,
            offset_bytes=0,
            payload_bytes=b"",
            expected_version=1,
        )
    assert oob_empty.value.code == "EXTENT_OUT_OF_BOUNDS"


def test_digest_mismatch_rejected(service: DirectNvmeWriterService) -> None:
    _, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="verify.bin",
        prealloc_bytes=4096,
    )
    writer_id = created["writer_id"]
    payload = b"X" * 4096
    service.write_extent(
        "tenant-a",
        "actor-1",
        writer_id,
        offset_bytes=0,
        payload_bytes=payload,
        expected_version=1,
    )

    with pytest.raises(DomainValidationError) as mismatch:
        service.verify_extent_on_disk(
            "tenant-a",
            writer_id,
            offset_bytes=0,
            length_bytes=4096,
            expected_sha256="0" * 64,
        )
    assert mismatch.value.code == "DISK_DIGEST_MISMATCH"


def test_sparse_file_zero_scrub_and_unlink_on_delete(
    db: Batch4SqliteDatabase,
    service: DirectNvmeWriterService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="secret.bin",
        prealloc_bytes=4096,
    )
    writer_id = created["writer_id"]
    disk_path = service.get_file_path("tenant-a", writer_id)

    service.write_extent(
        "tenant-a",
        "actor-1",
        writer_id,
        offset_bytes=0,
        payload_bytes=b"S" * 4096,
        expected_version=1,
    )

    observed_pre_unlink: list[bytes] = []
    real_unlink = Path.unlink

    def spy_unlink(path_obj: Path, missing_ok: bool = False) -> None:
        if path_obj == disk_path:
            observed_pre_unlink.append(path_obj.read_bytes())
        real_unlink(path_obj, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", spy_unlink)

    result = service.delete_writer(
        "tenant-a",
        "actor-1",
        writer_id,
        expected_version=2,
    )
    assert result == {
        "deleted": True,
        "scrubbed": True,
        "writer_id": writer_id,
    }
    assert len(observed_pre_unlink) == 1
    assert observed_pre_unlink[0] == b"\x00" * 4096
    assert not disk_path.exists()

    with pytest.raises(ResourceNotFoundError):
        service.get_writer("tenant-a", writer_id)

    row = db.conn.execute(
        "SELECT deleted, scrubbed_on_delete FROM svd_b4_nvme_writers WHERE writer_id = ?",
        (writer_id,),
    ).fetchone()
    assert int(row["deleted"]) == 1
    assert int(row["scrubbed_on_delete"]) == 1

    extent_count = db.conn.execute(
        "SELECT COUNT(*) AS cnt FROM svd_b4_nvme_extents WHERE writer_id = ?",
        (writer_id,),
    ).fetchone()
    assert int(extent_count["cnt"]) == 0


def test_idempotency_replay_and_conflict(service: DirectNvmeWriterService) -> None:
    s1, body1 = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="idem.bin",
        prealloc_bytes=4096,
        idempotency_key="idem-key-1",
    )
    s2, body2 = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="idem.bin",
        prealloc_bytes=4096,
        idempotency_key="idem-key-1",
    )
    assert s1 == 201
    assert s2 == 201
    assert body1 == body2
    assert len(service.list_writers("tenant-a")) == 1

    with pytest.raises(DomainValidationError) as conflict:
        service.create_writer(
            "tenant-a",
            "actor-1",
            target_filename="idem.bin",
            prealloc_bytes=8192,
            idempotency_key="idem-key-1",
        )
    assert conflict.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflict_409(service: DirectNvmeWriterService) -> None:
    _, created = service.create_writer(
        "tenant-a",
        "actor-1",
        target_filename="lock.bin",
        prealloc_bytes=4096,
    )
    writer_id = created["writer_id"]

    with pytest.raises(OptimisticLockError) as write_lock:
        service.write_extent(
            "tenant-a",
            "actor-1",
            writer_id,
            offset_bytes=0,
            payload_bytes=b"Z" * 4096,
            expected_version=99,
        )
    assert write_lock.value.current_version == 1

    with pytest.raises(OptimisticLockError) as delete_lock:
        service.delete_writer(
            "tenant-a",
            "actor-1",
            writer_id,
            expected_version=99,
        )
    assert delete_lock.value.current_version == 1


def test_cross_tenant_isolation(service: DirectNvmeWriterService) -> None:
    _, created = service.create_writer(
        "tenant-a",
        "actor-a",
        target_filename="private.bin",
        prealloc_bytes=4096,
    )
    writer_id = created["writer_id"]

    assert service.list_writers("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_writer("tenant-b", writer_id)
    with pytest.raises(ResourceNotFoundError):
        service.get_file_path("tenant-b", writer_id)
    with pytest.raises(ResourceNotFoundError):
        service.write_extent(
            "tenant-b",
            "actor-b",
            writer_id,
            offset_bytes=0,
            payload_bytes=b"H" * 4096,
            expected_version=1,
        )
    with pytest.raises(ResourceNotFoundError):
        service.list_extents("tenant-b", writer_id)
    with pytest.raises(ResourceNotFoundError):
        service.delete_writer(
            "tenant-b",
            "actor-b",
            writer_id,
            expected_version=1,
        )


def test_rate_limit_429(db: Batch4SqliteDatabase) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=1.0,
        refill_per_second=0.1,
        clock=lambda: now[0],
    )
    svc = DirectNvmeWriterService(db, limiter=limiter)

    svc.create_writer(
        "tenant-rl",
        "actor-1",
        target_filename="first.bin",
        prealloc_bytes=4096,
    )
    with pytest.raises(RateLimitExceededError) as exc_info:
        svc.create_writer(
            "tenant-rl",
            "actor-1",
            target_filename="second.bin",
            prealloc_bytes=4096,
        )
    assert exc_info.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_info.value.retry_after_seconds >= 1
