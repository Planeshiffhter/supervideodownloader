"""Pytest suite for R13-F59: AI Dataset Parquet/WebDataset Pull."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from core.prod_batch4.f59_dataset_pull import (
    ALLOWED_COMMERCIAL_LICENSES,
    BLOCKED_LICENSES,
    EVENT_TYPE,
    FEATURE_ID,
    AiDatasetPullService,
    build_tar_offset_index,
    plan_epoch_prefetch_order,
    validate_parquet_magic,
)
from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
)


def _make_tar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _make_parquet_bytes(body: bytes = b"\x00\x01\x02\x03parquet-row-group") -> bytes:
    return b"PAR1" + body + b"PAR1"


@pytest.fixture
def db(tmp_path: Path) -> Batch4SqliteDatabase:
    database = Batch4SqliteDatabase(
        tmp_path / "f59_test.sqlite3",
        signing_secret="test-signing-secret-f59",
    )
    yield database
    database.close()


def test_commercial_license_allowed_and_non_commercial_blocked(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    for spdx in sorted(ALLOWED_COMMERCIAL_LICENSES):
        status, record = svc.create_pull(
            "tenant-a",
            "actor-1",
            dataset_name=f"ds-{spdx}",
            dataset_format="parquet",
            license_spdx=spdx.upper(),
            total_shards=2,
        )
        assert status == 201
        assert record["license_spdx"] == spdx
        assert record["status"] == "ready"
        assert record["version"] == 1

    for blocked in sorted(BLOCKED_LICENSES):
        with pytest.raises(DomainValidationError) as exc_info:
            svc.create_pull(
                "tenant-a",
                "actor-1",
                dataset_name="blocked-ds",
                dataset_format="parquet",
                license_spdx=blocked,
                total_shards=2,
            )
        assert exc_info.value.code == "LICENSE_BLOCKED"

    with pytest.raises(DomainValidationError) as exc_unknown:
        svc.create_pull(
            "tenant-a",
            "actor-1",
            dataset_name="unknown-lic-ds",
            dataset_format="parquet",
            license_spdx="gpl-3.0-only",
            total_shards=2,
        )
    assert exc_unknown.value.code == "LICENSE_BLOCKED"


def test_parquet_shard_ingest_and_corrupt_rejection(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="open-web-parquet",
        dataset_format="parquet",
        license_spdx="apache-2.0",
        total_shards=2,
    )

    bad_payload = b"NOTPARQUET_PAYLOAD_DATA"
    assert not validate_parquet_magic(bad_payload)
    with pytest.raises(DomainValidationError) as exc_info:
        svc.ingest_shard(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            shard_index=0,
            payload_bytes=bad_payload,
            expected_version=1,
        )
    assert exc_info.value.code == "INVALID_PARQUET_SHARD"

    shard0_bytes = _make_parquet_bytes(b"row-group-0")
    assert validate_parquet_magic(shard0_bytes)
    res0 = svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=0,
        payload_bytes=shard0_bytes,
        expected_version=1,
    )
    assert res0["shards_indexed"] == 1
    assert res0["bytes_pulled"] == len(shard0_bytes)
    assert res0["status"] == "ingesting"
    assert res0["version"] == 2
    assert res0["shard"]["tar_index"] == {
        "parquet_magic": {"offset": 0, "size": len(shard0_bytes)}
    }

    shard1_bytes = _make_parquet_bytes(b"row-group-1-longer")
    res1 = svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=1,
        payload_bytes=shard1_bytes,
        expected_version=2,
    )
    assert res1["shards_indexed"] == 2
    assert res1["bytes_pulled"] == len(shard0_bytes) + len(shard1_bytes)
    assert res1["status"] == "completed"
    assert res1["version"] == 3

    shards = svc.list_shards("tenant-a", pull["pull_id"])
    assert [s["shard_index"] for s in shards] == [0, 1]

    usage = db.sum_usage_ledger(tenant_id="tenant-a", feature_id=FEATURE_ID)
    assert usage["bytes_transferred"] == len(shard0_bytes) + len(shard1_bytes)
    assert usage["units_consumed"] == 3

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert len(events) == 3
    assert all(ev["type"] == EVENT_TYPE for ev in events)


def test_webdataset_tar_ingest_builds_exact_member_offset_index(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="laion-cc0-wds",
        dataset_format="webdataset_tar",
        license_spdx="cc0-1.0",
        total_shards=1,
    )

    sample_img = b"\x89PNG\r\n\x1a\nfakepngbytes"
    sample_txt = b"a photo of a mountain lake at sunrise"
    tar_bytes = _make_tar_bytes(
        {
            "00001.png": sample_img,
            "00001.txt": sample_txt,
        }
    )

    res = svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=0,
        payload_bytes=tar_bytes,
        expected_version=1,
    )
    assert res["status"] == "completed"
    tar_index = res["shard"]["tar_index"]
    assert set(tar_index.keys()) == {"00001.png", "00001.txt"}

    img_meta = tar_index["00001.png"]
    txt_meta = tar_index["00001.txt"]
    assert img_meta["size"] == len(sample_img)
    assert txt_meta["size"] == len(sample_txt)
    assert (
        tar_bytes[img_meta["offset"] : img_meta["offset"] + img_meta["size"]]
        == sample_img
    )
    assert (
        tar_bytes[txt_meta["offset"] : txt_meta["offset"] + txt_meta["size"]]
        == sample_txt
    )

    fallback = build_tar_offset_index(b"not-a-tar-stream")
    assert fallback == {"raw_shard": {"offset": 0, "size": len(b"not-a-tar-stream")}}


def test_deterministic_r38_epoch_prefetcher_across_epochs(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="c4-mit",
        dataset_format="parquet",
        license_spdx="mit",
        total_shards=12,
    )

    plan_e0_a = svc.plan_epoch_prefetch("tenant-a", pull["pull_id"], epoch=0, seed=7)
    plan_e0_b = svc.plan_epoch_prefetch("tenant-a", pull["pull_id"], epoch=0, seed=7)
    plan_e1 = svc.plan_epoch_prefetch("tenant-a", pull["pull_id"], epoch=1, seed=7)

    assert plan_e0_a["shard_order"] == plan_e0_b["shard_order"]
    assert sorted(plan_e0_a["shard_order"]) == list(range(12))
    assert sorted(plan_e1["shard_order"]) == list(range(12))
    assert plan_e0_a["shard_order"] != plan_e1["shard_order"]
    assert plan_e0_a["shard_order"] == plan_epoch_prefetch_order(
        total_shards=12, epoch=0, seed=7
    )

    with pytest.raises(DomainValidationError):
        svc.plan_epoch_prefetch("tenant-a", pull["pull_id"], epoch=-1, seed=7)


def test_duplicate_shard_and_invalid_bounds_rejected(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="dup-test",
        dataset_format="parquet",
        license_spdx="bsd-3-clause",
        total_shards=2,
    )
    payload = _make_parquet_bytes(b"valid-shard")
    svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=0,
        payload_bytes=payload,
        expected_version=1,
    )

    with pytest.raises(DomainValidationError) as exc_dup:
        svc.ingest_shard(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            shard_index=0,
            payload_bytes=payload,
            expected_version=2,
        )
    assert exc_dup.value.code == "DUPLICATE_SHARD"

    with pytest.raises(DomainValidationError):
        svc.ingest_shard(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            shard_index=2,
            payload_bytes=payload,
            expected_version=2,
        )

    with pytest.raises(DomainValidationError):
        svc.ingest_shard(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            shard_index=1,
            payload_bytes=b"",
            expected_version=2,
        )


def test_idempotency_replay_and_conflict(db: Batch4SqliteDatabase) -> None:
    svc = AiDatasetPullService(db)
    status1, rec1 = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="idem-ds",
        dataset_format="parquet",
        license_spdx="cc-by-4.0",
        total_shards=4,
        idempotency_key="idem-key-1",
    )
    status2, rec2 = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="idem-ds",
        dataset_format="parquet",
        license_spdx="cc-by-4.0",
        total_shards=4,
        idempotency_key="idem-key-1",
    )
    assert status1 == 201
    assert status2 == 201
    assert rec1["pull_id"] == rec2["pull_id"]
    assert len(svc.list_pulls("tenant-a")) == 1

    with pytest.raises(DomainValidationError) as exc_conflict:
        svc.create_pull(
            "tenant-a",
            "actor-1",
            dataset_name="idem-ds-different",
            dataset_format="parquet",
            license_spdx="cc-by-4.0",
            total_shards=4,
            idempotency_key="idem-key-1",
        )
    assert exc_conflict.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflict_on_ingest_and_delete(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="lock-ds",
        dataset_format="parquet",
        license_spdx="mit",
        total_shards=2,
    )
    svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=0,
        payload_bytes=_make_parquet_bytes(b"s0"),
        expected_version=1,
    )

    with pytest.raises(OptimisticLockError) as exc_ingest:
        svc.ingest_shard(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            shard_index=1,
            payload_bytes=_make_parquet_bytes(b"s1"),
            expected_version=1,
        )
    assert exc_ingest.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_del:
        svc.delete_pull(
            "tenant-a",
            "actor-1",
            pull["pull_id"],
            expected_version=1,
        )
    assert exc_del.value.current_version == 2


def test_cross_tenant_isolation(db: Batch4SqliteDatabase) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="private-ds",
        dataset_format="webdataset_tar",
        license_spdx="apache-2.0",
        total_shards=2,
    )
    assert svc.list_pulls("tenant-b") == []

    with pytest.raises(ResourceNotFoundError):
        svc.get_pull("tenant-b", pull["pull_id"])

    with pytest.raises(ResourceNotFoundError):
        svc.list_shards("tenant-b", pull["pull_id"])

    with pytest.raises(ResourceNotFoundError):
        svc.plan_epoch_prefetch("tenant-b", pull["pull_id"], epoch=0)

    with pytest.raises(ResourceNotFoundError):
        svc.delete_pull("tenant-b", "actor-2", pull["pull_id"], expected_version=1)


def test_cascading_delete_removes_child_shards_and_soft_deletes_pull(
    db: Batch4SqliteDatabase,
) -> None:
    svc = AiDatasetPullService(db)
    _, pull = svc.create_pull(
        "tenant-a",
        "actor-1",
        dataset_name="cascade-ds",
        dataset_format="webdataset_tar",
        license_spdx="apache-2.0",
        total_shards=2,
    )
    tar_bytes = _make_tar_bytes({"sample.txt": b"hello"})
    svc.ingest_shard(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        shard_index=0,
        payload_bytes=tar_bytes,
        expected_version=1,
    )

    deleted = svc.delete_pull(
        "tenant-a",
        "actor-1",
        pull["pull_id"],
        expected_version=2,
    )
    assert deleted == {"deleted": True, "pull_id": pull["pull_id"]}

    with pytest.raises(ResourceNotFoundError):
        svc.get_pull("tenant-a", pull["pull_id"])

    remaining_shards = db.conn.execute(
        "SELECT COUNT(*) AS cnt FROM svd_b4_dataset_shards WHERE pull_id = ?",
        (pull["pull_id"],),
    ).fetchone()
    assert int(remaining_shards["cnt"]) == 0

    events = db.list_cloudevents(tenant_id="tenant-a")
    assert any(ev["data"].get("action") == "deleted" for ev in events)


def test_rate_limit_exceeded(db: Batch4SqliteDatabase) -> None:
    now = 1000.0
    limiter = TenantTokenBucketLimiter(
        capacity=1.0,
        refill_per_second=0.1,
        clock=lambda: now,
    )
    svc = AiDatasetPullService(db, limiter=limiter)
    svc.create_pull(
        "tenant-rl",
        "actor-1",
        dataset_name="first-ok",
        dataset_format="parquet",
        license_spdx="mit",
        total_shards=1,
    )
    with pytest.raises(RateLimitExceededError) as exc_rl:
        svc.create_pull(
            "tenant-rl",
            "actor-1",
            dataset_name="second-throttled",
            dataset_format="parquet",
            license_spdx="mit",
            total_shards=1,
        )
    assert exc_rl.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_rl.value.retry_after_seconds >= 1
