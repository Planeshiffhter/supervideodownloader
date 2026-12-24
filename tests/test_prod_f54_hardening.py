import pytest
from core.prod_batch3.f54_tus_presign import TusPresignUploadService
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def db(tmp_path):
    db = Batch3SqliteDatabase(
        tmp_path / "fixture.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    yield db
    db.close()


def create(db, size=4):
    return TusPresignUploadService(db).create_upload(
        "a", "owner", object_key="fixture.bin", upload_length=size
    )[1]


def append(db, p, payload=b"test", version=1, offset=0, actor="owner"):
    return TusPresignUploadService(db).append_chunk(
        "a",
        actor,
        p["upload_id"],
        upload_offset=offset,
        chunk_bytes=payload,
        expected_version=version,
    )


def test_oversized_upload(db):
    with pytest.raises(DomainValidationError):
        create(db, 64 * 1024 * 1024 + 1)


def test_completion_is_held(db):
    p = create(db)
    result = append(db, p)
    assert result["status"] == "received_held"
    assert not result["release_authorized"]


def test_same_tenant_other_actor_denied(db):
    p = create(db)
    with pytest.raises(ResourceNotFoundError):
        append(db, p, actor="other")


def test_unconfigured_presign_is_disabled(db):
    p = create(db)
    with pytest.raises(DomainValidationError):
        TusPresignUploadService(db).generate_presigned_url("a", "owner", p["upload_id"])


def test_atomic_chunk_rollback(db, monkeypatch):
    p = create(db)

    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        append(db, p)
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b3_tus_chunks").fetchone()[0] == 0


def test_lost_ack_exact_replay(db):
    p = create(db, 8)
    first = append(db, p)
    second = append(db, p)
    assert second["replayed"] and second["upload_offset"] == first["upload_offset"]


def test_expected_digest_mismatch_and_corruption(db):
    import hashlib

    svc = TusPresignUploadService(db)
    p = svc.create_upload(
        "a",
        "owner",
        object_key="fixture.bin",
        upload_length=4,
        expected_sha256=hashlib.sha256(b"good").hexdigest(),
    )[1]
    result = append(db, p, b"test")
    assert result["status"] == "integrity_failed_held"
    assert not svc.verify_upload("a", "owner", p["upload_id"])[
        "expected_digest_matches"
    ]
    db.conn.execute("UPDATE svd_b3_f54_payloads SET payload=?", (b"oops",))
    db.conn.commit()
    with pytest.raises(DomainValidationError):
        svc.verify_upload("a", "owner", p["upload_id"])
    with pytest.raises(DomainValidationError):
        append(db, p, b"test")


def test_create_rollback_no_orphan_payload(db, monkeypatch):
    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(db)
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b3_tus_uploads").fetchone()[0] == 0


def test_replay_conflict_and_same_owner_read(db):
    p = create(db, 8)
    first = append(db, p)
    with pytest.raises(DomainValidationError):
        append(db, p, b"oops")
    assert (
        TusPresignUploadService(db).get_upload("a", p["upload_id"], actor_id="owner")[
            "upload_offset"
        ]
        == first["upload_offset"]
    )
    with pytest.raises(ResourceNotFoundError):
        TusPresignUploadService(db).get_upload("a", p["upload_id"], actor_id="other")


def test_concurrent_different_chunks_one_commit(db):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    p = create(db, 8)
    barrier = Barrier(2)

    def worker(payload):
        barrier.wait()
        try:
            append(db, p, payload)
            return "committed"
        except DomainValidationError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(worker, [b"test", b"diff"]))
    assert sorted(outcomes) == ["TUS_REPLAY_CONFLICT", "committed"]
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b3_tus_chunks").fetchone()[0] == 1


def test_owner_reserved_capacity(db):
    svc = TusPresignUploadService(db)
    for name in ("one", "two"):
        svc.create_upload("a", "owner", object_key=name, upload_length=64 * 1024 * 1024)
    with pytest.raises(DomainValidationError) as capacity:
        svc.create_upload("a", "owner", object_key="three", upload_length=1)
    assert capacity.value.code == "UPLOAD_CAPACITY"
    assert (
        svc.create_upload("a", "other", object_key="three", upload_length=1)[0] == 201
    )
