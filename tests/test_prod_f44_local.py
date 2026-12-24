"""Actual held shard evidence and transactional regressions."""

from contextlib import closing
import hashlib
import pytest

from core.prod_batch1.f44_hf_sharder import HuggingFaceSharderService, FEATURE_ID
from core.prod_batch1.repositories import (
    Batch1SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def svc(tmp_path):
    with closing(Batch1SqliteDatabase(tmp_path / "db", signing_secret="s" * 32)) as db:
        yield HuggingFaceSharderService(db)


DATA = b"synthetic shard"


def create(svc, **kw):
    args = dict(
        repo_id="fixture/model",
        revision="a" * 40,
        shard_filename="fixture.bin",
        expected_sha256=hashlib.sha256(DATA).hexdigest(),
        idempotency_key="create",
    )
    actor = kw.pop("actor", "owner")
    return svc.create_shard_job("a", actor, **(args | kw))[1]


def verify(svc, doc, **kw):
    actor = kw.pop("actor", "owner")
    return svc.verify_and_complete_shard(
        "a", actor, doc["job_id"], **(dict(payload_bytes=DATA, expected_version=1) | kw)
    )


def test_rollback(svc, monkeypatch):
    def fail(**kw):
        raise RuntimeError("outbox")

    monkeypatch.setattr(svc._db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_shard_jobs("a") == []


def test_actor_replay_and_verify(svc):
    doc = create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor="other")
    with pytest.raises(ResourceNotFoundError):
        verify(svc, doc, actor="other")


def test_verify_held_not_network(svc):
    doc = create(svc)
    result = verify(svc, doc)
    assert result["status"] == "verified_held" and not result["release_authorized"]
    assert (
        svc._db.sum_usage_ledger(tenant_id="a", feature_id=FEATURE_ID)[
            "bytes_transferred"
        ]
        == 0
    )


def test_verify_rollback(svc, monkeypatch):
    doc = create(svc)

    def fail(**kw):
        raise RuntimeError("ledger")

    monkeypatch.setattr(svc._db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError):
        verify(svc, doc)
    assert svc.get_shard_job("a", doc["job_id"]) == doc


def test_terminal_reverify(svc):
    doc = create(svc)
    verify(svc, doc)
    with pytest.raises(DomainValidationError):
        verify(svc, doc, expected_version=2)


def test_delete_replay(svc):
    doc = create(svc)
    svc.delete_shard_job("a", "owner", doc["job_id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        create(svc)


def fixture(data=b"\x00\x00\x80\x3f"):
    import json

    header = json.dumps(
        {"tensor": {"dtype": "F32", "shape": [1], "data_offsets": [0, len(data)]}},
        separators=(",", ":"),
    ).encode()
    return len(header).to_bytes(8, "little") + header + data


def test_actual_local_safetensors(svc, tmp_path):
    raw = fixture()
    path = tmp_path / "fixture.safetensors"
    path.write_bytes(raw)
    doc = create(
        svc,
        shard_filename="fixture.safetensors",
        expected_sha256=hashlib.sha256(raw).hexdigest(),
    )
    checked = svc.verify_local_file(
        "a", "owner", doc["job_id"], path=path, expected_version=1
    )
    assert checked["verified_sha256"] == hashlib.sha256(raw).hexdigest()
    assert (
        checked["byte_count"] == len(raw) and checked["safetensors_structure_checked"]
    )
    assert checked["status"] == "verified_held" and not checked["release_authorized"]


def test_malformed_and_symlink(svc, tmp_path):
    raw = fixture(b"abc")
    path = tmp_path / "bad.safetensors"
    path.write_bytes(raw)
    doc = create(
        svc,
        shard_filename="bad.safetensors",
        expected_sha256=hashlib.sha256(raw).hexdigest(),
    )
    with pytest.raises(DomainValidationError):
        svc.verify_local_file(
            "a", "owner", doc["job_id"], path=path, expected_version=1
        )
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(DomainValidationError):
        svc.verify_local_file(
            "a", "owner", doc["job_id"], path=link, expected_version=1
        )
    assert svc.get_shard_job("a", doc["job_id"]) == doc


def test_legacy_held_is_unverified(svc):
    doc = create(svc)
    with svc._db.transaction() as conn:
        conn.execute("DELETE FROM svd_b1_f44_shard_evidence")
        conn.execute("UPDATE svd_b1_hf_shards SET status='verified'")
    assert svc.get_shard_job("a", doc["job_id"])["status"] == "legacy_unverified"
    with pytest.raises(ResourceNotFoundError):
        verify(svc, doc)
