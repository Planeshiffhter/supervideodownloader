"""Local operator worker tests. All sources and files are controlled fixtures."""

from __future__ import annotations

import json
import os

import pytest

from core.prod_batch9 import f02_resumable_blake3 as feature
from core.prod_batch9.f02_worker import main, run_one
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    blake2b_256_hex,
)

URL = "https://models.example.com/dataset.bin"
ETAG = '"fixture"'
DATA = b"abcdefghij"


@pytest.fixture
def job(tmp_path, monkeypatch):
    db = tmp_path / "operator.db"
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    service = feature.ResumableBlake3FetcherService(
        Batch9SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
    )
    _, record = service.create_fetch(
        tenant_id="tenant",
        actor_id="queue-operator",
        source_url=URL,
        dataset_name="fixture",
        total_bytes=len(DATA),
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(DATA),
    )
    output = tmp_path / "private"
    output.mkdir(mode=0o700)
    output.chmod(0o700)
    calls = []

    class Reader:
        def __init__(self, approved_url, *, total_bytes, etag):
            assert approved_url == URL and total_bytes == len(DATA) and etag == ETAG

        def __call__(self, url, offset, length):
            assert url == URL
            calls.append((offset, length))
            return DATA[offset : offset + length]

    monkeypatch.setattr(feature, "ApprovedHttpsRangeReader", Reader)
    return service, record, db, output, calls


def _args(record, output):
    return dict(
        tenant_id="tenant",
        fetch_id=record["id"],
        expected_version=record["version"],
        approved_url=URL,
        etag=ETAG,
        output_dir=output,
    )


def test_operator_worker_reopens_private_partial_and_finishes(job, capsys):
    svc, record, db, output, calls = job
    args = [
        "--database",
        str(db),
        "--tenant",
        "tenant",
        "--fetch",
        record["id"],
        "--approved-url",
        URL,
        "--etag",
        ETAG,
        "--output-dir",
        str(output),
        "--expected-version",
        str(record["version"]),
    ]
    if os.name != "posix":
        assert main(args) == 1
        assert not calls and not list(output.iterdir())
        return

    assert main(args + ["--max-chunks", "1"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["bytes_verified"]) == ("streaming", 4)
    partial = output / (record["id"] + ".part")
    assert partial.read_bytes() == DATA[:4]
    assert partial.stat().st_mode & 0o077 == 0

    args[-1] = str(result["version"])
    assert main(args) == 0
    final = json.loads(capsys.readouterr().out)
    assert (final["status"], final["bytes_verified"]) == ("completed", len(DATA))
    assert partial.read_bytes() == DATA
    assert calls == [(0, 4), (4, 4), (8, 2)]
    assert list(output.iterdir()) == [partial]
    assert "private_artifact" not in final or final["private_artifact"] == partial.name


def test_worker_rejects_unapproved_job_before_storage_or_transport(job):
    svc, record, _, output, calls = job
    args = _args(record, output)
    with pytest.raises(ResourceNotFoundError):
        run_one(svc, **(args | {"tenant_id": "another-tenant"}))
    with pytest.raises(DomainValidationError):
        run_one(svc, **(args | {"approved_url": "https://models.example.com/other"}))
    assert not calls and not list(output.iterdir())


def test_worker_rejects_symlink_and_concurrent_file_owner(job, tmp_path):
    svc, record, _, output, calls = job
    if os.name != "posix":
        with pytest.raises(OSError):
            run_one(svc, **_args(record, output))
        assert not calls
        return
    import fcntl

    args = _args(record, output)
    partial = output / (record["id"] + ".part")
    other = tmp_path / "unrelated"
    other.write_bytes(b"do not modify")
    partial.symlink_to(other)
    with pytest.raises(OSError):
        run_one(svc, **args)
    assert other.read_bytes() == b"do not modify"
    partial.unlink()
    with partial.open("w+b") as owner:
        partial.chmod(0o600)
        fcntl.flock(owner.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(OSError):
            run_one(svc, **args)
        assert not calls and partial.read_bytes() == b""
    assert (
        svc.get_fetch(tenant_id="tenant", fetch_id=record["id"])["version"]
        == record["version"]
    )


def test_worker_requires_validated_secrets(job, monkeypatch, capsys):
    _, record, db, output, calls = job
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    assert (
        main(
            [
                "--database",
                str(db),
                "--tenant",
                "tenant",
                "--fetch",
                record["id"],
                "--approved-url",
                URL,
                "--etag",
                ETAG,
                "--output-dir",
                str(output),
                "--expected-version",
                str(record["version"]),
            ]
        )
        == 1
    )
    assert not capsys.readouterr().out
    assert not calls and not list(output.iterdir())
