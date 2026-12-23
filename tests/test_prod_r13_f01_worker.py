"""Verify durable queue claims and completion using a controlled transport fixture."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing

import pytest

from core.prod_batch9 import f01_worker
from core.prod_batch9.f01_https_transport import TransportError
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

BYTES = b"approved fixture"
URL = "https://example.com/approved"


@pytest.fixture
def work(tmp_path):
    database = Batch9SqliteDatabase(
        tmp_path / "work.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    service = MultiStreamQuicAcceleratorService(database)
    _, job = service.create_transfer(
        tenant_id="owner",
        actor_id="operator",
        target_url=URL,
        total_bytes=len(BYTES),
    )
    return service, dict(
        tenant_id="owner",
        transfer_id=job["id"],
        approved_url=URL,
        approved_origin="https://example.com",
        expected_sha256=hashlib.sha256(BYTES).hexdigest(),
        output_dir=tmp_path,
    )


def test_worker_claims_once_and_keeps_verified_receipt(work, monkeypatch):
    service, arguments = work
    calls = []

    def transfer(url, destination, **options):
        calls.append(url)
        assert url == URL
        assert options["expected_bytes"] == len(BYTES)
        assert options["expected_sha256"] == arguments["expected_sha256"]
        destination.write_bytes(BYTES)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    with pytest.raises(ResourceNotFoundError):
        f01_worker.run_one(service, **(arguments | {"tenant_id": "different"}))
    with pytest.raises(DomainValidationError, match="approved URL"):
        f01_worker.run_one(service, **(arguments | {"approved_url": URL + "-other"}))

    result = f01_worker.run_one(service, **arguments)
    assert result["status"] == "completed"
    assert result["protocol"] == "HTTP/2"
    artifact = arguments["output_dir"] / result["artifact"]
    assert artifact.read_bytes() == BYTES

    # Reopen the DB manager to verify the stored version and digest, not a cache.
    reopened = MultiStreamQuicAcceleratorService(
        Batch9SqliteDatabase(
            service.db.db_path, signing_secret="s" * 32, encryption_key="e" * 32
        )
    )
    job = reopened.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert job["status"] == "completed"
    assert job["protocol"] == "http2_tls_fallback"
    assert job["payload"]["artifact_sha256"] == result["sha256"]
    with pytest.raises(FileExistsError):
        f01_worker.run_one(reopened, **arguments)
    assert calls == [URL]


def test_worker_does_not_complete_failed_transport(work, monkeypatch):
    service, arguments = work

    def fail(*args, **kwargs):
        raise TransportError("test transport failure")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", fail)
    with pytest.raises(TransportError):
        f01_worker.run_one(service, **arguments)
    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert job["status"] == "degraded"
    assert "artifact_sha256" not in job["payload"]
    assert not list(arguments["output_dir"].glob("*.bin"))


def test_failed_outbox_write_rolls_back_job_claim(work, monkeypatch):
    service, arguments = work
    with closing(service.db.connect()) as db:
        before = db.execute("SELECT count(*) FROM svd_b9_usage_ledger").fetchone()[0]
        db.execute("""
            CREATE TRIGGER fail_test_transition BEFORE INSERT ON svd_b9_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'test transition outbox failure'); END
        """)
        db.commit()

    def fail_if_called(*args, **kwargs):
        pytest.fail("worker fetched bytes without committing its claim")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", fail_if_called)
    with pytest.raises(sqlite3.IntegrityError, match="transition outbox failure"):
        f01_worker.run_one(service, **arguments)
    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert (job["status"], job["version"]) == ("queued", 1)
    with closing(service.db.connect()) as db:
        assert (
            db.execute("SELECT count(*) FROM svd_b9_usage_ledger").fetchone()[0]
            == before
        )


def test_worker_recovers_publication_without_fetching_again(work, monkeypatch):
    service, arguments = work
    calls = []

    def transfer(url, destination, **options):
        calls.append(url)
        destination.write_bytes(BYTES)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    with closing(service.db.connect()) as db:
        db.execute("""
            CREATE TRIGGER stop_completion BEFORE UPDATE
            ON supervideodownloader_core_f01_state_f01
            WHEN NEW.status = 'completed'
            BEGIN SELECT RAISE(ABORT, 'test stop before completion'); END
        """)
        db.commit()
    with pytest.raises(sqlite3.IntegrityError, match="test stop before completion"):
        f01_worker.run_one(service, **arguments)

    transfer_id = arguments["transfer_id"]
    folder = arguments["output_dir"]
    artifact = folder / (transfer_id + ".bin")
    staged = folder / ("." + transfer_id + ".pending")
    assert artifact.samefile(staged)
    job = service.get_transfer(tenant_id="owner", transfer_id=transfer_id)
    assert (job["status"], job["payload"]["artifact_sha256"]) == (
        "verified",
        arguments["expected_sha256"],
    )
    with closing(service.db.connect()) as db:
        db.execute("DROP TRIGGER stop_completion")
        db.commit()
    reopened = MultiStreamQuicAcceleratorService(
        Batch9SqliteDatabase(
            service.db.db_path, signing_secret="s" * 32, encryption_key="e" * 32
        )
    )

    # A different, pre-existing file must not be treated as our publication.
    artifact.unlink()
    artifact.write_bytes(BYTES)
    with pytest.raises(FileExistsError, match="unrelated artifact"):
        f01_worker.run_one(reopened, **arguments, resume_publication=True)
    assert artifact.read_bytes() == BYTES
    artifact.unlink()

    staged.write_bytes(b"x" * len(BYTES))
    with pytest.raises(TransportError, match="verified job digest"):
        f01_worker.run_one(reopened, **arguments, resume_publication=True)
    assert not artifact.exists()
    staged.write_bytes(BYTES)

    result = f01_worker.run_one(reopened, **arguments, resume_publication=True)
    assert result["status"] == "completed"
    assert artifact.read_bytes() == BYTES
    assert not staged.exists()
    assert f01_worker.run_one(reopened, **arguments, resume_publication=True) == result
    assert calls == [URL]


def test_new_attempt_does_not_inherit_previous_fallback(work, monkeypatch):
    service, arguments = work
    version = 1
    for status in ("fallback_h2", "degraded", "queued"):
        job = service.transition_transfer(
            tenant_id="owner",
            actor_id="operator",
            transfer_id=arguments["transfer_id"],
            expected_version=version,
            target_status=status,
        )
        version = job["version"]

    def transfer(url, destination, **options):
        destination.write_bytes(BYTES)
        return "HTTP/3"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    assert f01_worker.run_one(service, **arguments)["protocol"] == "HTTP/3"
    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert job["degraded_fallback_used"] is False


def test_operator_retry_claims_only_degraded_job(work, monkeypatch):
    service, arguments = work
    calls = []

    def transfer(url, destination, **options):
        calls.append(url)
        if len(calls) == 1:
            raise TransportError("origin unavailable")
        job = service.get_transfer(
            tenant_id="owner", transfer_id=arguments["transfer_id"]
        )
        assert job["status"] == "negotiating_h3"
        with pytest.raises(DomainValidationError, match="Only a degraded"):
            f01_worker.run_one(service, **arguments, retry_degraded=True)
        destination.write_bytes(BYTES)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    with pytest.raises(DomainValidationError, match="Only a degraded"):
        f01_worker.run_one(service, **arguments, retry_degraded=True)
    with pytest.raises(TransportError, match="origin unavailable"):
        f01_worker.run_one(service, **arguments)
    with pytest.raises(DomainValidationError, match="not queued"):
        f01_worker.run_one(service, **arguments)
    pending = arguments["output_dir"] / ("." + arguments["transfer_id"] + ".pending")
    pending.write_bytes(b"unexpected staging bytes")
    with pytest.raises(FileExistsError):
        f01_worker.run_one(service, **arguments, retry_degraded=True)
    assert pending.read_bytes() == b"unexpected staging bytes"
    pending.unlink()

    result = f01_worker.run_one(service, **arguments, retry_degraded=True)
    assert result["status"] == "completed"
    assert (arguments["output_dir"] / result["artifact"]).read_bytes() == BYTES
    assert calls == [URL, URL]


def test_cancelled_job_never_reaches_the_transport(work, monkeypatch):
    service, arguments = work

    def unexpected(*args, **kwargs):
        pytest.fail("a cancelled job must never call the transport")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", unexpected)
    service.transition_transfer(
        tenant_id="owner",
        actor_id="operator",
        transfer_id=arguments["transfer_id"],
        expected_version=1,
        target_status="cancelled",
    )
    with pytest.raises(DomainValidationError, match="not queued"):
        f01_worker.run_one(service, **arguments)
    with pytest.raises(DomainValidationError, match="Only a degraded"):
        f01_worker.run_one(service, **arguments, retry_degraded=True)

    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert (job["status"], job["version"]) == ("cancelled", 2)
    assert not list(arguments["output_dir"].glob("*.bin"))


def test_staging_flush_failure_never_marks_job_verified(work, monkeypatch):
    service, arguments = work

    def transfer(url, destination, **options):
        destination.write_bytes(BYTES)
        return "HTTP/2"

    def fail_file_flush(path):
        assert path.read_bytes() == BYTES
        raise OSError("staging flush failed")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    monkeypatch.setattr(f01_worker, "_sync_file", fail_file_flush)
    with pytest.raises(OSError, match="staging flush failed"):
        f01_worker.run_one(service, **arguments)
    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert job["status"] == "negotiating_h3"
    assert "artifact_sha256" not in job["payload"]
    assert not list(arguments["output_dir"].glob("*.bin"))
    with pytest.raises(DomainValidationError, match="no matching verified"):
        f01_worker.run_one(service, **arguments, resume_publication=True)


def test_publication_flush_failure_preserves_verification_for_retry(work, monkeypatch):
    service, arguments = work
    sync = f01_worker._sync_directory
    downloads = 0
    writes = []
    directory = arguments["output_dir"]
    transfer_id = arguments["transfer_id"]
    published = directory / (transfer_id + ".bin")
    staged = directory / ("." + transfer_id + ".pending")

    def transfer(url, destination, **options):
        nonlocal downloads
        downloads += 1
        destination.write_bytes(BYTES)
        return "HTTP/2"

    def fail_second_directory_flush(path):
        job = service.get_transfer(tenant_id="owner", transfer_id=transfer_id)
        writes.append(job["status"])
        assert path == directory
        if job["status"] == "verified":
            assert staged.samefile(published)
            raise OSError("publication flush failed")
        assert staged.read_bytes() == BYTES
        assert not published.exists()
        sync(path)

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    monkeypatch.setattr(f01_worker, "_sync_directory", fail_second_directory_flush)
    with pytest.raises(OSError, match="publication flush failed"):
        f01_worker.run_one(service, **arguments)
    assert writes == ["negotiating_h3", "verified"]
    assert staged.samefile(published)
    pending_receipt = service.get_transfer(tenant_id="owner", transfer_id=transfer_id)
    assert pending_receipt["status"] == "verified"

    monkeypatch.setattr(f01_worker, "_sync_directory", sync)
    receipt = f01_worker.run_one(service, **arguments, resume_publication=True)
    assert (
        receipt["status"] == "completed"
        and receipt["sha256"] == arguments["expected_sha256"]
    )
    assert published.read_bytes() == BYTES and not staged.exists()
    assert downloads == 1


def test_worker_rejects_non_directory_before_claiming(work, monkeypatch):
    service, arguments = work
    output = arguments["output_dir"] / "not-a-directory"
    output.write_bytes(b"unrelated file")

    def no_network(*args, **kwargs):
        pytest.fail("worker contacted the network before validating output")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", no_network)
    with pytest.raises(DomainValidationError, match="real directory"):
        f01_worker.run_one(service, **(arguments | {"output_dir": output}))
    job = service.get_transfer(tenant_id="owner", transfer_id=arguments["transfer_id"])
    assert (job["status"], job["version"]) == ("queued", 1)
    assert output.read_bytes() == b"unrelated file"


def test_worker_checks_output_access_before_claiming(work, monkeypatch):
    service, arguments = work
    output = arguments["output_dir"] / "output"
    output.mkdir(mode=0o700)
    calls = []

    def transfer(url, destination, **options):
        calls.append(url)
        destination.write_bytes(BYTES)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    if os.name == "posix":
        output.chmod(0o755)
        with pytest.raises(DomainValidationError, match="deny group and other access"):
            f01_worker.run_one(service, **(arguments | {"output_dir": output}))
        alias = output.parent / "alias"
        alias.symlink_to(output, target_is_directory=True)
        with pytest.raises(DomainValidationError, match="not a symlink"):
            f01_worker.run_one(service, **(arguments | {"output_dir": alias}))
        assert not calls
        job = service.get_transfer(
            tenant_id="owner", transfer_id=arguments["transfer_id"]
        )
        assert (job["status"], job["version"]) == ("queued", 1)
        output.chmod(0o700)
    receipt = f01_worker.run_one(service, **(arguments | {"output_dir": output}))
    assert (output / receipt["artifact"]).read_bytes() == BYTES
    assert calls == [URL]


def test_worker_does_not_claim_an_older_oversized_job(work, monkeypatch):
    service, args = work
    limit = f01_worker.MAX_TRANSFER_BYTES
    _, job = service.create_transfer(
        tenant_id="owner", actor_id="operator", target_url=URL, total_bytes=limit + 1
    )

    def unexpected(*args, **kwargs):
        pytest.fail("the worker contacted transport for an oversized job")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", unexpected)
    with pytest.raises(DomainValidationError, match=f"between 1 and {limit}"):
        f01_worker.run_one(service, **(args | {"transfer_id": job["id"]}))
    pending = service.get_transfer(tenant_id="owner", transfer_id=job["id"])
    assert (pending["status"], pending["version"]) == ("queued", 1)


def test_wrong_operator_origin_does_not_claim_queued_job(work, monkeypatch):
    service, args = work

    def unexpected(*args, **kwargs):
        pytest.fail("worker reached the network with a mismatched approval")

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", unexpected)
    with pytest.raises(TransportError, match="approved HTTPS origin"):
        f01_worker.run_one(
            service, **(args | {"approved_origin": "https://other.example"})
        )
    pending = service.get_transfer(tenant_id="owner", transfer_id=args["transfer_id"])
    assert (pending["status"], pending["version"]) == ("queued", 1)


def test_completed_private_artifact_identity_cannot_be_deleted(work, monkeypatch):
    service, args = work

    def transfer(url, destination, **options):
        destination.write_bytes(BYTES)
        destination.chmod(0o600)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    receipt = f01_worker.run_one(service, **args)
    assert receipt["release_status"] == "held"
    job = service.get_transfer(tenant_id="owner", transfer_id=args["transfer_id"])
    identity = service.verified_artifact_identity(
        tenant_id="owner", transfer_id=job["id"], expected_version=job["version"]
    )
    assert identity["size_bytes"] == len(BYTES)
    assert identity["sha256"] == args["expected_sha256"]
    with pytest.raises(DomainValidationError, match="retention workflow"):
        service.delete_transfer(
            tenant_id="owner", actor_id="operator", transfer_id=job["id"]
        )
    assert (
        service.verified_artifact_identity(
            tenant_id="owner", transfer_id=job["id"], expected_version=job["version"]
        )
        == identity
    )


def test_held_file_open_rejects_links_and_nonprivate_artifact(tmp_path):
    from core.prod_batch9.f01_scan import open_held_file

    path = tmp_path / "output"
    path.mkdir(mode=0o700)
    file = path / "artifact.bin"
    file.write_bytes(BYTES)
    file.chmod(0o600)
    with open_held_file(path, file.name, len(BYTES)) as stream:
        assert stream.read() == BYTES
    file.chmod(0o644)
    with pytest.raises(DomainValidationError, match="private regular file"):
        with open_held_file(path, file.name, len(BYTES)):
            pytest.fail("nonprivate artifact opened")
    file.chmod(0o600)
    alias = path / "alias.bin"
    os.link(file, alias)
    with pytest.raises(DomainValidationError, match="private regular file"):
        with open_held_file(path, file.name, len(BYTES)):
            pytest.fail("hard-linked artifact opened")
    alias.unlink()
    alias.symlink_to(file)
    with pytest.raises(OSError):
        with open_held_file(path, alias.name, len(BYTES)):
            pytest.fail("symlink opened")


def test_incomplete_and_unverified_transfer_cannot_supply_artifact_identity(work):
    service, args = work
    with pytest.raises(DomainValidationError, match="completed artifact receipt"):
        service.verified_artifact_identity(
            tenant_id="owner", transfer_id=args["transfer_id"], expected_version=1
        )
    version = 1
    for status in ("fallback_h2", "verified", "completed"):
        job = service.transition_transfer(
            tenant_id="owner",
            actor_id="fixture",
            transfer_id=args["transfer_id"],
            expected_version=version,
            target_status=status,
        )
        version = job["version"]
    with pytest.raises(DomainValidationError, match="completed artifact receipt"):
        service.verified_artifact_identity(
            tenant_id="owner", transfer_id=args["transfer_id"], expected_version=version
        )


def test_verified_bytes_commit_once_and_resume_after_failure(work, monkeypatch):
    service, args = work
    downloads = []

    def transfer(url, destination, **options):
        downloads.append(url)
        destination.write_bytes(BYTES)
        destination.chmod(0o600)
        return "HTTP/2"

    monkeypatch.setattr(f01_worker, "fetch_verified_asset", transfer)
    sql = """SELECT units, unit_kind, cost_usd FROM svd_b9_usage_ledger
             WHERE feature_id='R13-F01' AND operation='verified_held_artifact'
             AND tenant_id='owner'"""
    with closing(service.db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER reject_receipt_meter BEFORE INSERT ON svd_b9_usage_ledger
            WHEN NEW.operation='verified_held_artifact'
            BEGIN SELECT RAISE(ABORT, 'fixture receipt metering failure'); END""")
    with pytest.raises(
        sqlite3.IntegrityError, match="fixture receipt metering failure"
    ):
        f01_worker.run_one(service, **args)
    assert (
        service.get_transfer(tenant_id="owner", transfer_id=args["transfer_id"])[
            "status"
        ]
        == "verified"
    )
    with closing(service.db.connect()) as conn, conn:
        assert conn.execute(sql).fetchall() == []
        conn.execute("DROP TRIGGER reject_receipt_meter")
    first = f01_worker.run_one(service, **args, resume_publication=True)
    assert first["release_status"] == "held"
    assert f01_worker.run_one(service, **args, resume_publication=True) == first
    with closing(service.db.connect()) as conn:
        assert [tuple(row) for row in conn.execute(sql)] == [
            (float(len(BYTES)), "bytes", 0.0)
        ]
        events = [
            json.loads(row[0])
            for row in conn.execute(
                "SELECT data_json FROM svd_b9_cloudevents_outbox WHERE tenant_id='owner'"
            )
        ]
        verified = [
            event for event in events if event.get("action") == "artifact_verified_held"
        ]
        assert len(verified) == 1
        assert verified[0]["status"] == "completed"
        assert verified[0]["release_status"] == "held"
    assert downloads == [URL]


def test_simulated_and_legacy_completions_never_invent_byte_metering(work):
    service, args = work
    version = 1
    for status in ("fallback_h2", "verified", "completed"):
        job = service.transition_transfer(
            tenant_id="owner",
            actor_id="fixture",
            transfer_id=args["transfer_id"],
            expected_version=version,
            target_status=status,
        )
        version = job["version"]
    with closing(service.db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b9_usage_ledger WHERE operation='verified_held_artifact'"
            ).fetchone()[0]
            == 0
        )

        assert (
            conn.execute(
                """SELECT count(*) FROM svd_b9_cloudevents_outbox
               WHERE json_extract(data_json,'$.action')='artifact_verified_held'"""
            ).fetchone()[0]
            == 0
        )
