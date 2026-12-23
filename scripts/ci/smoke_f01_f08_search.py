"""Compose F01 private worker receipts, actual F08 scanning and F14 visibility."""

import hashlib
import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from blake3 import blake3

from core.prod_batch9 import f01_worker
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch10.f08_malware_quarantine import MalwareQuarantineScannerService
from core.prod_batch10.repositories import Batch10SqliteDatabase
from core.prod_batch11.f14_r24_hybrid_search import HybridSearchAdapterService
from core.prod_batch11.repositories import Batch11SqliteDatabase, DomainValidationError
from core.prod_platform.migrations import apply_all_migrations


def main():
    with TemporaryDirectory(prefix="svd-f01-f08-") as fixture:
        path = Path(fixture)
        db = path / "queue.db"
        private = path / "private"
        private.mkdir(mode=0o700)
        apply_all_migrations(db)
        secrets = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
        env = dict(
            os.environ,
            SVD_SIGNING_SECRET=secrets["signing_secret"],
            SVD_ENCRYPTION_KEY=secrets["encryption_key"],
        )
        f01 = MultiStreamQuicAcceleratorService(Batch9SqliteDatabase(db, **secrets))
        f08 = MalwareQuarantineScannerService(Batch10SqliteDatabase(db, **secrets))
        b11 = Batch11SqliteDatabase(db)
        f14 = HybridSearchAdapterService(b11, signing_secret=secrets["signing_secret"])
        data = b"authorized controlled transport fixture"
        digest = hashlib.sha256(data).hexdigest()
        checkpoint = f14.create_checkpoint("owner", "operator", index_name="workspace")
        fields = dict(
            external_doc_id=digest.upper(),
            title="fixture",
            body_text="fixture",
            embedding=[1, 0, 0, 0],
            idempotency_key="legacy",
        )
        f14.index_document("owner", "operator", checkpoint["id"], **fields)
        _, job = f01.create_transfer(
            tenant_id="owner",
            actor_id="operator",
            target_url="https://example.com/fixture",
            total_bytes=len(data),
        )

        def controlled_transport(url, destination, **options):
            assert url == "https://example.com/fixture"
            assert options["expected_sha256"] == digest
            destination.write_bytes(data)
            destination.chmod(0o600)
            return "HTTP/2"

        # The transport has independent certificate-verified HTTP/2 tests.
        # This fixture isolates the actual worker, scanner and search services.
        with patch.object(f01_worker, "fetch_verified_asset", controlled_transport):
            receipt = f01_worker.run_one(
                f01,
                tenant_id="owner",
                transfer_id=job["id"],
                approved_url="https://example.com/fixture",
                approved_origin="https://example.com",
                expected_sha256=digest,
                output_dir=private,
            )
        assert receipt["release_status"] == "held"
        job = f01.get_transfer(tenant_id="owner", transfer_id=job["id"])
        # The known digest is held before any scanner record exists.
        result = f14.hybrid_search(
            "owner",
            "operator",
            checkpoint["id"],
            query_text="fixture",
            query_embedding=[1, 0, 0, 0],
        )
        assert result["results"] == [] and result["total_candidates"] == 0
        try:
            f14.index_document("owner", "operator", checkpoint["id"], **fields)
        except DomainValidationError as error:
            assert error.code == "ARTIFACT_HELD"
        else:
            raise AssertionError("Known artifact digest was reindexed")
        f02_data = b"separate private dataset"
        f02_digest = hashlib.sha256(f02_data).hexdigest()
        f02_fields = fields | {
            "external_doc_id": f02_digest,
            "idempotency_key": "f02-legacy",
        }
        f14.index_document("owner", "operator", checkpoint["id"], **f02_fields)
        f02 = ResumableBlake3FetcherService(Batch9SqliteDatabase(db, **secrets))
        scope = {"tenant_id": "owner", "actor_id": "operator"}
        _, dataset = f02.create_fetch(
            **scope,
            source_url="https://example.com/dataset",
            dataset_name="fixture",
            total_bytes=len(f02_data),
            chunk_size_bytes=len(f02_data),
            expected_blake3=blake3(f02_data).hexdigest(),
        )
        dataset = f02.checkpoint_chunk(
            **scope,
            fetch_id=dataset["id"],
            chunk_index=0,
            byte_offset=0,
            chunk_bytes=f02_data,
        )
        from io import BytesIO

        f02.verify_artifact(
            **scope,
            fetch_id=dataset["id"],
            expected_version=dataset["version"],
            artifact=BytesIO(f02_data),
        )
        assert (
            f14.hybrid_search(
                "owner",
                "operator",
                checkpoint["id"],
                query_text="fixture",
                query_embedding=[1, 0, 0, 0],
            )["results"]
            == []
        )
        try:
            f14.index_document("owner", "operator", checkpoint["id"], **f02_fields)
        except DomainValidationError as error:
            assert error.code == "ARTIFACT_HELD"
        else:
            raise AssertionError("Known F02 digest was reindexed")
        _, policy = f08.create_scanner(
            tenant_id="owner", actor_id="operator", scanner_name="fixture"
        )
        command = [
            sys.executable,
            "-m",
            "core.prod_batch9.f01_scan",
            "--database",
            str(db),
            "--tenant",
            "owner",
            "--transfer",
            job["id"],
            "--expected-version",
            str(job["version"]),
            "--scanner",
            policy["id"],
            "--policy-version",
            str(policy["version"]),
            "--output-dir",
            str(private),
        ]

        def invoke(cmd=command, check=True):
            return subprocess.run(
                cmd, env=env, capture_output=True, text=True, check=check
            )

        first = json.loads(invoke().stdout)
        assert first["verdict"] == "clean" and first["release_status"] == "held"
        assert json.loads(invoke().stdout) == first
        foreign = list(command)
        foreign[foreign.index("--tenant") + 1] = "other"
        assert invoke(foreign, False).returncode == 1
        artifact = private / receipt["artifact"]
        artifact.write_bytes(b"x" * len(data))
        assert invoke(command, False).returncode == 1
        artifact.write_bytes(data)
        with closing(b11.connect()) as conn:
            assert (
                conn.execute(
                    "SELECT count(*) FROM svd_b10_f08_quarantine_records"
                ).fetchone()[0]
                == 1
            )
        assert artifact.read_bytes() == data
        other = f14.create_checkpoint("other", "operator", index_name="workspace")
        assert f14.index_document("other", "operator", other["id"], **fields)["id"]
    print(
        "F01/F02/F08/F14 smoke passed: held worker identity, real scanner receipt/replay, pre-scan search filter, tenant isolation, tamper rejection."
    )


if __name__ == "__main__":
    main()
