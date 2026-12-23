"""Real F01/F02 private scan-to-retention workflow with harmless blocked fixtures."""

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
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.f01_scan import scan_verified as scan_f01
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.f02_scan import scan_verified as scan_f02
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch10.f08_malware_quarantine import MalwareQuarantineScannerService
from core.prod_batch10.repositories import Batch10SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


def main():
    with TemporaryDirectory(prefix="svd-retention-") as fixture:
        root = Path(fixture)
        db = root / "queue.db"
        apply_all_migrations(db)
        source, quarantine = root / "held", root / "quarantine"
        source.mkdir(mode=0o700)
        quarantine.mkdir(mode=0o700)
        secrets = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
        env = dict(
            os.environ,
            SVD_SIGNING_SECRET=secrets["signing_secret"],
            SVD_ENCRYPTION_KEY=secrets["encryption_key"],
        )
        first = b"harmless local fixture matching blocked hash one"
        second = b"harmless local fixture matching blocked hash two"
        digest1, digest2 = (
            hashlib.sha256(data).hexdigest() for data in (first, second)
        )
        scope = {"tenant_id": "fixture", "actor_id": "operator"}
        batch9 = Batch9SqliteDatabase(db, **secrets)
        batch10 = Batch10SqliteDatabase(db, **secrets)
        f01 = MultiStreamQuicAcceleratorService(batch9)
        f02 = ResumableBlake3FetcherService(batch9)
        scanner = MalwareQuarantineScannerService(batch10)
        _, policy = scanner.create_scanner(
            **scope, scanner_name="fixture", blocked_hashes=[digest1, digest2]
        )
        url = "https://example.com/approved-fixture"
        _, job1 = f01.create_transfer(**scope, target_url=url, total_bytes=len(first))

        def transport(approved, path, **options):
            assert approved == url and options["expected_sha256"] == digest1
            path.write_bytes(first)
            path.chmod(0o600)
            return "HTTP/2"

        with patch.object(f01_worker, "fetch_verified_asset", transport):
            received = f01_worker.run_one(
                f01,
                tenant_id="fixture",
                transfer_id=job1["id"],
                approved_url=url,
                approved_origin="https://example.com",
                expected_sha256=digest1,
                output_dir=source,
            )
        assert received["release_status"] == "held"
        job1 = f01.get_transfer(tenant_id="fixture", transfer_id=job1["id"])
        receipt1 = scan_f01(
            f01,
            scanner,
            tenant_id="fixture",
            transfer_id=job1["id"],
            expected_version=job1["version"],
            scanner_id=policy["id"],
            policy_version=policy["version"],
            output_dir=source,
        )
        _, job2 = f02.create_fetch(
            **scope,
            source_url="https://example.com/dataset",
            dataset_name="fixture",
            total_bytes=len(second),
            chunk_size_bytes=len(second),
            expected_blake3=blake3(second).hexdigest(),
        )
        job2 = f02.checkpoint_chunk(
            **scope,
            fetch_id=job2["id"],
            chunk_index=0,
            byte_offset=0,
            chunk_bytes=second,
        )
        held2 = source / (job2["id"] + ".part")
        held2.write_bytes(second)
        held2.chmod(0o600)
        with held2.open("rb") as stream:
            job2 = f02.verify_artifact(
                **scope,
                fetch_id=job2["id"],
                expected_version=job2["version"],
                artifact=stream,
            )
        receipt2 = scan_f02(
            f02,
            scanner,
            tenant_id="fixture",
            fetch_id=job2["id"],
            expected_version=job2["version"],
            scanner_id=policy["id"],
            policy_version=policy["version"],
            output_dir=source,
        )
        for receipt, data in ((receipt1, first), (receipt2, second)):
            assert (
                receipt["verdict"] == "quarantined"
                and receipt["release_status"] == "held"
            )
            cmd = [
                sys.executable,
                "-m",
                "core.prod_batch10.f08_local_retention",
                "--database",
                str(db),
                "--tenant",
                "fixture",
                "--record",
                receipt["record_id"],
                "--source-dir",
                str(source),
                "--quarantine-dir",
                str(quarantine),
            ]
            result = json.loads(
                subprocess.run(
                    cmd, env=env, capture_output=True, text=True, check=True
                ).stdout
            )
            assert result["state"] == "stored" and result["retained_bytes"] == len(data)
            assert (
                json.loads(
                    subprocess.run(
                        cmd, env=env, capture_output=True, text=True, check=True
                    ).stdout
                )
                == result
            )
            assert (quarantine / (receipt["record_id"] + ".held")).read_bytes() == data
            cmd[cmd.index("--tenant") + 1] = "foreign"
            denied = subprocess.run(cmd, env=env, capture_output=True, text=True)
            assert denied.returncode != 0 and not denied.stdout
        assert (source / received["artifact"]).read_bytes() == first
        assert held2.read_bytes() == second
        with closing(batch10.connect()) as conn:
            assert (
                conn.execute(
                    "SELECT count(*) FROM svd_b10_f08_retained_objects WHERE state='stored'"
                ).fetchone()[0]
                == 2
            )
            assert (
                conn.execute(
                    "SELECT count(*) FROM svd_b10_usage_ledger WHERE operation='scan_artifact'"
                ).fetchone()[0]
                == 2
            )
    print(
        "F01/F02/F08 defensive retention smoke passed: two verified blocked fixtures, separate private retained copies, retry and tenant denial, originals remain held."
    )


if __name__ == "__main__":
    main()
