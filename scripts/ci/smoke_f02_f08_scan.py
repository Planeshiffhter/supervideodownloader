"""Composed private F02-to-F08 handoff with isolated fixture data, no release."""

import os
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from blake3 import blake3

from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.f02_scan import scan_verified
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch10.f08_malware_quarantine import MalwareQuarantineScannerService
from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    sha256_hex,
)


def main():
    if os.name != "posix":
        raise RuntimeError("Private storage smoke requires POSIX")
    with TemporaryDirectory(prefix="f02-f08-scan-") as fixture:
        directory = Path(fixture)
        db = directory / "queue.db"
        storage = directory / "private"
        storage.mkdir(mode=0o700)
        secrets = {"signing_secret": "fixture-" * 5, "encryption_key": "fixture-" * 5}
        fetch = ResumableBlake3FetcherService(Batch9SqliteDatabase(db, **secrets))
        scanner = MalwareQuarantineScannerService(Batch10SqliteDatabase(db, **secrets))
        data = b"authorized test asset"
        scope = {"tenant_id": "fixture", "actor_id": "operator"}
        _, job = fetch.create_fetch(
            **scope,
            source_url="https://models.example.com/fixture",
            dataset_name="fixture",
            total_bytes=len(data),
            chunk_size_bytes=len(data),
            expected_blake3=blake3(data).hexdigest(),
        )
        job = fetch.checkpoint_chunk(
            **scope, fetch_id=job["id"], chunk_index=0, byte_offset=0, chunk_bytes=data
        )
        path = storage / (job["id"] + ".part")
        path.write_bytes(data)
        path.chmod(0o600)
        with path.open("rb") as stream:
            job = fetch.verify_artifact(
                **scope,
                fetch_id=job["id"],
                expected_version=job["version"],
                artifact=stream,
            )
        _, policy = scanner.create_scanner(**scope, scanner_name="fixture")
        params = dict(
            tenant_id=scope["tenant_id"],
            fetch_id=job["id"],
            expected_version=job["version"],
            scanner_id=policy["id"],
            policy_version=policy["version"],
            output_dir=storage,
        )
        clean = scan_verified(fetch, scanner, **params)
        assert clean["verdict"] == "clean" and clean["release_status"] == "held"
        assert scan_verified(fetch, scanner, **params) == clean
        # The same real command uses the stored private identity, not an arbitrary path.
        command = [
            sys.executable,
            "-m",
            "core.prod_batch9.f02_scan",
            "--database",
            str(db),
            "--tenant",
            scope["tenant_id"],
            "--fetch",
            job["id"],
            "--expected-version",
            str(job["version"]),
            "--scanner",
            policy["id"],
            "--policy-version",
            str(policy["version"]),
            "--output-dir",
            str(storage),
        ]
        env = dict(
            os.environ,
            SVD_SIGNING_SECRET=secrets["signing_secret"],
            SVD_ENCRYPTION_KEY=secrets["encryption_key"],
        )
        cli = subprocess.run(
            command, env=env, capture_output=True, text=True, check=True
        )
        assert json.loads(cli.stdout) == clean
        foreign = command.copy()
        foreign[foreign.index("--tenant") + 1] = "other"
        denied = subprocess.run(foreign, env=env, capture_output=True, text=True)
        assert denied.returncode != 0 and not denied.stdout
        path.unlink()
        missing = subprocess.run(command, env=env, capture_output=True, text=True)
        assert missing.returncode != 0 and not missing.stdout and not path.exists()
        path.write_bytes(data)
        path.chmod(0o600)
        path.write_bytes(b"x" * len(data))
        try:
            scan_verified(fetch, scanner, **params)
        except DomainValidationError as error:
            assert error.code == "SCAN_DIGEST_MISMATCH"
        else:
            raise AssertionError("Replacement bytes must never receive a receipt")
        path.write_bytes(data)
        policy = scanner.update_scanner(
            **scope,
            scanner_id=policy["id"],
            expected_version=policy["version"],
            blocked_hashes=[sha256_hex(data)],
        )
        quarantined = scan_verified(
            fetch, scanner, **(params | {"policy_version": policy["version"]})
        )
        assert (
            quarantined["verdict"] == "quarantined"
            and quarantined["release_status"] == "held"
        )
        assert clean["record_id"] != quarantined["record_id"]
        assert path.read_bytes() == data  # no publication or mutation
    print(
        "F02/F08 private scan smoke passed: verified identity, retry, replacement rejection, policy change and hold."
    )


if __name__ == "__main__":
    main()
