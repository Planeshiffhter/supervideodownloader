"""Measure the installed F02 REST contract through the local typed client.

This is scoped runtime evidence, not full coverage or release authorization.
Requires a composed foundation + F02 + F16 build.
"""

import hashlib
import json
import os
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch12.f16_f02_client import ApiError, F02Client
from scripts.ci.smoke_f01_runtime import service


def main():
    contract_path = (
        Path(__file__).resolve().parents[2] / "contracts/r13-f02.openapi.json"
    )
    contract_bytes = contract_path.read_bytes()
    contract = json.loads(contract_bytes)
    schema = contract["components"]["schemas"]["FetchStatus"]
    required = set(schema["required"])
    declared = {k: v["type"] for k, v in schema["properties"].items()}
    if set(declared) != required or schema["additionalProperties"] is not False:
        raise AssertionError("F02 strict status contract changed")
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f15-f16-") as fixture:
        db = Path(fixture) / "queue.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="owner", actor_id="operator", roles=["operator"]
            )
            key_id, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="operator", roles=["operator"]
            )
        timings = []
        probes = []

        def check_shape(status):
            data = asdict(status)
            observed = {
                k: "integer"
                if type(v) is int
                else "string"
                if isinstance(v, str)
                else "unknown"
                for k, v in data.items()
            }
            assert observed == declared
            assert data["status"] in schema["properties"]["status"]["enum"]

        with service(db, env, "--f02-api") as base:
            port = urlsplit(base).port
            owner = F02Client(port, key)
            outsider = F02Client(port, foreign)
            fields = dict(
                source_url="https://example.com/fixture",
                dataset_name="fixture",
                total_bytes=3,
                chunk_size_bytes=3,
                expected_blake2b_256=hashlib.blake2b(
                    b"abc", digest_size=32
                ).hexdigest(),
                idempotency_key="contract-fixture",
            )
            job = owner.create(**fields)
            check_shape(job)
            assert owner.create(**fields) == job
            assert job in owner.list()
            assert outsider.list() == ()
            for index in range(12):
                started = time.perf_counter()
                snapshot = owner.get(job.id)
                timings.append((time.perf_counter() - started) * 1000)
                check_shape(snapshot)
                assert snapshot == job
            for name, call in (
                ("foreign_read", lambda: outsider.get(job.id)),
                (
                    "foreign_cancel",
                    lambda: outsider.cancel(job.id, expected_version=job.version),
                ),
            ):
                try:
                    call()
                except ApiError as error:
                    assert error.status == 404
                    probes.append({"probe_id": name, "cross_tenant_leak": False})
                else:
                    raise AssertionError("Foreign resource access succeeded")
            cancelled = owner.cancel(job.id, expected_version=job.version)
            check_shape(cancelled)
            assert cancelled.status == "cancelled"
            try:
                owner.cancel(job.id, expected_version=job.version)
            except ApiError as error:
                assert error.status == 409
            else:
                raise AssertionError("Stale cancellation succeeded")
        with service(db, env, "--f02-api") as base:
            port = urlsplit(base).port
            assert F02Client(port, key).get(job.id) == cancelled
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            try:
                F02Client(port, foreign).list()
            except ApiError as error:
                assert error.status == 401
            else:
                raise AssertionError("Revoked credential accepted")
        sorted_samples = sorted(timings)
        # Nearest-rank, not a production load certification.
        p95 = sorted_samples[(95 * len(sorted_samples) + 99) // 100 - 1]
        print(
            json.dumps(
                {
                    "contract_sha256": hashlib.sha256(contract_bytes).hexdigest(),
                    "contract_version": contract["info"]["version"],
                    "contract_compatible": True,
                    "probe_results": probes,
                    "observed_p95_ms": round(p95, 3),
                    "latency_samples": len(timings),
                    "coverage_measured": False,
                    "release_authoritative": False,
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
