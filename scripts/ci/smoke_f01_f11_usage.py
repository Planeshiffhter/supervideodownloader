"""Run in a composition of Foundation, F01 and F11; no external origin contacted."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9 import f01_worker
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch11.f11_usage_routes import USAGE_PATH
from scripts.ci.smoke_f01_runtime import COLLECTION, request, service


def main():
    data = b"authorized held artifact measurement fixture"
    url = "https://example.com/fixture"
    digest = hashlib.sha256(data).hexdigest()
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    today = datetime.now(UTC).date()
    usage = (
        USAGE_PATH
        + "?"
        + urlencode(
            {
                "start_date": today.isoformat(),
                "end_date": (today + timedelta(days=1)).isoformat(),
            }
        )
    )

    with TemporaryDirectory(prefix="svd-f01-f11-") as fixture:
        db = Path(fixture) / "usage.db"
        private = Path(fixture) / "held"
        private.mkdir(mode=0o700)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="owner", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        headers = {"Content-Type": "application/json", "X-API-Key": key}
        other = {"X-API-Key": foreign}
        with service(db, env, "--f01-console", "--f11-usage") as base:
            code, payload = request(
                base,
                COLLECTION,
                headers=headers | {"Idempotency-Key": "f01-f11-fixture"},
                body={"target_url": url, "total_bytes": len(data)},
            )
            assert code == 201
            job = json.loads(payload)
            assert job["status"] == "queued"
            initial = json.loads(request(base, usage, headers=headers)[1])
            assert not any(
                row["operation"] == "verified_held_artifact" for row in initial["usage"]
            )
            worker = MultiStreamQuicAcceleratorService(
                Batch9SqliteDatabase(
                    db,
                    signing_secret=env["SVD_SIGNING_SECRET"],
                    encryption_key=env["SVD_ENCRYPTION_KEY"],
                )
            )
            downloads = []

            def transport(approved, destination, **options):
                assert approved == url and options["expected_sha256"] == digest
                assert options["expected_bytes"] == len(data)
                downloads.append(approved)
                destination.write_bytes(data)
                destination.chmod(0o600)
                return "HTTP/2"

            args = dict(
                tenant_id="owner",
                transfer_id=job["id"],
                approved_url=url,
                approved_origin="https://example.com",
                expected_sha256=digest,
                output_dir=private,
            )
            with patch.object(f01_worker, "fetch_verified_asset", transport):
                receipt = f01_worker.run_one(worker, **args)
                assert (
                    f01_worker.run_one(worker, **args, resume_publication=True)
                    == receipt
                )
            assert downloads == [url]
            assert receipt["release_status"] == "held"
            assert (private / receipt["artifact"]).read_bytes() == data
            with closing(sqlite3.connect(db)) as conn:
                baseline = conn.execute(
                    "SELECT count(*) FROM svd_b11_usage_ledger"
                ).fetchone()[0]
            code, raw = request(base, usage, headers=headers)
            report = json.loads(raw)
            assert code == 200 and not report["billing_authoritative"]
            assert [
                row
                for row in report["usage"]
                if row["operation"] == "verified_held_artifact"
            ] == [
                {
                    "feature_id": "R13-F01",
                    "operation": "verified_held_artifact",
                    "unit_kind": "bytes",
                    "entries": 1,
                    "units": float(len(data)),
                }
            ]
            assert (
                job["id"].encode() not in raw
                and digest.encode() not in raw
                and url.encode() not in raw
            )
            assert json.loads(request(base, usage, headers=other)[1])["usage"] == []
            assert request(base, usage)[0] == 401
            assert request(base, usage, headers=headers) == (code, raw)
            with closing(sqlite3.connect(db)) as conn:
                assert (
                    conn.execute(
                        "SELECT count(*) FROM svd_b11_usage_ledger"
                    ).fetchone()[0]
                    == baseline
                )
        with service(db, env, "--f01-console", "--f11-usage") as base:
            assert json.loads(request(base, usage, headers=headers)[1]) == report
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, usage, headers=headers)[0] == 401
    print(
        "F01 + F11 loopback smoke passed: one verified held byte receipt, no recharge, tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
