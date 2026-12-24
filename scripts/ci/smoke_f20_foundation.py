"""Real loopback F01/F02/F20 composition; isolated fixture data and no provider calls."""

import hashlib
import json
import os
from contextlib import closing
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from blake3 import blake3

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9 import f01_worker
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.f20_usage_routes import PREVIEW_PATH, PERIOD_PATH
from core.prod_batch12.repositories import Batch12SqliteDatabase
from scripts.ci.smoke_f01_runtime import COLLECTION as F01, request, service
from scripts.ci.smoke_f02_runtime import COLLECTION as F02


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    secrets = {
        "signing_secret": env["SVD_SIGNING_SECRET"],
        "encryption_key": env["SVD_ENCRYPTION_KEY"],
    }
    month = datetime.now(UTC).strftime("%Y-%m")
    query = "?period=" + month
    f01_data = b"authorized held artifact"
    f02_data = b"separate checkpoint bytes"
    url = "https://example.com/fixture"
    digest = hashlib.sha256(f01_data).hexdigest()
    with TemporaryDirectory(prefix="svd-f20-") as tmp:
        db = Path(tmp) / "fixture.db"
        private = Path(tmp) / "held"
        private.mkdir(mode=0o700)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="admin", roles=["admin"]
            )
            _, operator = auth.issue_api_key(
                tenant_id="fixture", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="admin", roles=["admin"]
            )
        admin_h = {"X-API-Key": key}
        operator_h = {"X-API-Key": operator, "Content-Type": "application/json"}
        foreign_h = {"X-API-Key": other}
        flags = ("--f01-console", "--f02-api", "--f20-billing")
        with service(db, env, *flags) as base:
            assert request(base, PREVIEW_PATH + query)[0] == 401
            assert request(base, PREVIEW_PATH + query, headers=operator_h)[0] == 403
            code, raw = request(
                base,
                F01,
                headers=operator_h | {"Idempotency-Key": "f20-f01"},
                body={"target_url": url, "total_bytes": len(f01_data)},
            )
            assert code == 201
            f01_job = json.loads(raw)
            b9 = Batch9SqliteDatabase(db, **secrets)
            f01 = MultiStreamQuicAcceleratorService(b9)

            def transport(approved, path, **options):
                assert approved == url and options["expected_sha256"] == digest
                path.write_bytes(f01_data)
                path.chmod(0o600)
                return "HTTP/2"

            with patch.object(f01_worker, "fetch_verified_asset", transport):
                receipt = f01_worker.run_one(
                    f01,
                    tenant_id="fixture",
                    transfer_id=f01_job["id"],
                    approved_url=url,
                    approved_origin="https://example.com",
                    expected_sha256=digest,
                    output_dir=private,
                )
            assert receipt["release_status"] == "held"
            code, raw = request(
                base,
                F02,
                headers=operator_h | {"Idempotency-Key": "f20-f02"},
                body={
                    "source_url": "https://example.com/dataset",
                    "dataset_name": "fixture",
                    "total_bytes": len(f02_data),
                    "chunk_size_bytes": len(f02_data),
                    "expected_blake3": blake3(f02_data).hexdigest(),
                },
            )
            assert code == 201
            job = json.loads(raw)
            f02 = ResumableBlake3FetcherService(b9)
            scope = {"tenant_id": "fixture", "actor_id": "operator"}
            job = f02.checkpoint_chunk(
                **scope,
                fetch_id=job["id"],
                chunk_index=0,
                byte_offset=0,
                chunk_bytes=f02_data,
            )
            f02.verify_artifact(
                **scope,
                fetch_id=job["id"],
                expected_version=job["version"],
                artifact=BytesIO(f02_data),
            )
            billing = BillingUsageMeteringService(
                Batch12SqliteDatabase(db), signing_secret=secrets["signing_secret"]
            )
            code, raw = request(base, PREVIEW_PATH + query, headers=admin_h)
            preview = json.loads(raw)
            assert code == 200 and preview["checkpoint_bytes"] == len(f02_data)
            assert preview["held_artifacts"]["verified_bytes"] == len(f01_data)
            assert (
                not preview["billing_authoritative"] and not preview["invoice_created"]
            )
            assert billing.list_invoices("fixture") == []
            assert request(base, PREVIEW_PATH + query, headers=admin_h) == (code, raw)
            assert (
                json.loads(request(base, PREVIEW_PATH + query, headers=foreign_h)[1])[
                    "checkpoint_bytes"
                ]
                == 0
            )
            assert (
                json.loads(request(base, PREVIEW_PATH + query, headers=foreign_h)[1])[
                    "held_artifacts"
                ]["verified_bytes"]
                == 0
            )
            entitlement = billing.create_entitlement(
                "fixture",
                "admin",
                plan_tier="pro",
                monthly_quota_gb=2,
                billing_email="fixture@example.invalid",
            )
            # Deliberate local operator draft, not generated from the preview.
            billing.meter_and_invoice(
                "fixture",
                "admin",
                entitlement["id"],
                period_label=month,
                delta_gb=3,
                idempotency_key="local-advisory-draft",
            )
            period = PERIOD_PATH.format(entitlement_id=entitlement["id"]) + query
            code, raw = request(base, period, headers=admin_h)
            draft = json.loads(raw)
            assert (
                code == 200
                and draft["consumed_gb"] == 3
                and not draft["billing_authoritative"]
            )
            assert request(base, period, headers=foreign_h)[0] == 404
            assert request(base, period, headers=admin_h) == (code, raw)
            assert len(billing.list_invoices("fixture")) == 1
        with service(db, env, *flags) as base:
            assert (
                json.loads(request(base, PREVIEW_PATH + query, headers=admin_h)[1])
                == preview
            )
            assert json.loads(request(base, period, headers=admin_h)[1]) == draft
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, PREVIEW_PATH + query, headers=admin_h)[0] == 401
    print(
        "F01/F02/F20 shared listener smoke passed: distinct held/checkpoint bytes, local draft read, no provider charge, role and tenant checks, restart/revocation."
    )


if __name__ == "__main__":
    main()
