"""Actual local import review, authenticated F02 queue, and non-billable usage."""

import json
import os
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from blake3 import blake3

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.repositories import Batch9SqliteDatabase
from core.prod_batch12.f19_onboarding_importer_templates import (
    OnboardingImporterService,
)
from core.prod_batch12.f20_billing_usage_metering import BillingUsageMeteringService
from core.prod_batch12.repositories import Batch12SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_runtime import COLLECTION


def main():
    secret = {"signing_secret": "s" * 32, "encryption_key": "e" * 32}
    env = dict(
        os.environ,
        SVD_SIGNING_SECRET=secret["signing_secret"],
        SVD_ENCRYPTION_KEY=secret["encryption_key"],
    )
    with TemporaryDirectory(prefix="svd-onboard-") as fixture:
        path = Path(fixture)
        db = path / "queue.db"
        apply_all_migrations(db)
        b12 = Batch12SqliteDatabase(db)
        onboarding = OnboardingImporterService(
            b12, signing_secret=secret["signing_secret"]
        )
        billing = BillingUsageMeteringService(
            b12, signing_secret=secret["signing_secret"]
        )
        workspace = onboarding.create_onboarding(
            "tenant", "operator", workspace_name="fixture", template_slug="starter"
        )
        file = path / "provided.csv"
        file.write_text("URL,Title\nhttps://example.com/fixture,Authorized fixture\n")
        cmd = [
            sys.executable,
            "-m",
            "core.prod_batch12.f19_local_import",
            "--database",
            str(db),
            "--tenant",
            "tenant",
            "--onboarding",
            workspace["id"],
            "--format",
            "idm_csv",
            "--input",
            str(file),
            "--idempotency-key",
            "review-once",
        ]
        first = subprocess.run(cmd, env=env, capture_output=True, text=True, check=True)
        imported = json.loads(first.stdout)
        assert imported["queue_status"] == "review_required"
        assert (
            json.loads(
                subprocess.run(
                    cmd, env=env, capture_output=True, text=True, check=True
                ).stdout
            )
            == imported
        )
        item = onboarding.list_import_items("tenant", imported["id"])[0]
        f02 = ResumableBlake3FetcherService(Batch9SqliteDatabase(db, **secret))
        assert f02.list_fetches(tenant_id="tenant") == []
        assert billing.list_invoices("tenant") == []
        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="tenant", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        # Explicit fixture operator review and supplied digest/size precede actual queue creation.
        data = b"authorized local fixture"
        with service(db, env, "--f02-api") as base:
            headers = {
                "X-API-Key": key,
                "Content-Type": "application/json",
                "Idempotency-Key": "operator-approved-fixture",
            }
            code, raw = request(
                base,
                COLLECTION,
                headers=headers,
                body={
                    "source_url": item["asset_url"],
                    "dataset_name": "fixture",
                    "total_bytes": len(data),
                    "chunk_size_bytes": len(data),
                    "expected_blake3": blake3(data).hexdigest(),
                },
            )
            assert code == 201
            job = json.loads(raw)
            assert job["status"] == "queued"
            detail = COLLECTION + "/" + job["id"]
            assert request(base, detail, headers={"X-API-Key": foreign})[0] == 404
        scope = {"tenant_id": "tenant", "actor_id": "operator"}
        job = f02.checkpoint_chunk(
            **scope, fetch_id=job["id"], chunk_index=0, byte_offset=0, chunk_bytes=data
        )
        job = f02.verify_artifact(
            **scope,
            fetch_id=job["id"],
            expected_version=job["version"],
            artifact=BytesIO(data),
        )
        assert job["status"] == "completed"
        period = datetime.now(UTC).strftime("%Y-%m")
        evidence = billing.preview_transfer_bytes("tenant", period)
        assert evidence["checkpoint_bytes"] == len(data) and evidence["entries"] == 1
        assert not evidence["billing_authoritative"] and not evidence["invoice_created"]
        assert billing.preview_transfer_bytes("other", period)["checkpoint_bytes"] == 0
        assert billing.list_invoices("tenant") == []
        entitlement = billing.create_entitlement(
            "tenant",
            "operator",
            plan_tier="free",
            monthly_quota_gb=1,
            billing_email="fixture@example.com",
        )
        draft = billing.meter_and_invoice(
            "tenant",
            "operator",
            entitlement["id"],
            period_label=period,
            delta_gb=0.0001,
            idempotency_key="explicit-advisory",
        )
        assert draft["invoice_status"] == "draft" and not draft["billing_authoritative"]
        assert billing.verify_invoice_receipt(draft)
    print(
        "Onboarding/usage smoke passed: actual CLI review queue, explicit authenticated F02 queue, verified local fixture bytes, non-billable preview and draft."
    )


if __name__ == "__main__":
    main()
