"""Verify local held-reply review counters with synthetic, non-delivery fixtures."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch14.f26_r25_branded_email import BrandedEmailEdgeService
from core.prod_batch14.f26_runtime import OVERVIEW
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
)
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f26-") as tmp:
        db = Path(tmp) / "comms.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="admin", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        sdk = BrandedEmailEdgeService(
            Batch14SqliteDatabase(db, signing_secret="s" * 32)
        )
        identity = dict(tenant_id="a", actor_id="admin")
        _, dom = sdk.create_domain(**identity, domain_name="example.invalid")
        draft = sdk.dispatch_outbound(
            **identity,
            domain_id=dom["domain_id"],
            from_addr="team@example.invalid",
            to_addr="fixture@recipient.invalid",
            subject="Fixture",
            body_text="No delivery",
            expected_version=1,
        )
        args = identity | dict(
            domain_id=dom["domain_id"],
            from_addr="fixture@recipient.invalid",
            to_addr="team@example.invalid",
            subject="Fixture reply",
            body_text="Held",
            thread_id=draft["thread_id"],
            event_id="fixture-event",
            webhook_secret=dom["reply_webhook_secret"],
        )
        envelope = {
            k: args[k]
            for k in (
                "tenant_id",
                "domain_id",
                "event_id",
                "thread_id",
                "from_addr",
                "to_addr",
                "subject",
            )
        } | {"version": 2, "body_sha256": sha256_hex(args["body_text"].encode())}
        args["signature_hmac"] = hmac_sha256_hex(
            args["webhook_secret"], canonical_json(envelope)
        )
        result = sdk.ingest_inbound_reply(**args)
        assert (
            sdk.ingest_inbound_reply(**args) == result
            and result["status"] == "held_review"
        )

        def call(base, credential, query=""):
            code, raw = request(
                base,
                OVERVIEW + query,
                headers={"X-API-Key": credential} if credential else {},
            )
            return code, json.loads(raw)

        with service(db, env, "--f26-review") as base:
            assert call(base, None)[0] == 401
            assert call(base, viewer)[0] == 403
            assert call(base, key, "?tenant_id=b")[0] == 400
            code, result = call(base, key)
            assert code == 200 and result == {
                "pending_domains": 1,
                "drafts": 1,
                "held_replies": 1,
                "legacy_unverified": 0,
                "provider_verified": False,
                "external_delivery_enabled": False,
            }
            assert call(base, foreign)[1]["held_replies"] == 0
        with service(db, env, "--f26-review") as base:
            assert call(base, key) == (code, result)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
    print(
        "F26 local review smoke passed: pending domain, one held receipt, tenant isolation, restart and revocation. No email sent."
    )


if __name__ == "__main__":
    main()
