"""Verify actual local audit endpoint and preserved multi-provider history."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch14.f27_sso_scim_audit import SsoScimAuditService
from core.prod_batch14.f27_runtime import BASE
from core.prod_batch14.repositories import Batch14SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f27-") as tmp:
        db = Path(tmp) / "audit.db"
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
        sdk = SsoScimAuditService(Batch14SqliteDatabase(db, signing_secret="s" * 32))
        identity = dict(tenant_id="a", actor_id="admin")
        ids = []
        for name in ("one", "two"):
            _, provider = sdk.create_provider(
                **identity,
                protocol="oidc",
                issuer_url=f"https://{name}.example.invalid",
                client_id="fixture",
                client_secret="fixture-only",
            )
            assert not provider["login_enabled"]
            args = identity | dict(
                provider_id=provider["provider_id"],
                scim_group="fixture",
                rebac_relation="viewer",
                rebac_object="workspace",
                member_subjects=["fixture"],
                expected_version=1,
                idempotency_key=name,
            )
            result = sdk.sync_scim_group(**args)
            assert (
                not result["access_granted"] and sdk.sync_scim_group(**args) == result
            )
            ids.append(provider["provider_id"])
        path = BASE + "/" + ids[1] + "/audit-integrity"

        def call(base, credential, suffix=""):
            code, raw = request(
                base,
                path + suffix,
                headers={"X-API-Key": credential} if credential else {},
            )
            return code, json.loads(raw)

        with service(db, env, "--f27-audit") as base:
            assert call(base, None)[0] == 401 and call(base, viewer)[0] == 403
            assert (
                call(base, foreign)[0] == 404
                and call(base, key, "?tenant_id=b")[0] == 400
            )
            code, result = call(base, key)
            assert code == 200 and result == {
                "valid": True,
                "chain_length": 1,
                "tenant_records_checked": 2,
                "externally_anchored": False,
                "provider_verified": False,
                "resource_access_authorized": False,
            }
            assert (
                sdk.delete_provider(**identity, provider_id=ids[0], expected_version=2)[
                    "status"
                ]
                == "retired"
            )
        with service(db, env, "--f27-audit") as base:
            assert call(base, key) == (code, result)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
    print(
        "F27 local audit smoke passed: pending providers, held proposals, preserved chain, tenant isolation, restart and revocation; no identity access granted."
    )


if __name__ == "__main__":
    main()
