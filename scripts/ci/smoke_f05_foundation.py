"""Run the actual local F05 status API with isolated SQLite credentials."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9.f05_headless_json_rpc import HeadlessJsonRpcDaemonService
from core.prod_batch9.f05_runtime import RPC_PATH
from core.prod_batch9.repositories import Batch9SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f05-") as tmp:
        db = Path(tmp) / "rpc.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="operator", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="operator", roles=["operator"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        sdk = HeadlessJsonRpcDaemonService(
            Batch9SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        )
        _, daemon = sdk.create_daemon(
            tenant_id="a",
            actor_id="operator",
            daemon_name="fixture",
            allowed_methods=["svd.status"],
        )
        path = RPC_PATH.format(daemon_id=daemon["id"])

        def call(base, credential, body):
            headers = {"Content-Type": "application/json"}
            if credential:
                headers["X-API-Key"] = credential
            code, raw = request(base, path, headers=headers, body=body)
            return code, json.loads(raw)

        payload = {"jsonrpc": "2.0", "method": "svd.status", "id": "fixture"}
        with service(db, env, "--f05-rpc") as base:
            assert call(base, None, payload)[0] == 401
            assert call(base, viewer, payload)[0] == 403
            assert call(base, foreign, payload)[0] == 404
            assert call(base, key, payload | {"method": "svd.enqueue"})[0] == 404
            assert call(base, key, payload | {"tenant_id": "b"})[0] == 400
            result = call(base, key, payload)
            assert result[0] == 200 and result[1]["result"]["daemon_status"] == "active"
            assert call(base, key, payload) == result
        with service(db, env, "--f05-rpc") as base:
            assert call(base, key, payload) == result
            sdk.update_daemon(
                tenant_id="a",
                actor_id="operator",
                daemon_id=daemon["id"],
                expected_version=1,
                status="paused",
            )
            assert call(base, key, payload)[0] == 409
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key, payload)[0] == 401
        audit = sdk.verify_audit_chain(tenant_id="a", daemon_id=daemon["id"])
        assert audit["valid"] and audit["checked_entries"] == 1
    print(
        "F05 local JSON-RPC status smoke passed: receipt replay, actual state, policy, isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
