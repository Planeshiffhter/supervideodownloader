"""Real local authenticated review/preview/revocation flow with inert data."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch15.f32_runtime import BASE
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f32-") as tmp:
        db = Path(tmp) / "plugins.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="admin", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        manifest = json.dumps(
            {
                "schema_version": 1,
                "plugin_slug": "fixture",
                "semver": "1.0.0",
                "capabilities": ["transform_filename"],
                "dependencies": [],
                "hooks": {"filename_preview": "normalize_filename"},
            },
            sort_keys=True,
        )
        draft = {
            "plugin_slug": "fixture",
            "semver": "1.0.0",
            "capabilities": ["transform_filename"],
            "dependencies": [],
            "package_sha256": hashlib.sha256(manifest.encode()).hexdigest(),
        }

        def call(base, path, credential, body=None, idem=None):
            headers = {"X-API-Key": credential, "Content-Type": "application/json"}
            if idem:
                headers["Idempotency-Key"] = idem
            status, raw = request(base, path, headers=headers, body=body)
            return status, json.loads(raw)

        with service(db, env, "--f32-preview") as base:
            assert call(base, BASE, "", draft, "create")[0] == 401
            assert call(base, BASE, viewer, draft, "create")[0] == 403
            code, doc = call(base, BASE, key, draft, "create")
            assert code == 201 and doc["status"] == "review_required"
            assert call(base, BASE, key, draft, "create") == (code, doc)
            path = BASE + "/" + doc["plugin_id"]
            preview = path + "/filename-preview"
            inp = {"filename": "My Report 1.PDF"}
            assert (
                call(base, path, foreign)[0] == 404
                and call(base, path, other)[0] == 404
            )
            assert call(base, preview, key, inp, "invoke")[0] == 400
            assert (
                call(
                    base,
                    path + "/review",
                    key,
                    {"manifest": manifest + " ", "expected_version": 1},
                )[0]
                == 400
            )
            code, approved = call(
                base,
                path + "/review",
                key,
                {"manifest": manifest, "expected_version": 1},
            )
            assert (
                code == 200
                and approved["version"] == 2
                and approved["status"] == "preview_enabled"
            )
            assert call(base, preview, key, {"filename": "../escape"}, "bad")[0] == 400
            code, result = call(base, preview, key, inp, "invoke")
            assert code == 200 and result["output"] == "my-report-1.pdf"
            assert not result["plugin_code_executed"] and not result["file_changed"]
            assert call(base, preview, key, inp, "invoke") == (code, result)
        with service(db, env, "--f32-preview") as base:
            assert call(base, preview, key, inp, "invoke") == (code, result)
            assert call(base, path + "/disable", key, {"expected_version": 2})[0] == 200
            assert call(base, preview, key, inp, "invoke")[0] == 400
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, path, key)[0] == 401
        print(
            "F32 local declarative preview smoke passed: exact manifest review, one replayed receipt, inert filename suggestion, tenant/actor isolation, restart, disable and credential revocation."
        )


if __name__ == "__main__":
    main()
