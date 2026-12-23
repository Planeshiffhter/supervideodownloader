"""Local synthetic OCI layout and authenticated catalog test."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch15.f31_local_oci import CONFIG, MANIFEST
from core.prod_batch15.f31_sovereign_deploy import SovereignDeployBundleService
from core.prod_batch15.f31_runtime import BASE
from core.prod_batch15.repositories import Batch15SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f31-") as tmp:
        root = Path(tmp) / "oci"
        blobs = root / "blobs" / "sha256"
        blobs.mkdir(parents=True)

        def blob(content, media):
            digest = hashlib.sha256(content).hexdigest()
            (blobs / digest).write_bytes(content)
            return {
                "digest": "sha256:" + digest,
                "size": len(content),
                "mediaType": media,
            }

        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as tar:
            info = tarfile.TarInfo("fixture.txt")
            content = b"harmless isolated fixture"
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        layer = blob(stream.getvalue(), "application/vnd.oci.image.layer.v1.tar")
        config = blob(
            json.dumps(
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
                }
            ).encode(),
            CONFIG,
        )
        manifest = blob(
            json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": MANIFEST,
                    "config": config,
                    "layers": [layer],
                }
            ).encode(),
            MANIFEST,
        )
        (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        (root / "index.json").write_text(
            json.dumps({"schemaVersion": 2, "manifests": [manifest]})
        )
        db = Path(tmp) / "catalog.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="admin", roles=["admin"]
            )
        svc = SovereignDeployBundleService(
            Batch15SqliteDatabase(db, signing_secret="s" * 32)
        )
        _, doc = svc.create_release(
            tenant_id="a",
            actor_id="admin",
            release_tag="v1",
            chart_version="1.0.0",
            images=[
                {
                    "component_name": "fixture",
                    "image_ref": "registry.invalid/fixture",
                    "digest_sha256": manifest["digest"],
                }
            ],
        )
        path = BASE + "/" + doc["release_id"] + "/integrity"
        cmd = [
            sys.executable,
            "-m",
            "core.prod_batch15.f31_preflight",
            "--database",
            str(db),
            "--tenant",
            "a",
            "--release",
            doc["release_id"],
            "--expected-version",
            "1",
            "--layout",
            str(root),
        ]
        result = subprocess.run(
            cmd, env=env, capture_output=True, text=True, check=True
        )
        report = json.loads(result.stdout)
        assert (
            report["descriptor_bytes_verified"]
            and report["verified_blob_count"] == 3
            and not report["release_authoritative"]
        )
        layer_path = blobs / layer["digest"][7:]
        content = layer_path.read_bytes()
        layer_path.write_bytes(b"x" + content[1:])
        result = subprocess.run(cmd, env=env, capture_output=True, text=True)
        assert result.returncode == 1 and not result.stdout
        layer_path.write_bytes(content)

        def call(base, cred, suffix=""):
            return request(base, path + suffix, headers={"X-API-Key": cred})

        with service(db, env, "--f31-integrity") as base:
            assert (
                call(base, "")[0] == 401
                and call(base, viewer)[0] == 403
                and call(base, foreign)[0] == 404
            )
            assert call(base, key, "?layout=/tmp")[0] == 400
            code, raw = call(base, key)
            assert (
                code == 200
                and json.loads(raw)["valid"]
                and not json.loads(raw)["artifact_bytes_verified"]
            )
        with service(db, env, "--f31-integrity") as base:
            assert call(base, key) == (code, raw)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
        print(
            "F31 local OCI preflight and catalog smoke passed: three verified blobs,",
            report["verified_bytes"],
            "bytes, tamper rejection, tenant isolation, restart and revocation.",
        )


if __name__ == "__main__":
    main()
