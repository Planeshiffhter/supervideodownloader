"""Export actual PDF bytes through the local listener with isolated fixtures."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch13.f24_runtime import BASE
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f24-") as tmp:
        db = Path(tmp) / "reports.db"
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

        def headers(credential, idem="template"):
            return {
                "X-API-Key": credential,
                "Content-Type": "application/json",
                "Idempotency-Key": idem,
            }

        with service(db, env, "--f24-pdf") as base:
            code, raw = request(
                base,
                BASE + "/templates",
                headers=headers(key),
                body={
                    "name": "Fixture",
                    "header_text": "Fixture Reports",
                    "footer_text": "Private report",
                    "brand_primary_hex": "#173D75",
                },
            )
            assert code == 201
            tpl = json.loads(raw)
            assert (
                tpl["schema_version"] == "pdf-1.4"
                and not tpl["pdfa_conformance_verified"]
            )
            payload = {
                "template_id": tpl["template_id"],
                "title": "Complete fixture",
                "sections": [
                    {
                        "heading": f"Section {i:02d}",
                        "body": "Long report content " * 15 + f"END-MARKER-{i:02d}",
                    }
                    for i in range(30)
                ],
            }
            assert (
                request(
                    base,
                    BASE + "/reports",
                    headers=headers(viewer, "report"),
                    body=payload,
                )[0]
                == 403
            )
            assert (
                request(
                    base,
                    BASE + "/reports",
                    headers=headers(foreign, "report"),
                    body=payload,
                )[0]
                == 404
            )
            code, raw = request(
                base, BASE + "/reports", headers=headers(key, "report"), body=payload
            )
            assert code == 201
            job = json.loads(raw)
            assert request(
                base, BASE + "/reports", headers=headers(key, "report"), body=payload
            ) == (code, raw)
            path = BASE + "/reports/" + job["job_id"] + "/pdf"
            assert request(base, path)[0] == 401
            assert request(base, path, headers=headers(foreign))[0] == 404
            assert request(base, path, headers=headers(viewer))[0] == 403
            code, pdf = request(base, path, headers=headers(key))
            assert (
                code == 200
                and hashlib.sha256(pdf).hexdigest() == job["pdf_sha256"]
                and len(pdf) == job["pdf_byte_size"]
            )
            assert b"END-MARKER-00" in pdf and b"END-MARKER-29" in pdf
            output = Path(tmp) / "fixture.pdf"
            output.write_bytes(pdf)
            if shutil.which("pdftotext"):
                extracted = subprocess.check_output(
                    ["pdftotext", str(output), "-"], text=True
                )
                assert all(f"END-MARKER-{i:02d}" in extracted for i in range(30))
                print("Independent PDF text extraction verified all 30 sections.")
        with service(db, env, "--f24-pdf") as base:
            assert request(base, path, headers=headers(key)) == (200, pdf)
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE supervideodownloader_document_export_jobs_f24 SET pdf_sha256='invalid'"
                )
            assert request(base, path, headers=headers(key))[0] == 409
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, path, headers=headers(key))[0] == 401
    print(
        "F24 local PDF smoke passed: paginated bytes, replay, integrity, tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
