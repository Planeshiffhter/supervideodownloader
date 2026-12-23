"""Exercise authenticated local imports; no downloader or external contact."""

from contextlib import closing
from io import BytesIO

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import AuthConfigurationError, SqliteAuthRepository
from core.prod_batch12 import f19_runtime
from core.prod_batch12.f19_review_routes import ONBOARDINGS, IMPORTS, ITEMS
from core.prod_batch12.f19_local_import import MAX_IMPORT_BYTES
from core.prod_batch12.repositories import Batch12SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


async def test_authenticated_queue_and_replay(tmp_path, monkeypatch):
    db_path = tmp_path / "review.db"
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SVD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        f19_runtime.configure_f19(web.Application(), db_path)
    assert not db_path.exists()
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    apply_all_migrations(db_path)
    with closing(SqliteAuthRepository(db_path)) as auth:
        key_id, key = auth.issue_api_key(
            tenant_id="a", actor_id="one", roles=["operator"]
        )
        _, second = auth.issue_api_key(
            tenant_id="a", actor_id="two", roles=["operator"]
        )
        _, foreign = auth.issue_api_key(
            tenant_id="b", actor_id="one", roles=["operator"]
        )
        _, viewer = auth.issue_api_key(
            tenant_id="a", actor_id="viewer", roles=["viewer"]
        )
        _, session = auth.create_session(
            tenant_id="a", actor_id="one", roles=["operator"], signing_secret="s" * 32
        )
    h = {"X-API-Key": key, "Idempotency-Key": "onboarding"}
    other = {"X-API-Key": foreign}
    body = {"workspace_name": "fixture", "template_slug": "starter"}
    app = web.Application()
    f19_runtime.configure_f19(app, db_path)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(ONBOARDINGS)).status == 401
        assert (
            await client.get(ONBOARDINGS, headers={"Cookie": "svd_session=" + session})
        ).status == 200
        assert (
            await client.post(
                ONBOARDINGS,
                json=body,
                headers={
                    "Cookie": "svd_session=" + session,
                    "Idempotency-Key": "cookie",
                },
            )
        ).status == 403
        assert (
            await client.post(
                ONBOARDINGS,
                json=body,
                headers={"X-API-Key": viewer, "Idempotency-Key": "x"},
            )
        ).status == 403
        assert (
            await client.post(ONBOARDINGS, json=body, headers={"X-API-Key": key})
        ).status == 400
        res = await client.post(ONBOARDINGS, json=body, headers=h)
        assert res.status == 201 and res.headers["Cache-Control"] == "no-store"
        onb = await res.json()
        assert "audit_checksum" not in onb and "tenant_id" not in onb
        assert (
            await (await client.post(ONBOARDINGS, json=body, headers=h)).json() == onb
        )
        assert (
            await client.post(ONBOARDINGS, json=body, headers=h | {"X-API-Key": second})
        ).status == 409
        assert (
            await client.get(ONBOARDINGS + "/" + onb["id"], headers=other)
        ).status == 404
        assert (await client.get(ONBOARDINGS, headers=other)).status == 200
        assert (await (await client.get(ONBOARDINGS, headers=other)).json())[
            "items"
        ] == []
        imports = IMPORTS.format(onboarding_id=onb["id"])
        upload_h = h | {
            "Content-Type": "application/octet-stream",
            "Idempotency-Key": "export",
        }
        query = {"format": "idm_csv"}
        raw = b"URL,Title\nhttps://example.com/fixture,Fixture\nhttps://example.com/fixture,Duplicate\n"
        assert (
            await client.post(
                imports,
                params=query,
                data=BytesIO(b"x" * (MAX_IMPORT_BYTES + 1)),
                headers=upload_h,
            )
        ).status == 413
        assert (
            await client.post(
                imports,
                params=query,
                data=b"URL,Title\nhttps://example.com/fixture?secret=fixture,Unsafe\n",
                headers=upload_h,
            )
        ).status == 400
        assert (
            await client.post(
                imports, params=query | {"tenant": "b"}, data=raw, headers=upload_h
            )
        ).status == 400
        assert (await client.get(imports, headers=other)).status == 404
        assert (
            await client.post(
                imports,
                params=query,
                data=raw,
                headers=upload_h | {"X-API-Key": foreign},
            )
        ).status == 404
        res = await client.post(imports, params=query, data=raw, headers=upload_h)
        assert res.status == 201
        job = await res.json()
        assert job["queue_status"] == "review_required" and job["imported_count"] == 1
        assert "attestation_hmac" not in job and "source_url" not in job
        assert (
            await (
                await client.post(imports, params=query, data=raw, headers=upload_h)
            ).json()
            == job
        )
        assert (
            await client.post(
                imports,
                params=query,
                data=raw,
                headers=upload_h | {"X-API-Key": second},
            )
        ).status == 409
        items_path = ITEMS.format(job_id=job["id"])
        assert (await client.get(items_path, headers=other)).status == 404
        assert (
            await client.get(items_path, headers={"X-API-Key": viewer})
        ).status == 403
        result = await (await client.get(items_path, headers=h)).json()
        assert not result["download_started"] and result["items"] == [
            {
                "asset_url": "https://example.com/fixture",
                "item_index": 0,
                "review_status": "review_required",
                "title": "Fixture",
            }
        ]
        assert len((await (await client.get(imports, headers=h)).json())["items"]) == 1
        assert (
            await client.get(imports, params={"limit": "0"}, headers=h)
        ).status == 400
        db = Batch12SqliteDatabase(db_path)
        with closing(db.connect()) as conn, conn:
            assert (
                conn.execute("SELECT count(*) FROM svd_b12_f19_import_jobs").fetchone()[
                    0
                ]
                == 1
            )
            assert (
                conn.execute(
                    "SELECT count(*) FROM supervideodownloader_core_f02_state_f02"
                ).fetchone()[0]
                == 0
            )
            conn.execute(
                "UPDATE svd_b12_f19_import_items SET title='changed' WHERE job_id=?",
                (job["id"],),
            )
        assert (await client.get(items_path, headers=h)).status == 400
        with closing(SqliteAuthRepository(db_path)) as auth:
            auth.revoke_api_key(key_id)
        assert (await client.get(ONBOARDINGS, headers=h)).status == 401


async def test_console_static_assets_are_inert_and_no_store(tmp_path, monkeypatch):
    from core.prod_batch12.f19_review_console import WORKSPACE

    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    db_path = tmp_path / "console.db"
    apply_all_migrations(db_path)
    app = web.Application()
    f19_runtime.configure_f19(app, db_path)
    async with TestClient(TestServer(app)) as client:
        res = await client.get(WORKSPACE)
        assert res.status == 200
        assert res.headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
        html = await res.text()
        assert 'type="password"' in html and "No downloads start here" in html
        assert 'src="' + WORKSPACE + '/console.js"' in html
        res = await client.get(WORKSPACE + "/console.js")
        assert res.status == 200 and res.content_type == "application/javascript"
        script = await res.text()
        assert 'credentials:"omit"' in script and ".textContent = value" in script
        assert "innerHTML" not in script and "localStorage" not in script
        assert (await client.get(WORKSPACE + "/style.css")).status == 200
        assert (await client.post(WORKSPACE)).status == 405
        assert (await client.get(ONBOARDINGS)).status == 401
