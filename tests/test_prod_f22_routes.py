"""Mounted tenant-shared collaboration API authorization and version tests."""

from contextlib import closing

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from app.services.prod_auth_guard import AuthConfigurationError, SqliteAuthRepository
from core.prod_platform.migrations import apply_all_migrations
from core.prod_batch13.f22_routes import COLLECTION
from core.prod_batch13.f22_runtime import configure_f22


async def test_tenant_shared_edit_and_presence(tmp_path, monkeypatch):
    path = tmp_path / "collab.db"
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SVD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        configure_f22(web.Application(), path)
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    apply_all_migrations(path)
    with closing(SqliteAuthRepository(path)) as auth:
        _, alice = auth.issue_api_key(
            tenant_id="a", actor_id="alice", roles=["operator"]
        )
        _, bob = auth.issue_api_key(tenant_id="a", actor_id="bob", roles=["operator"])
        key_id, viewer = auth.issue_api_key(
            tenant_id="a", actor_id="viewer", roles=["viewer"]
        )
        _, foreign = auth.issue_api_key(
            tenant_id="b", actor_id="alice", roles=["operator"]
        )

    def h(key, idem="create"):
        return {"X-API-Key": key, "Idempotency-Key": idem}

    app = web.Application()
    configure_f22(app, path)
    async with TestClient(TestServer(app)) as client:
        body = {
            "room_slug": "fixture",
            "title": "fixture",
            "initial_state": {},
            "max_concurrent_editors": 2,
        }
        assert (await client.post(COLLECTION, json=body)).status == 401
        assert (
            await client.post(COLLECTION, json=body, headers=h(viewer))
        ).status == 403
        res = await client.post(COLLECTION, json=body, headers=h(alice))
        assert res.status == 201 and res.headers["Cache-Control"] == "no-store"
        doc = await res.json()
        url = COLLECTION + "/" + doc["doc_id"]
        assert (await client.get(url, headers=h(foreign))).status == 404
        assert (await client.get(url, headers=h(viewer))).status == 200
        edit = {
            "operations": [{"key": "note", "clock": 1, "value": "A"}],
            "expected_version": 1,
        }
        assert (
            await client.post(url + "/delta", json=edit, headers=h(viewer, "delta"))
        ).status == 403
        res = await client.post(url + "/delta", json=edit, headers=h(alice, "delta"))
        assert res.status == 200
        first = await res.json()
        assert first["version"] == 2
        assert (
            await (
                await client.post(url + "/delta", json=edit, headers=h(alice, "delta"))
            ).json()
            == first
        )
        assert (
            await client.post(url + "/delta", json=edit, headers=h(bob, "conflict"))
        ).status == 409
        edit2 = {
            "operations": [{"key": "note", "clock": 1, "value": "B"}],
            "expected_version": 2,
        }
        spoof = {
            "operations": [{"key": "note", "clock": 2, "value": "x", "actor": "alice"}],
            "expected_version": 2,
        }
        assert (
            await client.post(url + "/delta", json=spoof, headers=h(bob, "spoof"))
        ).status == 400
        res = await client.post(url + "/delta", json=edit2, headers=h(bob, "delta2"))
        assert res.status == 200 and (await res.json())["state"]["note"]["value"] == "B"
        for key in (alice, bob):
            assert (
                await client.post(
                    url + "/presence",
                    json={"cursor": {"offset": 1}, "lamport_clock": 1},
                    headers=h(key),
                )
            ).status == 200
        visible = await (await client.get(url, headers=h(viewer))).json()
        assert len(visible["active_editors"]) == 2
        with closing(SqliteAuthRepository(path)) as auth:
            auth.revoke_api_key(key_id)
        assert (await client.get(url, headers=h(viewer))).status == 401
