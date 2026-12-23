"""Local policy administration is admin-only; checks are bound to principal."""

from contextlib import closing

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import AuthConfigurationError, SqliteAuthRepository
from core.prod_batch10.f09_runtime import configure_f09
from core.prod_batch10.f09_routes import BASE, TUPLES, CHECK
from core.prod_platform.migrations import apply_all_migrations


async def test_authenticated_grant_revoke_self_check(tmp_path, monkeypatch):
    path = tmp_path / "policy.db"
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SVD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        configure_f09(web.Application(), path)
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    apply_all_migrations(path)
    with closing(SqliteAuthRepository(path)) as auth:
        _, admin = auth.issue_api_key(tenant_id="a", actor_id="admin", roles=["admin"])
        key_id, alice = auth.issue_api_key(
            tenant_id="a", actor_id="alice", roles=["viewer"]
        )
        _, bob = auth.issue_api_key(tenant_id="a", actor_id="bob", roles=["viewer"])
        _, foreign = auth.issue_api_key(
            tenant_id="b", actor_id="alice", roles=["admin"]
        )
        _, session = auth.create_session(
            tenant_id="a", actor_id="admin", roles=["admin"], signing_secret="s" * 32
        )
    h = {"X-API-Key": admin, "Idempotency-Key": "fixture"}

    def headers(key):
        return {"X-API-Key": key}

    app = web.Application()
    configure_f09(app, path)
    async with TestClient(TestServer(app)) as client:
        assert (await client.post(BASE, json={"namespace": "fixture"})).status == 401
        assert (
            await client.post(
                BASE, json={"namespace": "fixture"}, headers=headers(alice)
            )
        ).status == 403
        assert (
            await client.post(
                BASE,
                json={"namespace": "fixture"},
                headers={"Cookie": "svd_session=" + session},
            )
        ).status == 403
        assert (
            await client.post(
                BASE, json={"namespace": "fixture", "tenant_id": "b"}, headers=h
            )
        ).status == 400
        res = await client.post(BASE, json={"namespace": "fixture"}, headers=h)
        assert res.status == 201 and res.headers["Cache-Control"] == "no-store"
        policy = await res.json()
        assert (
            await (
                await client.post(BASE, json={"namespace": "fixture"}, headers=h)
            ).json()
            == policy
        )
        change = TUPLES.format(policy_id=policy["id"])
        check = CHECK.format(policy_id=policy["id"])
        query = {
            "object_ref": "video:fixture",
            "relation": "viewer",
            "min_revision": "1",
        }
        args = {
            "object_ref": "video:fixture",
            "relation": "viewer",
            "subject_ref": "user:alice",
            "active": True,
            "expected_version": 1,
        }
        assert (
            await client.post(change, json=args, headers=headers(foreign))
        ).status == 404
        assert (
            await client.post(change, json=args, headers=headers(alice))
        ).status == 403
        assert (
            await client.get(
                check,
                params=query | {"subject_ref": "user:alice"},
                headers=headers(bob),
            )
        ).status == 400
        assert (
            await (await client.get(check, params=query, headers=headers(alice))).json()
        )["allowed"] is False
        assert (await client.post(change, json=args, headers=h)).status == 200
        result = await (
            await client.get(check, params=query, headers=headers(alice))
        ).json()
        assert (
            result["allowed"]
            and not result["resource_access_authorized"]
            and not result["external_authzed_verified"]
        )
        assert (
            await (await client.get(check, params=query, headers=headers(bob))).json()
        )["allowed"] is False
        assert (
            await client.get(check, params=query, headers=headers(foreign))
        ).status == 404
        assert (await client.post(change, json=args, headers=h)).status == 409
        assert (
            await client.post(
                change, json=args | {"active": False, "expected_version": 2}, headers=h
            )
        ).status == 200
        result = await (
            await client.get(
                check, params=query | {"min_revision": "3"}, headers=headers(alice)
            )
        ).json()
        assert not result["allowed"] and result["zed_token"] == 3
        with closing(SqliteAuthRepository(path)) as auth:
            auth.revoke_api_key(key_id)
        assert (
            await client.get(check, params=query, headers=headers(alice))
        ).status == 401
