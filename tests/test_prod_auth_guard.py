"""Positive and negative regression tests for app/services/prod_auth_guard.py."""

from __future__ import annotations

from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from app.services.prod_auth_guard import (
    AuthConfigurationError,
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
)

VALID_ENV = {
    "SVD_SIGNING_SECRET": "a-very-strong-production-signing-secret-32-chars",
    "SVD_ENCRYPTION_KEY": "a-very-strong-production-encrypt-key-32-chars-ok",
}


def test_load_validated_secrets_rejects_missing_or_weak() -> None:
    with pytest.raises(AuthConfigurationError):
        load_validated_secrets({})
    with pytest.raises(AuthConfigurationError):
        load_validated_secrets(
            {"SVD_SIGNING_SECRET": "short", "SVD_ENCRYPTION_KEY": "x" * 40}
        )
    with pytest.raises(AuthConfigurationError):
        load_validated_secrets(
            {"SVD_SIGNING_SECRET": "x" * 40, "SVD_ENCRYPTION_KEY": "short"}
        )

    cfg = load_validated_secrets(VALID_ENV)
    assert len(cfg.signing_secret) >= 32
    assert len(cfg.encryption_key) >= 32


def test_spoofed_headers_only_return_401_unauthenticated(tmp_path: Path) -> None:
    repo = SqliteAuthRepository(tmp_path / "auth.db")
    try:
        guard = ProdAuthGuard(repo, load_validated_secrets(VALID_ENV))
        req = make_mocked_request(
            "GET",
            "/api/v2/test",
            headers={
                "x-tenant-id": "tenant-a",
                "x-actor-id": "admin-spoof",
                "x-actor-roles": "owner,admin",
                "x-actor-permissions": "*",
            },
        )
        with pytest.raises(AuthGuardError) as exc_info:
            guard.authenticate_request(req, required_role="viewer")
        assert exc_info.value.status == 401
        assert exc_info.value.code == "UNAUTHENTICATED"
        resp = exc_info.value.to_response()
        assert resp.headers["Cache-Control"] == "no-store"
    finally:
        repo.close()


def test_api_key_auth_tenant_isolation_and_rbac(tmp_path: Path) -> None:
    repo = SqliteAuthRepository(tmp_path / "auth.db")
    try:
        guard = ProdAuthGuard(repo, load_validated_secrets(VALID_ENV))
        key_id, raw_key = repo.issue_api_key(
            tenant_id="tenant-a", actor_id="alice", roles=["operator"]
        )

        # Valid bearer API key passes for operator & viewer
        req_ok = make_mocked_request(
            "GET", "/api/v2/test", headers={"Authorization": f"Bearer {raw_key}"}
        )
        principal = guard.authenticate_request(
            req_ok, required_role="operator", target_tenant_id="tenant-a"
        )
        assert principal.tenant_id == "tenant-a"
        assert principal.actor_id == "alice"
        assert principal.auth_method == "api_key"
        assert principal.credential_id == key_id

        # X-API-Key header also works
        req_xkey = make_mocked_request(
            "GET", "/api/v2/test", headers={"X-API-Key": raw_key}
        )
        assert (
            guard.authenticate_request(req_xkey, required_role="viewer").actor_id
            == "alice"
        )

        # Mismatched x-tenant-id header fails closed with 403 TENANT_HEADER_MISMATCH
        req_hdr_mismatch = make_mocked_request(
            "GET",
            "/api/v2/test",
            headers={"Authorization": f"Bearer {raw_key}", "x-tenant-id": "tenant-b"},
        )
        with pytest.raises(AuthGuardError) as hdr_exc:
            guard.authenticate_request(req_hdr_mismatch, required_role="viewer")
        assert hdr_exc.value.status == 403
        assert hdr_exc.value.code == "TENANT_HEADER_MISMATCH"

        # Cross-tenant target fails closed with 403 TENANT_MISMATCH
        with pytest.raises(AuthGuardError) as tenant_exc:
            guard.authenticate_request(
                req_ok, required_role="viewer", target_tenant_id="tenant-b"
            )
        assert tenant_exc.value.status == 403
        assert tenant_exc.value.code == "TENANT_MISMATCH"

        # Insufficient role fails closed with 403 FORBIDDEN_ROLE even if spoofed role header is sent
        req_low_role = make_mocked_request(
            "POST",
            "/api/v2/test",
            headers={"Authorization": f"Bearer {raw_key}", "x-actor-roles": "owner"},
        )
        with pytest.raises(AuthGuardError) as role_exc:
            guard.authenticate_request(req_low_role, required_role="admin")
        assert role_exc.value.status == 403
        assert role_exc.value.code == "FORBIDDEN_ROLE"

        # Revoked API key returns 401
        repo.revoke_api_key(key_id)
        with pytest.raises(AuthGuardError) as rev_exc:
            guard.authenticate_request(req_ok, required_role="viewer")
        assert rev_exc.value.status == 401
    finally:
        repo.close()


def test_empty_roles_and_tampered_session_fail_closed(tmp_path: Path) -> None:
    repo = SqliteAuthRepository(tmp_path / "auth.db")
    try:
        secrets_cfg = load_validated_secrets(VALID_ENV)
        guard = ProdAuthGuard(repo, secrets_cfg)

        # Empty roles principal -> 403 FORBIDDEN_ROLE
        _, empty_role_key = repo.issue_api_key(
            tenant_id="tenant-a", actor_id="nobody", roles=[]
        )
        req_empty = make_mocked_request(
            "GET", "/api/v2/test", headers={"Authorization": f"Bearer {empty_role_key}"}
        )
        with pytest.raises(AuthGuardError) as empty_exc:
            guard.authenticate_request(req_empty, required_role="viewer")
        assert empty_exc.value.status == 403
        assert empty_exc.value.code == "FORBIDDEN_ROLE"

        # Valid signed session cookie passes; tampered signature returns 401
        sess_id, signed_tok = repo.create_session(
            tenant_id="tenant-a",
            actor_id="bob",
            roles=["admin"],
            signing_secret=secrets_cfg.signing_secret,
        )
        req_cookie = make_mocked_request(
            "GET", "/api/v2/test", headers={"Cookie": f"svd_session={signed_tok}"}
        )
        p = guard.authenticate_request(req_cookie, required_role="admin")
        assert p.actor_id == "bob"
        assert p.auth_method == "session"

        tampered = signed_tok[:-4] + "0000"
        req_tampered = make_mocked_request(
            "GET", "/api/v2/test", headers={"Cookie": f"svd_session={tampered}"}
        )
        with pytest.raises(AuthGuardError) as tamp_exc:
            guard.authenticate_request(req_tampered, required_role="viewer")
        assert tamp_exc.value.status == 401

        # Revoked session returns 401
        repo.revoke_session(sess_id)
        with pytest.raises(AuthGuardError) as rev_exc:
            guard.authenticate_request(req_cookie, required_role="viewer")
        assert rev_exc.value.status == 401
    finally:
        repo.close()


async def test_auth_guard_response_headers_in_aiohttp_app(tmp_path: Path) -> None:
    repo = SqliteAuthRepository(tmp_path / "auth_http.db")
    guard = ProdAuthGuard(repo, load_validated_secrets(VALID_ENV))
    app = web.Application()

    async def protected(request: web.Request) -> web.Response:
        try:
            principal = guard.authenticate_request(request, required_role="viewer")
        except AuthGuardError as exc:
            return exc.to_response()
        return web.json_response(
            {"actor": principal.actor_id}, headers={"Cache-Control": "no-store"}
        )

    app.router.add_get("/protected", protected)
    try:
        async with TestClient(TestServer(app)) as client:
            resp401 = await client.get(
                "/protected", headers={"x-tenant-id": "spoof", "x-actor-roles": "owner"}
            )
            assert resp401.status == 401
            assert resp401.headers["Cache-Control"] == "no-store"

            _, key = repo.issue_api_key(
                tenant_id="t1", actor_id="carol", roles=["viewer"]
            )
            resp200 = await client.get(
                "/protected", headers={"Authorization": f"Bearer {key}"}
            )
            assert resp200.status == 200
            assert resp200.headers["Cache-Control"] == "no-store"
            body = await resp200.json()
            assert body["actor"] == "carol"
    finally:
        repo.close()
