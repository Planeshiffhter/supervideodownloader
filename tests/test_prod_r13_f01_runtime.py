"""Test the feature's real startup configuration and tenant-scoped queue."""

from contextlib import closing

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import AuthConfigurationError, SqliteAuthRepository
from core.prod_batch9.f01_runtime import configure_f01
from core.prod_batch9.f01_transfer_routes import TRANSFER_LIST_PATH


def test_f01_requires_service_secrets_before_opening_database(tmp_path, monkeypatch):
    monkeypatch.delenv("SVD_SIGNING_SECRET", raising=False)
    path = tmp_path / "missing.db"
    with pytest.raises(AuthConfigurationError, match="SVD_SIGNING_SECRET"):
        configure_f01(web.Application(), path)
    assert not path.exists()


async def test_startup_configuration_mounts_queue_using_database_credentials(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    path = tmp_path / "mounted.db"
    with closing(SqliteAuthRepository(path)) as repo:
        _, key = repo.issue_api_key(
            tenant_id="team", actor_id="operator", roles=["operator"]
        )
    app = web.Application()
    configure_f01(app, path)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(TRANSFER_LIST_PATH)).status == 401
        headers = {"X-API-Key": key, "Idempotency-Key": "request-1"}
        response = await client.post(
            TRANSFER_LIST_PATH,
            headers=headers,
            json={"target_url": "https://example.com/reference", "total_bytes": 16},
        )
        assert response.status == 201
        stored = await client.get(response.headers["Location"], headers=headers)
        assert stored.status == 200
        assert (await stored.json())["status"] == "queued"
