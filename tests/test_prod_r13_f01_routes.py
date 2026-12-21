"""Verify transfer status over HTTP with persisted credentials and transfers."""

from pathlib import Path

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import (
    ProdAuthGuard,
    SqliteAuthRepository,
    ValidatedSecrets,
)
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.f01_transfer_routes import (
    TRANSFER_STATUS_PATH,
    mount_transfer_status,
)
from core.prod_batch9.repositories import Batch9SqliteDatabase


async def test_get_status_through_mounted_route(tmp_path: Path) -> None:
    secrets = ValidatedSecrets(signing_secret="s" * 32, encryption_key="e" * 32)
    database = tmp_path / "transfer.db"
    auth = SqliteAuthRepository(database)
    try:
        key = auth.issue_api_key(tenant_id="owner", actor_id="a", roles=["viewer"])[1]
        other = auth.issue_api_key(tenant_id="other", actor_id="b", roles=["viewer"])[1]
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                database, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )
        _, transfer = service.create_transfer(
            tenant_id="owner",
            actor_id="a",
            target_url="https://example.com/archive",
            total_bytes=16,
            stream_count=4,
        )
        app = web.Application()
        mount_transfer_status(app, ProdAuthGuard(auth, secrets), service)
        path = TRANSFER_STATUS_PATH.format(transfer_id=transfer["id"])
        async with TestClient(TestServer(app)) as client:
            anonymous = await client.get(path)
            assert anonymous.status == 401
            foreign = await client.get(
                path, headers={"Authorization": f"Bearer {other}"}
            )
            assert foreign.status == 404
            response = await client.get(
                path, headers={"Authorization": f"Bearer {key}"}
            )
            assert response.status == 200
            assert response.headers["Cache-Control"] == "no-store"
            assert await response.json() == {
                "id": transfer["id"],
                "status": "queued",
                "version": 1,
                "protocol": "http3_quic",
                "degraded_fallback_used": False,
            }
    finally:
        auth.close()
