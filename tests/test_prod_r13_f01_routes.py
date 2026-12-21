"""Verify transfer status over HTTP with persisted credentials and transfers."""

import asyncio
import json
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
    TRANSFER_COLLECTION_PATH,
    TRANSFER_EVENTS_PATH,
    TRANSFER_LIST_PATH,
    mount_transfer_routes,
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


async def test_queue_through_mounted_route_and_read_location(tmp_path):
    secrets = ValidatedSecrets(signing_secret="s" * 32, encryption_key="e" * 32)
    database = tmp_path / "queue.db"
    auth = SqliteAuthRepository(database)
    try:
        operator = auth.issue_api_key(
            tenant_id="owner", actor_id="a", roles=["operator"]
        )[1]
        viewer = auth.issue_api_key(tenant_id="owner", actor_id="b", roles=["viewer"])[
            1
        ]
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                database, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )
        app = web.Application()
        mount_transfer_routes(app, ProdAuthGuard(auth, secrets), service)
        body = {"target_url": "https://example.com/archive", "total_bytes": 32}
        headers = {
            "Authorization": f"Bearer {operator}",
            "Idempotency-Key": "request-1",
        }
        async with TestClient(TestServer(app)) as client:

            async def submit(payload, credentials):
                return await client.post(
                    TRANSFER_COLLECTION_PATH, json=payload, headers=credentials
                )

            assert (await submit(body, {})).status == 401
            assert (
                await submit(body, headers | {"Authorization": f"Bearer {viewer}"})
            ).status == 403
            assert (await submit(body | {"tenant_id": "other"}, headers)).status == 400
            assert (await submit(body | {"total_bytes": True}, headers)).status == 400
            assert (
                await submit(body | {"target_url": "https://["}, headers)
            ).status == 400

            first = await submit(body, headers)
            replay = await submit(body, headers)
            assert first.status == replay.status == 201
            assert first.headers["Location"] == replay.headers["Location"]
            assert await first.json() == await replay.json()
            assert (await submit(body | {"total_bytes": 64}, headers)).status == 409
            read = await client.get(first.headers["Location"], headers=headers)
            assert read.status == 200
            assert (await read.json())["status"] == "queued"
            assert len(service.list_transfers(tenant_id="owner")) == 1
    finally:
        auth.close()


async def test_status_stream_updates_after_transition_and_stops_after_revocation(
    tmp_path,
):
    database = tmp_path / "events.db"
    auth = SqliteAuthRepository(database)
    secrets = ValidatedSecrets(signing_secret="s" * 32, encryption_key="e" * 32)

    async def next_event(response):
        assert (
            await asyncio.wait_for(response.content.readline(), 4) == b"event: status\n"
        )
        data = await asyncio.wait_for(response.content.readline(), 4)
        assert data.startswith(b"data: ")
        assert await response.content.readline() == b"\n"
        return json.loads(data[6:])

    try:
        key_id, token = auth.issue_api_key(
            tenant_id="owner", actor_id="operator", roles=["operator"]
        )
        _, other = auth.issue_api_key(
            tenant_id="other", actor_id="viewer", roles=["viewer"]
        )
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                database, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )
        _, transfer = service.create_transfer(
            tenant_id="owner",
            actor_id="operator",
            target_url="https://example.com/archive",
            total_bytes=32,
        )
        path = TRANSFER_EVENTS_PATH.format(transfer_id=transfer["id"])
        app = web.Application()
        mount_transfer_routes(app, ProdAuthGuard(auth, secrets), service)
        async with TestClient(TestServer(app)) as client:
            assert (await client.get(path)).status == 401
            assert (await client.get(path, headers={"X-API-Key": other})).status == 404
            async with client.get(path, headers={"X-API-Key": token}) as response:
                assert response.status == 200
                assert response.headers["Content-Type"] == "text/event-stream"
                initial = await next_event(response)
                assert (initial["status"], initial["version"]) == ("queued", 1)
                service.transition_transfer(
                    tenant_id="owner",
                    actor_id="operator",
                    transfer_id=transfer["id"],
                    expected_version=1,
                    target_status="negotiating_h3",
                )
                updated = await next_event(response)
                assert (updated["status"], updated["version"]) == ("negotiating_h3", 2)
                auth.revoke_api_key(key_id)
                assert await asyncio.wait_for(response.content.read(), 4) == b""
            assert (await client.get(path, headers={"X-API-Key": token})).status == 401
    finally:
        auth.close()


async def test_console_collection_queues_and_lists_only_owned_summaries(tmp_path):
    database = tmp_path / "collection.db"
    auth = SqliteAuthRepository(database)
    secrets = ValidatedSecrets(signing_secret="s" * 32, encryption_key="e" * 32)
    try:
        _, operator = auth.issue_api_key(
            tenant_id="a", actor_id="a", roles=["operator"]
        )
        _, viewer = auth.issue_api_key(tenant_id="b", actor_id="b", roles=["viewer"])
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                database, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )
        app = web.Application()
        mount_transfer_routes(app, ProdAuthGuard(auth, secrets), service)
        headers = {"X-API-Key": operator, "Idempotency-Key": "console-1"}
        async with TestClient(TestServer(app)) as client:
            assert (await client.get(TRANSFER_LIST_PATH)).status == 401
            create = await client.post(
                TRANSFER_LIST_PATH,
                headers=headers,
                json={"target_url": "https://example.com/archive", "total_bytes": 8},
            )
            assert create.status == 201
            receipt = await create.json()
            owner = await client.get(TRANSFER_LIST_PATH, headers=headers)
            assert owner.status == 200
            assert await owner.json() == {
                "items": [
                    {
                        **receipt,
                        "protocol": "http3_quic",
                        "degraded_fallback_used": False,
                    }
                ],
                "limit": 100,
            }
            other = await client.get(TRANSFER_LIST_PATH, headers={"X-API-Key": viewer})
            assert other.status == 200
            assert (await other.json())["items"] == []
    finally:
        auth.close()
