"""HTTP queue contract and cancellation with persisted tenant credentials."""

from contextlib import closing
import sqlite3

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch9.f02_runtime import configure_f02
from core.prod_batch9.f02_routes import (
    FETCH_COLLECTION,
    FETCH_STATUS,
    FETCH_CANCEL,
    FETCH_EVENTS,
)
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.repositories import Batch9SqliteDatabase, blake2b_256_hex


async def read_snapshot(response):
    import asyncio
    import json

    async with asyncio.timeout(2):
        while line := await response.content.readline():
            if line.startswith(b"data: "):
                return json.loads(line[6:])
    raise AssertionError("No snapshot")


BODY = {
    "source_url": "https://models.example.com/data.bin",
    "dataset_name": "fixture",
    "total_bytes": 10,
    "chunk_size_bytes": 4,
    "expected_blake2b_256": blake2b_256_hex(b"abcdefghij"),
}


async def test_f02_mounted_queue_auth_idempotency_and_cancellation(
    tmp_path, monkeypatch
):
    database = tmp_path / "http-queue.db"
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    with closing(SqliteAuthRepository(database)) as auth:
        operator = auth.issue_api_key(
            tenant_id="tenant", actor_id="operator", roles=["operator"]
        )[1]
        viewer = auth.issue_api_key(
            tenant_id="tenant", actor_id="viewer", roles=["viewer"]
        )[1]
        foreign = auth.issue_api_key(
            tenant_id="other", actor_id="other", roles=["operator"]
        )[1]

    credentials = {
        "Authorization": f"Bearer {operator}",
        "Idempotency-Key": "fixture-job",
    }
    view = {"Authorization": f"Bearer {viewer}"}
    other = {"Authorization": f"Bearer {foreign}"}
    app = web.Application()
    configure_f02(app, database)
    async with TestClient(TestServer(app)) as client:
        assert (await client.post(FETCH_COLLECTION, json=BODY)).status == 401
        assert (
            await client.post(FETCH_COLLECTION, json=BODY, headers=view)
        ).status == 403
        for invalid in (
            {"tenant_id": "other"},
            {"chunk_size_bytes": True},
            {"source_url": BODY["source_url"] + "?token=fixture"},
            {"source_url": "https://["},
            {"expected_blake2b_256": "bad"},
            {"expected_blake3": "0" * 64},
            {"total_bytes": 1_000_000, "chunk_size_bytes": 1},
        ):
            bad = await client.post(
                FETCH_COLLECTION, json=BODY | invalid, headers=credentials
            )
            assert bad.status == 400
        created = await client.post(FETCH_COLLECTION, json=BODY, headers=credentials)
        assert created.status == 201
        result = await created.json()
        assert result["status"] == "queued"
        assert result["version"] == 1
        assert result["bytes_verified"] == 0
        assert "payload" not in result and "source_url" not in result
        status_path = FETCH_STATUS.format(fetch_id=result["id"])
        cancel_path = FETCH_CANCEL.format(fetch_id=result["id"])
        assert created.headers["Location"] == status_path
        replay = await client.post(FETCH_COLLECTION, json=BODY, headers=credentials)
        assert await replay.json() == result
        conflict = await client.post(
            FETCH_COLLECTION,
            json=BODY | {"dataset_name": "different"},
            headers=credentials,
        )
        assert conflict.status == 409
        assert (await client.get(status_path, headers=other)).status == 404
        status = await client.get(status_path, headers=view)
        assert status.headers["Cache-Control"] == "no-store"
        assert await status.json() == result
        listed = await client.get(FETCH_COLLECTION, headers=view)
        assert (await listed.json())["items"] == [result]
        listed_other = await client.get(FETCH_COLLECTION, headers=other)
        assert (await listed_other.json())["items"] == []

        for credentials2, code in ((view, 403), (other, 404)):
            denied = await client.post(
                cancel_path, json={"expected_version": 1}, headers=credentials2
            )
            assert denied.status == code
        stale = await client.post(
            cancel_path, json={"expected_version": 2}, headers=credentials
        )
        assert stale.status == 409
        cancelled = await client.post(
            cancel_path, json={"expected_version": 1}, headers=credentials
        )
        assert cancelled.status == 200
        assert (await cancelled.json())["status"] == "cancelled"
        assert (await (await client.get(status_path, headers=view)).json())[
            "status"
        ] == "cancelled"


def test_cancel_rollback_and_terminal_write_protection(tmp_path):
    db = Batch9SqliteDatabase(
        tmp_path / "cancel.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = ResumableBlake3FetcherService(db)
    identity = {"tenant_id": "tenant", "actor_id": "operator"}
    _, job = svc.create_fetch(**identity, **BODY)
    args = dict(**identity, fetch_id=job["id"], expected_version=job["version"])
    with db.connect() as conn:
        conn.execute("""
            CREATE TRIGGER fail_cancel_event BEFORE INSERT ON svd_b9_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT, 'forced cancellation outbox failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError):
        svc.update_backpressure(**args, status="cancelled")
    assert svc.get_fetch(tenant_id="tenant", fetch_id=job["id"])["status"] == "queued"
    with db.connect() as conn:
        conn.execute("DROP TRIGGER fail_cancel_event")
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b9_usage_ledger WHERE operation = 'update_backpressure'"
            ).fetchone()[0]
            == 0
        )
    stopped = svc.update_backpressure(**args, status="cancelled")
    from core.prod_batch9.repositories import DomainValidationError

    with pytest.raises(DomainValidationError):
        svc.update_backpressure(
            **(args | {"expected_version": stopped["version"]}), status="queued"
        )


async def test_authenticated_queue_operator_worker_and_progress_share_database(
    tmp_path, monkeypatch
):
    import os
    from blake3 import blake3
    from core.prod_batch9 import f02_resumable_blake3 as feature
    from core.prod_batch9.f02_worker import run_one

    database = tmp_path / "shared-queue.db"
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    with closing(SqliteAuthRepository(database)) as auth:
        key = auth.issue_api_key(
            tenant_id="tenant", actor_id="operator", roles=["operator"]
        )[1]
    headers = {"Authorization": f"Bearer {key}", "Idempotency-Key": "worker-flow"}
    calls = []

    class Reader:
        def __init__(self, url, *, total_bytes, etag):
            assert url == BODY["source_url"] and total_bytes == 10 and etag == '"v1"'

        def __call__(self, url, offset, length):
            assert url == BODY["source_url"]
            calls.append((offset, length))
            return b"abcdefghij"[offset : offset + length]

    monkeypatch.setattr(feature, "ApprovedHttpsRangeReader", Reader)
    app = web.Application()
    configure_f02(app, database)
    async with TestClient(TestServer(app)) as client:
        body = BODY.copy()
        body.pop("expected_blake2b_256")
        body["expected_blake3"] = blake3(b"abcdefghij").hexdigest()
        response = await client.post(FETCH_COLLECTION, json=body, headers=headers)
        assert response.status == 201
        job = await response.json()
        detail = FETCH_STATUS.format(fetch_id=job["id"])
        storage = tmp_path / "private"
        storage.mkdir(mode=0o700)
        storage.chmod(0o700)
        worker_service = ResumableBlake3FetcherService(
            Batch9SqliteDatabase(
                database, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )
        args = dict(
            tenant_id="tenant",
            fetch_id=job["id"],
            approved_url=BODY["source_url"],
            etag='"v1"',
            output_dir=storage,
        )
        if os.name != "posix":
            with pytest.raises(OSError):
                run_one(worker_service, **args, expected_version=job["version"])
            assert not calls
            return
        stream = await client.get(
            FETCH_EVENTS.format(fetch_id=job["id"]), headers=headers
        )
        assert await read_snapshot(stream) == job
        first = run_one(
            worker_service, **args, expected_version=job["version"], max_chunks=1
        )
        current = await (await client.get(detail, headers=headers)).json()
        assert (current["status"], current["version"], current["bytes_verified"]) == (
            "streaming",
            first["version"],
            4,
        )
        assert await read_snapshot(stream) == current
        final = run_one(worker_service, **args, expected_version=current["version"])
        current = await (await client.get(detail, headers=headers)).json()
        assert (current["status"], current["version"], current["bytes_verified"]) == (
            "completed",
            final["version"],
            10,
        )
        assert await read_snapshot(stream) == current
        assert "private_artifact" not in current
        stored = worker_service.get_fetch(tenant_id="tenant", fetch_id=job["id"])
        assert stored["payload"]["verified_artifact_blake3"] == body["expected_blake3"]
        assert (storage / final["private_artifact"]).read_bytes() == b"abcdefghij"
        assert calls == [(0, 4), (4, 4), (8, 2)]


async def test_status_stream_snapshot_restart_cancel_and_revocation(
    tmp_path, monkeypatch
):
    import asyncio
    from core.prod_batch9 import f02_routes

    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    monkeypatch.setattr(f02_routes, "_POLL_SECONDS", 0.01)
    monkeypatch.setattr(f02_routes, "_STREAM_SECONDS", 2)
    database = tmp_path / "stream.db"
    with closing(SqliteAuthRepository(database)) as auth:
        key_id, token = auth.issue_api_key(
            tenant_id="tenant", actor_id="operator", roles=["operator"]
        )
        _, foreign = auth.issue_api_key(
            tenant_id="other", actor_id="other", roles=["viewer"]
        )
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": "stream-job"}
    app = web.Application()
    configure_f02(app, database)

    async with TestClient(TestServer(app)) as client:
        job = await (
            await client.post(FETCH_COLLECTION, json=BODY, headers=headers)
        ).json()
        path = f02_routes.FETCH_EVENTS.format(fetch_id=job["id"])
        assert (await client.get(path)).status == 401
        assert (
            await client.get(path, headers={"Authorization": f"Bearer {foreign}"})
        ).status == 404
        assert (await client.head(path, headers=headers)).status == 405
        monkeypatch.setattr(f02_routes, "_STREAM_LIMIT", 1)
        stream = await client.get(path, headers=headers)
        assert stream.status == 200
        assert stream.headers["Cache-Control"] == "no-store"
        assert await read_snapshot(stream) == job
        excess = await client.get(path, headers=headers)
        assert excess.status == 429
        assert excess.headers["Retry-After"] == "5"
        await excess.read()
        stream.close()
        monkeypatch.setattr(f02_routes, "_STREAM_LIMIT", 32)
        resumed = await client.get(path, headers=headers | {"Last-Event-ID": "1"})
        assert await read_snapshot(resumed) == job
        cancelled = await client.post(
            FETCH_CANCEL.format(fetch_id=job["id"]),
            json={"expected_version": job["version"]},
            headers=headers,
        )
        assert await read_snapshot(resumed) == await cancelled.json()
        await asyncio.wait_for(resumed.read(), timeout=1)

        second = await (
            await client.post(
                FETCH_COLLECTION,
                json=BODY,
                headers=headers | {"Idempotency-Key": "second"},
            )
        ).json()
        stream = await client.get(
            f02_routes.FETCH_EVENTS.format(fetch_id=second["id"]), headers=headers
        )
        assert await read_snapshot(stream) == second
        with closing(SqliteAuthRepository(database)) as auth:
            auth.revoke_api_key(key_id)
        tail = await asyncio.wait_for(stream.content.read(), timeout=1)
        assert b"data:" not in tail
        assert (await client.get(path, headers=headers)).status == 401


async def test_canonical_collection_and_console_share_legacy_state(
    tmp_path, monkeypatch
):
    import json
    from pathlib import Path

    from core.prod_batch9.f02_console import MOUNT_PATH
    from core.prod_batch9.f02_routes import CANONICAL_COLLECTION

    contract = json.loads(
        (
            Path(__file__).resolve().parents[1] / "contracts/r13-f02.openapi.json"
        ).read_text()
    )
    assert contract["openapi"] == "3.1.0"
    assert set(contract["paths"]) == {
        CANONICAL_COLLECTION,
        CANONICAL_COLLECTION + "/{fetch_id}",
        CANONICAL_COLLECTION + "/{fetch_id}/cancel",
        CANONICAL_COLLECTION + "/{fetch_id}/events",
    }

    database = tmp_path / "canonical.db"
    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    with closing(SqliteAuthRepository(database)) as auth:
        _, key = auth.issue_api_key(
            tenant_id="tenant", actor_id="operator", roles=["operator"]
        )
    headers = {"Authorization": f"Bearer {key}", "Idempotency-Key": "canonical"}
    app = web.Application()
    configure_f02(app, database)
    async with TestClient(TestServer(app)) as client:
        page = await client.get(MOUNT_PATH)
        assert page.status == 200
        assert page.headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
        assert key not in await page.text()
        script = await client.get(MOUNT_PATH + "/console.js")
        assert script.status == 200
        assert CANONICAL_COLLECTION in await script.text()
        assert (await client.get(CANONICAL_COLLECTION)).status == 401
        legacy = await client.post(FETCH_COLLECTION, json=BODY, headers=headers)
        created = await legacy.json()
        assert set(created) == set(
            contract["components"]["schemas"]["FetchStatus"]["required"]
        )
        canonical = await client.post(CANONICAL_COLLECTION, json=BODY, headers=headers)
        assert canonical.status == 201
        assert await canonical.json() == created
        detail = CANONICAL_COLLECTION + "/" + created["id"]
        assert canonical.headers["Location"] == detail
        assert (await (await client.get(detail, headers=headers)).json()) == created
        assert (await (await client.get(CANONICAL_COLLECTION, headers=headers)).json())[
            "items"
        ] == [created]
        cancelled = await client.post(
            detail + "/cancel",
            headers=headers,
            json={"expected_version": created["version"]},
        )
        assert (await cancelled.json())["status"] == "cancelled"
        stream = await client.get(detail + "/events", headers=headers)
        assert (await read_snapshot(stream))["status"] == "cancelled"
