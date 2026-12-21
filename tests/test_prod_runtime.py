"""Exercise application startup through a real local HTTP listener."""

import sqlite3
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from core.prod_platform.runtime import create_application


async def test_start_migrates_before_serving(tmp_path: Path) -> None:
    database = tmp_path / "runtime.db"
    for _ in range(2):
        async with TestClient(TestServer(create_application(database))) as client:
            response = await client.get("/healthz")
            assert response.status == 200
            assert response.headers["Cache-Control"] == "no-store"
            assert await response.json() == {"status": "ok"}
        with sqlite3.connect(database) as connection:
            row = connection.execute(
                "SELECT name FROM sqlite_schema WHERE name = 'svd_auth_api_keys'"
            ).fetchone()
            assert row == ("svd_auth_api_keys",)


async def test_start_rejects_invalid_database(tmp_path: Path) -> None:
    runner = web.AppRunner(create_application(tmp_path))
    try:
        with pytest.raises(sqlite3.OperationalError):
            await runner.setup()
        assert not runner.sites
    finally:
        await runner.cleanup()
