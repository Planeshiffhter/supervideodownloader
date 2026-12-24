"""Exercise application startup through a real local HTTP listener."""

import json
import socket
import sqlite3
from contextlib import closing
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen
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
        with closing(sqlite3.connect(database)) as connection:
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


def test_serve_command_starts_and_stops_http_process(tmp_path: Path) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    path = tmp_path / "cli.db"
    command = [
        sys.executable,
        "-m",
        "core.prod_platform",
        "serve",
        "--database",
        str(path),
        "--port",
        str(port),
    ]
    with subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    ) as child:
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with urlopen(
                        f"http://127.0.0.1:{port}/healthz", timeout=1
                    ) as resource:
                        assert resource.status == 200
                        assert json.load(resource) == {"status": "ok"}
                    break
                except URLError:
                    if child.poll() is not None or time.monotonic() >= deadline:
                        pytest.fail("The production HTTP process did not become ready.")
                    time.sleep(0.05)
            assert path.exists()
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def test_requesting_uninstalled_f01_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    # Also check this contract on composed builds, where the feature is installed.
    monkeypatch.setitem(sys.modules, "core.prod_batch9.f01_runtime", None)
    database = tmp_path / "uninstalled.db"
    assert main(["serve", "--database", str(database), "--f01-console"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F01 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f02_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch9.f02_runtime", None)
    database = tmp_path / "uninstalled-f02.db"
    assert main(["serve", "--database", str(database), "--f02-api"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F02 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f14_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch11.f14_runtime", None)
    database = tmp_path / "uninstalled-f14.db"
    assert main(["serve", "--database", str(database), "--f14-search"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F14 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f11_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch11.f11_runtime", None)
    database = tmp_path / "uninstalled-f11.db"
    assert main(["serve", "--database", str(database), "--f11-usage"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F11 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f20_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch12.f20_runtime", None)
    database = tmp_path / "uninstalled-f20.db"
    assert main(["serve", "--database", str(database), "--f20-billing"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F20 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f19_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch12.f19_runtime", None)
    database = tmp_path / "uninstalled-f19.db"
    assert main(["serve", "--database", str(database), "--f19-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F19 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f09_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch10.f09_runtime", None)
    database = tmp_path / "uninstalled-f09.db"
    assert main(["serve", "--database", str(database), "--f09-rebac"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F09 feature" in result.err
    assert not database.exists()


def test_requesting_uninstalled_f22_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch13.f22_runtime", None)
    database = tmp_path / "uninstalled-f22.db"
    assert main(["serve", "--database", str(database), "--f22-collab"]) == 1
    assert "requires a build containing the F22 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f05_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch9.f05_runtime", None)
    database = tmp_path / "uninstalled-f05.db"
    assert main(["serve", "--database", str(database), "--f05-rpc"]) == 1
    assert "requires a build containing the F05 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f23_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch13.f23_runtime", None)
    database = tmp_path / "uninstalled-f23.db"
    assert main(["serve", "--database", str(database), "--f23-analytics"]) == 1
    assert "requires a build containing the F23 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f24_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch13.f24_runtime", None)
    database = tmp_path / "uninstalled-f24.db"
    assert main(["serve", "--database", str(database), "--f24-pdf"]) == 1
    assert "requires a build containing the F24 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f25_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch13.f25_runtime", None)
    database = tmp_path / "uninstalled-f25.db"
    assert main(["serve", "--database", str(database), "--f25-flags"]) == 1
    assert "requires a build containing the F25 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f26_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch14.f26_runtime", None)
    database = tmp_path / "uninstalled-f26.db"
    assert main(["serve", "--database", str(database), "--f26-review"]) == 1
    assert "requires a build containing the F26 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f27_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch14.f27_runtime", None)
    database = tmp_path / "uninstalled-f27.db"
    assert main(["serve", "--database", str(database), "--f27-audit"]) == 1
    assert "requires a build containing the F27 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f28_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch14.f28_runtime", None)
    database = tmp_path / "uninstalled-f28.db"
    assert main(["serve", "--database", str(database), "--f28-context"]) == 1
    assert "requires a build containing the F28 feature" in capsys.readouterr().err
    assert not database.exists()


def test_requesting_uninstalled_f29_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch14.f29_runtime", None)
    database = tmp_path / "uninstalled-f29.db"
    assert main(["serve", "--database", str(database), "--f29-preview"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F29 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f30_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch14.f30_runtime", None)
    database = tmp_path / "uninstalled-f30.db"
    assert main(["serve", "--database", str(database), "--f30-preview"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F30 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f31_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch15.f31_runtime", None)
    database = tmp_path / "uninstalled-f31.db"
    assert main(["serve", "--database", str(database), "--f31-integrity"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F31 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f32_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch15.f32_runtime", None)
    database = tmp_path / "uninstalled-f32.db"
    assert main(["serve", "--database", str(database), "--f32-preview"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F32 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f33_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch15.f33_runtime", None)
    database = tmp_path / "uninstalled-f33.db"
    assert main(["serve", "--database", str(database), "--f33-i18n"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F33 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f34_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch15.f34_runtime", None)
    database = tmp_path / "uninstalled-f34.db"
    assert main(["serve", "--database", str(database), "--f34-pwa"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F34 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f35_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch15.f35_runtime", None)
    database = tmp_path / "uninstalled-f35.db"
    assert main(["serve", "--database", str(database), "--f35-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F35 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f45_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch1.f45_runtime", None)
    database = tmp_path / "uninstalled-f45.db"
    assert main(["serve", "--database", str(database), "--f45-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F45 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f46_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch2.f46_runtime", None)
    database = tmp_path / "uninstalled-f46.db"
    assert main(["serve", "--database", str(database), "--f46-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F46 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f47_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch2.f47_runtime", None)
    database = tmp_path / "uninstalled-f47.db"
    assert main(["serve", "--database", str(database), "--f47-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F47 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f48_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch2.f48_runtime", None)
    database = tmp_path / "uninstalled-f48.db"
    assert main(["serve", "--database", str(database), "--f48-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F48 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f49_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch2.f49_runtime", None)
    database = tmp_path / "uninstalled-f49.db"
    assert main(["serve", "--database", str(database), "--f49-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F49 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f50_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch2.f50_runtime", None)
    database = tmp_path / "uninstalled-f50.db"
    assert main(["serve", "--database", str(database), "--f50-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F50 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f51_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch3.f51_runtime", None)
    database = tmp_path / "uninstalled-f51.db"
    assert main(["serve", "--database", str(database), "--f51-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F51 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f52_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch3.f52_runtime", None)
    database = tmp_path / "uninstalled-f52.db"
    assert main(["serve", "--database", str(database), "--f52-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F52 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f53_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch3.f53_runtime", None)
    database = tmp_path / "uninstalled-f53.db"
    assert main(["serve", "--database", str(database), "--f53-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F53 feature" in result.err
    assert result.out == ""
    assert not database.exists()


def test_requesting_uninstalled_f54_is_not_a_health_only_fallback(
    tmp_path, monkeypatch, capsys
):
    from core.prod_platform.__main__ import main

    monkeypatch.setitem(sys.modules, "core.prod_batch3.f54_runtime", None)
    database = tmp_path / "uninstalled-f54.db"
    assert main(["serve", "--database", str(database), "--f54-review"]) == 1
    result = capsys.readouterr()
    assert "requires a build containing the F54 feature" in result.err
    assert result.out == ""
    assert not database.exists()
