"""Verify the console shell is available through the shared HTTP runtime."""

from aiohttp.test_utils import TestClient, TestServer

from core.prod_batch9.ui_console import MOUNT_PATH, mount_batch9_console
from core.prod_platform.runtime import create_application


async def test_batch9_console_is_mounted_with_private_browser_headers(tmp_path):
    app = create_application(tmp_path / "console.db")
    mount_batch9_console(app)
    async with TestClient(TestServer(app)) as client:
        response = await client.get(MOUNT_PATH)
        assert response.status == 200
        assert response.content_type == "text/html"
        assert response.headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        page = await response.text()
        assert "Idempotency-Key" in page
        assert 'type="password"' in page
        assert "createF01Button" in page
        assert 'id="f01Queued"' in page
        assert 'id="cancelF01Button" disabled' in page
