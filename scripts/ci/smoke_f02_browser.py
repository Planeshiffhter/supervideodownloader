"""Exercise the real F02 browser workspace against isolated loopback storage."""

import json
import os
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QCoreApplication, QEvent, QEventLoop, QTimer, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from app.services.prod_auth_guard import SqliteAuthRepository
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_runtime import COLLECTION


def evaluate(page, script):
    loop = QEventLoop()
    results = []
    page.runJavaScript(script, lambda result: (results.append(result), loop.quit()))
    QTimer.singleShot(3000, loop.quit)
    loop.exec()
    if not results:
        raise RuntimeError("Browser evaluation timed out")
    return results[0]


def until(page, condition, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if evaluate(page, condition):
            return
        loop = QEventLoop()
        QTimer.singleShot(50, loop.quit)
        loop.exec()
    raise AssertionError("Browser state not reached: " + condition)


def connect(page, key):
    evaluate(
        page,
        f"document.querySelector('#credential').value = {json.dumps(key)};"
        "document.querySelector('#connect').requestSubmit()",
    )
    until(page, "document.querySelector('#message').textContent === 'Connected'")


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f02-browser-") as fixture:
        db = Path(fixture) / "fixture.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, key = auth.issue_api_key(
                tenant_id="test", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="viewer", roles=["viewer"]
            )
        with service(db, env, "--f02-api") as base:
            page = QWebEnginePage()
            page.load(QUrl(base + "/workspace/batch-9/f02"))
            until(
                page,
                "!!document.querySelector('#connect') && typeof startWatch === 'function'",
            )
            connect(page, key)
            until(page, "!document.querySelector('#empty').hidden")
            evaluate(
                page,
                """
              const form = document.querySelector('#queue');
              form.elements.source_url.value = 'https://models.example.com/reference';
              form.elements.dataset_name.value = 'Browser fixture';
              form.elements.total_bytes.value = '3';
              form.elements.expected_blake3.value = '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85';
              // Lose the first successful response after the server persists it.
              const realFetch = window.fetch;
              let lose = true;
              window.fetch = async (...args) => {
                const result = await realFetch(...args);
                if (lose && args[1]?.method === 'POST') {
                  lose = false; throw new Error('Simulated response loss');
                }
                return result;
              };
              form.requestSubmit();
            """,
            )
            until(
                page,
                "document.querySelector('#message').textContent.includes('Simulated response loss')",
            )
            evaluate(page, "document.querySelector('#queue').requestSubmit()")
            until(
                page,
                "document.querySelector('#message').textContent === 'Transfer queued'",
            )
            until(page, "document.querySelectorAll('#jobs tr').length === 1")
            headers = {"X-API-Key": key}
            code, payload = request(base, COLLECTION, headers=headers)
            assert code == 200 and len(json.loads(payload)["items"]) == 1
            evaluate(page, "document.querySelector('#jobs button').click()")
            until(
                page,
                "document.querySelector('#stream').textContent === 'Watching progress'",
            )
            evaluate(page, "document.querySelectorAll('#jobs button')[1].click()")
            until(
                page,
                "document.querySelector('#jobs').textContent.includes('cancelled')",
            )
            until(
                page,
                "document.querySelector('#stream').textContent === 'Transfer ended'",
            )
            evaluate(page, "document.querySelector('#disconnect').click()")
            until(page, "document.querySelector('#jobs').children.length === 0")
            connect(page, other)
            until(
                page,
                "document.querySelector('#jobs').children.length === 0 && !document.querySelector('#empty').hidden",
            )
            assert evaluate(
                page, "localStorage.length === 0 && sessionStorage.length === 0"
            )
            evaluate(page, "document.querySelector('#disconnect').click()")
            page.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            app.processEvents()
    print(
        "F02 browser smoke passed: queue retry, progress, cancellation, sign-out, tenant isolation."
    )


if __name__ == "__main__":
    main()
