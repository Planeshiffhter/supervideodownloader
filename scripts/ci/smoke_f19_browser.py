"""Exercise F19 local review in a real browser on the shared loopback listener."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from app.services.prod_auth_guard import SqliteAuthRepository
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_browser import evaluate, until
from scripts.ci.smoke_f02_runtime import COLLECTION
from core.prod_batch12.f19_review_routes import ONBOARDINGS


def connect(page, key):
    evaluate(page, f"byId('key').value={json.dumps(key)}; byId('connect').click()")
    until(page, "!byId('controls').disabled")


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f19-browser-") as tmp:
        db = Path(tmp) / "review.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="fixture", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="other", actor_id="operator", roles=["operator"]
            )
        with service(db, env, "--f19-review", "--f02-api") as base:
            page = QWebEnginePage()
            page.load(QUrl(base + "/workspace/batch-12/f19"))
            until(page, "typeof byId === 'function' && !!byId('connect')")
            connect(page, key)
            until(page, "byId('status').textContent.startsWith('No workspaces')")
            evaluate(
                page,
                """
                byId('name').value='Browser fixture'; byId('create').click();
            """,
            )
            until(page, "byId('status').textContent === 'Workspace created.'")
            # Simulate loss after successful upload; retry the same logical operation.
            evaluate(
                page,
                """
                const fixture = new DataTransfer();
                fixture.items.add(new File(['URL,Title\\nhttps://example.com/fixture,<img src=x>\\nhttps://example.com/fixture,Duplicate\\n'], 'fixture.csv'));
                byId('file').files=fixture.files;
                const originalFetch = window.fetch;
                let loseResponse = true;
                window.fetch=async (...args)=>{
                    const response=await originalFetch(...args);
                    if (loseResponse && args[1]?.method==='POST') {
                        loseResponse=false; throw new Error('Simulated response loss');
                    }
                    return response;
                };
                byId('upload').click();
            """,
            )
            until(page, "byId('status').textContent==='Simulated response loss'")
            evaluate(page, "byId('upload').click()")
            until(page, "byId('items').rows.length===1")
            assert evaluate(
                page,
                "byId('items').textContent.includes('<img src=x>') && !byId('items').querySelector('img')",
            )
            assert evaluate(
                page, "byId('job').options.length===1 && byId('key').value===''"
            )
            headers = {"X-API-Key": key}
            code, raw = request(base, ONBOARDINGS, headers=headers)
            assert code == 200 and len(json.loads(raw)["items"]) == 1
            oid = json.loads(raw)["items"][0]["id"]
            code, raw = request(
                base, ONBOARDINGS + "/" + oid + "/imports", headers=headers
            )
            assert code == 200 and len(json.loads(raw)["items"]) == 1
            code, raw = request(base, COLLECTION, headers=headers)
            assert code == 200 and json.loads(raw)["items"] == []
            evaluate(page, "byId('disconnect').click()")
            until(
                page, "byId('items').rows.length===0 && byId('job').options.length===0"
            )
            connect(page, other)
            until(page, "byId('status').textContent.startsWith('No workspaces')")
            assert evaluate(
                page, "localStorage.length===0 && sessionStorage.length===0"
            )
            evaluate(page, "byId('disconnect').click()")
            connect(page, key)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            evaluate(page, "byId('refresh').click()")
            until(page, "byId('status').textContent.startsWith('Access denied')")
            assert evaluate(
                page, "byId('controls').disabled && byId('items').rows.length===0"
            )
            page.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            app.processEvents()
    print(
        "F19 browser smoke passed: review, retry, safe text, isolation, revocation and zero automatic jobs."
    )


if __name__ == "__main__":
    main()
