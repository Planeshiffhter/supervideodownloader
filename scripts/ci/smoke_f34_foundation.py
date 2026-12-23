"""Actual local browser public shell cache and preference replay."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch15.f34_runtime import BASE, SHELL
from core.prod_batch15.f34_offline_pwa_push import OfflinePwaPushService
from core.prod_batch15.repositories import Batch15SqliteDatabase
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_browser import evaluate, until


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f34-") as tmp:
        db = Path(tmp) / "prefs.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="operator", roles=["operator"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["operator"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="operator", roles=["operator"]
            )
        with service(db, env, "--f34-pwa") as base:
            page = QWebEnginePage()
            page.load(QUrl(base + SHELL))
            until(page, "typeof byId==='function' && !!byId('connect')")
            until(page, "!!navigator.serviceWorker.controller", seconds=15)
            evaluate(
                page,
                "window.cachePaths=null;caches.open('svd-f34-public-shell-v1').then(c=>c.keys()).then(keys=>window.cachePaths=keys.map(k=>new URL(k.url).pathname).sort())",
            )
            until(page, "Array.isArray(window.cachePaths)")
            assert evaluate(page, "JSON.stringify(window.cachePaths)") == json.dumps(
                sorted(
                    [
                        SHELL,
                        SHELL + "app.js",
                        SHELL + "style.css",
                        SHELL + "manifest.json",
                    ]
                ),
                separators=(",", ":"),
            )
            evaluate(
                page,
                f"byId('key').value={json.dumps(key)};byId('device').value='fixture';byId('connect').requestSubmit()",
            )
            until(page, "byId('notice').textContent==='Connected'")
            evaluate(
                page,
                "byId('density').value='compact';byId('queue').click();window.realFetch=window.fetch;window.fetch=async()=>{throw new Error('fixture offline')};byId('sync').click()",
            )
            until(
                page,
                "byId('notice').textContent.startsWith('Offline;') && !byId('sync').disabled",
            )
            evaluate(
                page,
                "window.fetch=async (...args)=>{const response=await window.realFetch(...args);throw new Error('fixture lost response')};byId('sync').click()",
            )
            until(
                page,
                "byId('notice').textContent.startsWith('Offline;') && !byId('sync').disabled",
            )
            evaluate(page, "window.fetch=window.realFetch;byId('sync').click()")
            until(page, "byId('notice').textContent==='Preference synced'")
            assert evaluate(
                page,
                "byId('summary').textContent.includes('compact; sequence: 1') && byId('key').value==='' && localStorage.length===0 && sessionStorage.length===0",
            )
            svc = OfflinePwaPushService(
                Batch15SqliteDatabase(db, signing_secret="s" * 32)
            )
            doc = svc.list_cursors("a")[0]
            assert doc["last_seq"] == 1 and doc["version"] == 2

            def post(path, credential, body, idem):
                return request(
                    base,
                    path,
                    headers={
                        "X-API-Key": credential,
                        "Content-Type": "application/json",
                        "Idempotency-Key": idem,
                    },
                    body=body,
                )

            payload = {
                "client_seq": 1,
                "expected_version": 2,
                "operations": [{"op": "set_sort", "value": "name"}],
            }
            assert (
                post(
                    BASE + "/" + doc["cursor_id"] + "/sync", other, payload, "foreign"
                )[0]
                == 404
            )
            assert (
                post(
                    BASE + "/" + doc["cursor_id"] + "/sync", foreign, payload, "foreign"
                )[0]
                == 404
            )
            code, raw = post(
                BASE + "/" + doc["cursor_id"] + "/draft-alert",
                key,
                {"title": "Fixture", "body": "Local draft"},
                "draft",
            )
            assert (
                code == 201
                and json.loads(raw)["status"] == "local_draft"
                and not json.loads(raw)["push_delivered"]
            )
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            evaluate(
                page,
                "byId('density').value='comfortable';byId('queue').click();byId('sync').click()",
            )
            until(page, "byId('notice').textContent==='Access denied'")
            assert evaluate(
                page, "byId('summary').textContent==='' && byId('panel').hidden"
            )
        # Listener has stopped. The service worker must supply the public shell
        # without restoring private state or queued preferences.
        page.load(QUrl(base + SHELL))
        until(
            page,
            "typeof byId==='function' && byId('notice').textContent==='Not connected'",
            seconds=15,
        )
        assert evaluate(page, "byId('panel').hidden && byId('key').value===''")
        page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert app is not None
    print(
        "F34 real browser smoke passed: offline public shell, queued retry after lost response, one sequence advance, tenant/actor isolation, local alert draft and revocation."
    )


if __name__ == "__main__":
    main()
