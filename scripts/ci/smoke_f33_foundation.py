"""Real local browser localization, per-key fallback and tenant access."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch15.f33_runtime import BASE, WORKSPACE
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_browser import evaluate, until


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f33-") as tmp:
        db = Path(tmp) / "locale.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, admin = auth.issue_api_key(
                tenant_id="a", actor_id="admin", roles=["admin"]
            )
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="viewer", roles=["viewer"]
            )

        def create(base, loc, messages, credential=admin):
            code, raw = request(
                base,
                BASE + "/bundles",
                headers={
                    "X-API-Key": credential,
                    "Content-Type": "application/json",
                    "Idempotency-Key": loc,
                },
                body={"locale": loc, "messages": messages},
            )
            return code, json.loads(raw)

        with service(db, env, "--f33-i18n") as base:
            assert create(base, "ar", {"workspace.status": "الحالة"})[0] == 201
            code, doc = create(
                base,
                "ar-EG",
                {
                    "workspace.title": "مساحة العمل <b>fixture</b>",
                    "private.hidden": "not exposed",
                },
            )
            assert code == 201 and doc["is_rtl"]
            assert create(base, "en", {"workspace.refresh": "Reload"})[0] == 201
            assert create(base, "bn", {"workspace.title": "বাংলা"}, key)[0] == 403
            code, raw = request(
                base, BASE + "/resolve?locale=ar-EG", headers={"X-API-Key": key}
            )
            result = json.loads(raw)
            assert (
                code == 200
                and result["source_locales"]["workspace.status"] == "ar"
                and "private.hidden" not in result["messages"]
            )
        with service(db, env, "--f33-i18n") as base:
            page = QWebEnginePage()
            page.load(QUrl(base + WORKSPACE))
            until(page, "typeof byId==='function' && !!byId('connect')")

            def connect(cred, loc):
                evaluate(
                    page,
                    f"byId('key').value={json.dumps(cred)};byId('locale').value={json.dumps(loc)};byId('connect').requestSubmit()",
                )
                until(page, "byId('notice').textContent==='Preview loaded'")

            connect(key, "ar-EG")
            assert evaluate(
                page,
                "document.documentElement.dir==='rtl' && document.documentElement.lang==='ar-EG' && byId('title').textContent.includes('<b>fixture</b>') && !byId('title').querySelector('b')",
            )
            assert evaluate(
                page,
                "byId('status').textContent==='الحالة' && byId('refresh').textContent==='Reload' && getComputedStyle(byId('panel')).direction==='rtl'",
            )
            assert evaluate(
                page,
                "byId('key').value==='' && localStorage.length===0 && sessionStorage.length===0",
            )
            connect(key, "ar-Latn")
            assert evaluate(
                page,
                "document.documentElement.dir==='ltr' && byId('status').textContent==='Download status'",
            )
            evaluate(page, "byId('disconnect').click()")
            until(page, "byId('panel').hidden && byId('title').textContent===''")
            connect(foreign, "ar-EG")
            assert evaluate(page, "byId('title').textContent==='Workspace'")
            connect(key, "ar-EG")
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            evaluate(page, "byId('refresh').click()")
            until(
                page,
                "byId('panel').hidden && byId('notice').textContent==='Access or locale unavailable'",
            )
            assert evaluate(
                page,
                "byId('title').textContent==='' && document.documentElement.dir==='ltr'",
            )
            page.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert app is not None
    print(
        "F33 real Qt browser preview passed: RTL, LTR script override, per-key fallback, inert translation, tenant isolation, restart, disconnect and revocation."
    )


if __name__ == "__main__":
    main()
