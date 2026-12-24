"""Local real browser and API, with synthetic queued records and no siblings."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch16.f38_runtime import BASE, SHELL
from core.prod_batch16.repositories import Batch16SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_browser import evaluate, until


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f38-") as tmp:
        db = Path(tmp) / "workspace.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
        state = Batch16SqliteDatabase(db, signing_secret="s" * 32)
        with state.use_connection() as conn:
            for ident, tenant in [("one", "a"), ("foreign", "b")]:
                conn.execute(
                    """INSERT INTO supervideodownloader_core_f01_state_f01
                (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,audit_checksum,created_at,updated_at)
                VALUES (?,?,?,'[]','[]','[]','queued','fixture','fixture','fixture')""",
                    (ident, tenant, "https://example.invalid/fixture"),
                )

        def call(base, path, cred, body=None):
            code, raw = request(
                base,
                path,
                headers={
                    "X-API-Key": cred,
                    "Content-Type": "application/json",
                    "Idempotency-Key": "fixture",
                },
                body=body,
            )
            return code, json.loads(raw)

        proposal = {
            "app_name": "<b>Fixture</b>",
            "base_url": "https://example.invalid",
            "enabled_modules": ["queue", "settings", "feeds"],
        }
        with service(db, env, "--f38-workspace") as base:
            code, doc = call(base, BASE, key, proposal)
            assert code == 201 and not doc["deployment_verified"]
            ident = doc["profile_id"]
            path = BASE + "/" + ident + "/bootstrap"
            assert (
                call(base, path, foreign)[0] == 404
                and call(base, path, other)[0] == 404
            )
            assert call(base, path, key)[1]["queue"]["transfer"]["counts"] == {
                "queued": 1
            }
            page = QWebEnginePage()
            page.load(QUrl(base + SHELL + "queue"))
            until(page, "typeof byId==='function'")
            evaluate(
                page,
                f"byId('profile').value={json.dumps(ident)};byId('key').value={json.dumps(key)};byId('connect').requestSubmit()",
            )
            until(page, "byId('notice').textContent==='Connected · local profile'")
            assert "queued 1" in evaluate(page, "byId('content').textContent")
            evaluate(page, "document.querySelector('[data-route=feeds]').click()")
            assert "Degraded mode" in evaluate(page, "byId('content').textContent")
            evaluate(page, "document.querySelector('[data-route=settings]').click()")
            assert "<b>Fixture</b>" in evaluate(page, "byId('content').textContent")
            assert evaluate(page, "byId('content').querySelector('b')===null")
            evaluate(
                page, "byId('theme').value='light';byId('preferences').requestSubmit()"
            )
            until(page, "byId('notice').textContent==='Preferences saved'")
            assert evaluate(page, "document.documentElement.dataset.theme") == "light"
            assert call(base, path, key)[1]["profile"]["theme_mode"] == "light"
            # Simulated lost request: no preference change; optimistic UI rolls back.
            evaluate(
                page,
                "window.realFetch=window.fetch;window.fetch=async()=>{throw new Error('fixture offline')};byId('theme').value='dark';byId('preferences').requestSubmit()",
            )
            until(page, "byId('notice').textContent.startsWith('Save failed')")
            assert evaluate(page, "document.documentElement.dataset.theme") == "light"
            evaluate(page, "window.fetch=window.realFetch")
            assert evaluate(
                page,
                "localStorage.length===0 && sessionStorage.length===0 && byId('key').value===''",
            )
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            evaluate(page, "byId('refresh').click()")
            until(page, "byId('notice').textContent==='Access unavailable'")
            assert evaluate(page, "byId('content').textContent") == "Not connected"
            page.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            app.processEvents()
        print(
            "F38 browser: standalone queue count, inert title, degraded route, saved theme, optimistic rollback, isolation and revocation."
        )


if __name__ == "__main__":
    main()
