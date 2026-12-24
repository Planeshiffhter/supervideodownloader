"""Real browser plus operator watch-folder smoke for held private intake."""

import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QApplication
from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch3.repositories import Batch3SqliteDatabase
from core.prod_batch3.f52_runtime import BASE
from core.prod_batch3.f52_ui import SHELL
from core.prod_platform.migrations import apply_all_migrations
from scripts.ci.smoke_f01_runtime import request, service
from scripts.ci.smoke_f02_browser import evaluate, until


def main():
    app = QApplication([])
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f52-") as tmp:
        db = Path(tmp) / "fixture.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            kid, key = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, other = auth.issue_api_key(
                tenant_id="a", actor_id="other", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
        with service(db, env, "--f52-review") as base:
            page = QWebEnginePage()
            page.load(QUrl(base + SHELL))
            until(page, "typeof byId === 'function' && !!byId('connect')")
            evaluate(
                page, f"byId('key').value={json.dumps(key)};byId('connect').click()"
            )
            until(page, "byId('status').textContent==='Connected'")
            evaluate(
                page,
                "byId('slug').value='fixture';byId('name').value='<img src=x>';byId('create').click()",
            )
            until(page, "byId('status').textContent==='Portal created'")
            assert evaluate(
                page,
                "byId('brand').textContent==='<img src=x>'&&!byId('brand').querySelector('img')&&byId('key').value===''",
            )
            pid = evaluate(page, "byId('portals').value")
            evaluate(
                page,
                "const transfer=new DataTransfer();transfer.items.add(new File(['synthetic fixture'],'local.txt'));byId('file').files=transfer.files;byId('upload').click()",
            )
            until(page, "byId('status').textContent==='Receipt saved'")
            assert evaluate(
                page, "byId('receipts').textContent.includes('held_pending_scan')"
            )
            evaluate(page, "byId('upload').click()")
            until(
                page,
                "byId('status').textContent==='Receipt replayed'&&byId('receipts').children.length===1",
            )
            folder = Path(tmp) / "fixture_storage" / pid
            folder.mkdir(mode=0o700)
            (folder / "watch.txt").write_bytes(b"operator fixture")
            outside = Path(tmp) / "outside.txt"
            outside.write_bytes(b"outside fixture")
            (folder / "symlink.txt").symlink_to(outside)
            evaluate(page, "byId('scan').click()")
            until(
                page,
                "byId('status').textContent==='Folder checked'&&byId('receipts').children.length===2",
            )
            assert outside.read_bytes() == b"outside fixture"
            for foreign_key in (other, foreign):
                assert (
                    request(base, BASE + "/" + pid, headers={"X-API-Key": foreign_key})[
                        0
                    ]
                    == 404
                )
            assert request(base, BASE + "/" + pid, headers={})[0] == 401
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(kid)
            evaluate(page, "byId('refresh').click()")
            until(
                page,
                "byId('status').textContent==='Access denied'&&byId('controls').disabled",
            )
            assert evaluate(
                page,
                "byId('receipts').children.length===0&&localStorage.length===0&&sessionStorage.length===0",
            )
            page.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            app.processEvents()
        with closing(
            Batch3SqliteDatabase(db, signing_secret="s" * 32, encryption_key="e" * 32)
        ) as store:
            assert (
                store.conn.execute(
                    "SELECT COUNT(*) FROM svd_b3_f52_held WHERE payload IS NOT NULL"
                ).fetchone()[0]
                == 2
            )
        print(
            "F52 real browser private hold, inert brand, replay, operator watch folder, symlink denial, owner isolation and revocation passed."
        )


if __name__ == "__main__":
    main()
