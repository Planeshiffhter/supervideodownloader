"""Real native Qt file review, synthetic local artifacts only."""

import hashlib
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtWidgets import QApplication
from PySide6.QtTest import QTest

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch16.f39_native_review import ReviewWindow
from core.prod_batch16.f39_standalone_desktop_app import StandaloneDesktopAppService
from core.prod_batch16.repositories import Batch16SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


def main():
    app = QApplication([])
    with TemporaryDirectory(prefix="svd-f39-") as tmp:
        db = Path(tmp) / "desktop.db"
        apply_all_migrations(db)
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="owner", roles=["admin"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="owner", roles=["admin"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
        svc = StandaloneDesktopAppService(
            Batch16SqliteDatabase(db, signing_secret="s" * 32)
        )
        payload = b"synthetic offline build fixture"
        artifact = Path(tmp) / "fixture.bin"
        artifact.write_bytes(payload)
        _, doc = svc.register_build(
            tenant_id="a",
            actor_id="owner",
            target_os="linux",
            arch="x64",
            version_tag="1.2.3",
            binary_sha256=hashlib.sha256(payload).hexdigest(),
            auto_update_url="https://example.invalid/releases",
            idempotency_key="fixture",
        )
        window = ReviewWindow(svc, db)
        window.show()

        def review(credential, path):
            window.build.setText(doc["build_id"])
            window.key.setText(credential)
            window.review_path(path)
            for _ in range(200):
                if window.worker is None:
                    break
                QTest.qWait(25)
            assert window.worker is None and window.key.text() == ""
            return window.status.text()

        assert review(key, artifact).startswith("Digest matches")
        artifact.write_bytes(b"tampered fixture")
        assert review(key, artifact).startswith("Digest mismatch")
        assert review(foreign, artifact).startswith("Review unavailable")
        assert review(viewer, artifact).startswith("Review unavailable")
        with closing(SqliteAuthRepository(db)) as auth:
            auth.revoke_api_key(key_id)
        assert review(key, artifact).startswith("Review unavailable")
        assert svc.get_build("a", doc["build_id"]) == doc
        assert not doc["installer_signature_verified"] and not doc["update_authorized"]
        window.close()
        app.processEvents()
        print(
            "F39 native Qt: real digest match/mismatch, tenant/role isolation and revocation, no updater or installer execution."
        )


if __name__ == "__main__":
    main()
