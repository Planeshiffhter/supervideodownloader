"""Native local Qt artifact review, without network or installer execution."""

from contextlib import closing
from pathlib import Path

from PySide6.QtCore import QThread, Signal, Qt
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QWidget,
)

from app.services.prod_auth_guard import SqliteAuthRepository, load_validated_secrets
from core.prod_batch16.f39_standalone_desktop_app import StandaloneDesktopAppService
from core.prod_batch16.repositories import Batch16SqliteDatabase, DomainValidationError


def principal(database, key):
    with closing(SqliteAuthRepository(database)) as repo:
        identity = repo.lookup_api_key(key)
        if identity is None or "admin" not in identity.roles:
            raise DomainValidationError("Local admin access unavailable.")
        return identity


class ReviewThread(QThread):
    result_ready = Signal(object)
    unavailable = Signal()

    def __init__(self, svc, database, key, build_id, path):
        super().__init__()
        self.svc = svc
        self.database = database
        self.key = key
        self.build_id = build_id
        self.path = path

    def run(self):
        try:
            before = principal(self.database, self.key)
            report = self.svc.verify_local_artifact(
                tenant_id=before.tenant_id,
                actor_id=before.actor_id,
                build_id=self.build_id,
                path=self.path,
            )
            if principal(self.database, self.key) != before:
                raise DomainValidationError("Local access changed.")
            self.result_ready.emit(report)
        except Exception:
            self.unavailable.emit()
        finally:
            self.key = ""


class ReviewWindow(QWidget):
    def __init__(self, svc, database):
        super().__init__()
        self.svc = svc
        self.database = database
        self.worker = None
        self.setWindowTitle("Ghost Downloader · local build review")
        layout = QFormLayout(self)
        self.build = QLineEdit()
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.button = QPushButton("Select and check local artifact")
        self.status = QLabel(
            "Local digest review only. No installer signing or update."
        )
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setAccessibleName("Review result")
        layout.addRow("Build ID", self.build)
        layout.addRow("Local admin key", self.key)
        layout.addRow(self.button)
        layout.addRow(self.status)
        self.button.clicked.connect(self.choose)

    def choose(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select an existing local artifact")
        if path:
            self.review_path(Path(path))

    def review_path(self, path):
        if self.worker is not None:
            return
        key = self.key.text().strip()
        ident = self.build.text().strip()
        self.key.clear()
        if not key or not ident:
            self.status.setText("Enter a local admin key and build ID.")
            return
        self.button.setEnabled(False)
        self.build.setEnabled(False)
        self.key.setEnabled(False)
        self.status.setText("Checking selected local bytes…")
        self.worker = ReviewThread(self.svc, self.database, key, ident, path)
        self.worker.result_ready.connect(self.show_result)
        self.worker.unavailable.connect(self.show_unavailable)
        self.worker.finished.connect(self.done)
        self.worker.start()

    def show_result(self, report):
        outcome = (
            "Digest matches"
            if report["artifact_digest_verified"]
            else "Digest mismatch"
        )
        self.status.setText(
            f"{outcome} ({report['byte_count']} bytes). Installer signature unverified; update not authorized."
        )

    def show_unavailable(self):
        self.status.setText("Review unavailable (file, metadata or local access).")

    def done(self):
        if self.worker:
            self.worker.deleteLater()
        self.worker = None
        self.button.setEnabled(True)
        self.build.setEnabled(True)
        self.key.setEnabled(True)

    def closeEvent(self, event):
        if self.worker is not None:
            event.ignore()
        else:
            self.key.clear()
            super().closeEvent(event)


def run(database):
    database = Path(database)
    if not database.is_file():
        raise DomainValidationError("Existing local database required.")
    secrets = load_validated_secrets()
    svc = StandaloneDesktopAppService(
        Batch16SqliteDatabase(database, signing_secret=secrets.signing_secret)
    )
    app = QApplication([])
    window = ReviewWindow(svc, database)
    window.resize(520, 200)
    window.show()
    return app.exec()
