"""Actual OCR against a locally painted, harmless document fixture."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QFont, QGuiApplication, QImage, QPainter

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch14.f30_runtime import BASE
from scripts.ci.smoke_f01_runtime import service


def fixture():
    app = QGuiApplication.instance() or QGuiApplication([])
    image = QImage(960, 220, QImage.Format.Format_RGB888)
    image.fill(Qt.GlobalColor.white)
    painter = QPainter(image)
    painter.setPen(Qt.GlobalColor.black)
    painter.setFont(QFont("DejaVu Sans", 40))
    painter.drawText(30, 90, "LOCAL OCR FIXTURE")
    painter.drawText(30, 170, "Document 12345")
    painter.end()
    buffer = QBuffer()
    assert buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    assert image.save(buffer, "PNG")
    assert app is not None
    return bytes(buffer.data())


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    data = fixture()
    with TemporaryDirectory(prefix="svd-f30-") as tmp:
        db = Path(tmp) / "ocr.db"
        with closing(SqliteAuthRepository(db)) as auth:
            key_id, key = auth.issue_api_key(
                tenant_id="a", actor_id="operator", roles=["operator"]
            )
            _, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="operator", roles=["operator"]
            )

        def call(base, credential, payload=data, **extra):
            req = Request(
                base + BASE + "/preview",
                data=payload,
                headers={"Content-Type": "image/png", "X-API-Key": credential, **extra},
            )
            try:
                response = urlopen(req, timeout=20)
            except HTTPError as err:
                response = err
            with response:
                return response.status, json.load(response), response.headers

        with service(db, env, "--f30-preview") as base:
            assert call(base, "")[0] == 401
            assert call(base, viewer)[0] == 403
            assert call(base, foreign, **{"X-Tenant-Id": "a"})[0] == 403
            assert call(base, key, b"not png")[0] == 400
            code, result, headers = call(base, key)
            assert code == 200 and headers["Cache-Control"] == "no-store"
            assert result["engine"] == "tesseract" and result["engine_invoked"]
            assert result["source_sha256"] == hashlib.sha256(data).hexdigest()
            assert result["review_required"] and not result["release_authoritative"]
            text = " ".join(word["text"] for word in result["tokens"])
            assert "LOCAL OCR FIXTURE" in text and "12345" in text
            assert all(
                0 <= word["bbox"][0] < word["bbox"][2] <= 1 for word in result["tokens"]
            )
        with service(db, env, "--f30-preview") as base:
            assert call(base, key)[1] == result
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
        print(
            "F30 real local OCR smoke passed:",
            len(result["tokens"]),
            "words, byte digest, normalized coordinates, auth/tenant isolation, restart and revocation.",
        )


if __name__ == "__main__":
    main()
