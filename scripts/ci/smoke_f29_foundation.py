"""Exercise actual local stock-voice output and authorization."""

import hashlib
import io
import json
import os
import wave
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch14.f29_runtime import BASE
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f29-") as tmp:
        db = Path(tmp) / "voice.db"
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
        body = {
            "text": "Your download is ready.",
            "locale": "en-US",
            "voice_id": "stock-slt",
        }

        def call(base, credential, payload=None, **extra):
            return request(
                base,
                BASE + "/preview",
                headers={
                    "Content-Type": "application/json",
                    "X-API-Key": credential,
                    **extra,
                },
                body=body if payload is None else payload,
            )

        with service(db, env, "--f29-preview") as base:
            assert call(base, "")[0] == 401
            assert call(base, viewer)[0] == 403
            assert call(base, foreign, **{"X-Tenant-Id": "a"})[0] == 403
            assert call(base, key, body | {"locale": "bn-IN"})[0] == 400
            assert call(base, key, body | {"tenant_id": "b"})[0] == 400
            req = Request(
                base + BASE + "/preview",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json", "X-API-Key": key},
            )
            with urlopen(req, timeout=12) as response:
                assert (
                    response.status == 200
                    and response.headers["Content-Type"] == "audio/wav"
                )
                assert response.headers["Cache-Control"] == "no-store"
                audio = response.read()
                assert (
                    response.headers["X-Audio-SHA256"]
                    == hashlib.sha256(audio).hexdigest()
                )
            with wave.open(io.BytesIO(audio)) as wav:
                assert (wav.getnchannels(), wav.getsampwidth(), wav.getframerate()) == (
                    1,
                    2,
                    16000,
                )
                pcm = wav.readframes(wav.getnframes())
                assert 1600 < len(pcm) < 960000 and any(pcm)
            assert call(base, key, body | {"text": "Transfer paused."})[1] != audio
        with service(db, env, "--f29-preview") as base:
            assert call(base, key) == (200, audio)
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert call(base, key)[0] == 401
        print(
            "F29 local stock-voice smoke passed:",
            len(audio),
            "WAV bytes",
            hashlib.sha256(audio).hexdigest(),
            "authorization, text variation, restart and revocation.",
        )


if __name__ == "__main__":
    main()
