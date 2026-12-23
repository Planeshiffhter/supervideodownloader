"""Bounded local accessibility preview using an installed stock English voice."""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tempfile
import wave
from pathlib import Path

from core.prod_batch14.repositories import DomainValidationError

RATE_HZ = 16000
MAX_SECONDS = 30


class LocalVoiceUnavailable(RuntimeError):
    """The configured local synthesis engine failed or is unavailable."""


def local_preview(text: str, *, executable: str | None = None) -> bytes:
    if (
        not isinstance(text, str)
        or not re.fullmatch(r"[A-Za-z0-9 .,!?;:'()-]{1,160}", text)
        or not any(c.isalnum() for c in text)
    ):
        raise DomainValidationError("Preview requires 1–160 plain English characters.")
    binary = executable or shutil.which("ffmpeg")
    if not binary:
        raise LocalVoiceUnavailable("Local stock voice is unavailable.")
    # User text is data in a private temporary file, never a filter expression.
    with tempfile.TemporaryDirectory(prefix="svd-voice-") as tmp:
        Path(tmp, "text.txt").write_text(text, encoding="ascii")
        try:
            result = subprocess.run(
                [
                    binary,
                    "-nostdin",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "flite=textfile=text.txt:voice=slt",
                    "-t",
                    str(MAX_SECONDS),
                    "-ar",
                    str(RATE_HZ),
                    "-ac",
                    "1",
                    "-f",
                    "s16le",
                    "pipe:1",
                ],
                cwd=tmp,
                env={"PATH": os.defpath, "LC_ALL": "C"},
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise LocalVoiceUnavailable("Local stock voice failed.") from error
    pcm = result.stdout
    if not pcm or len(pcm) % 2 or len(pcm) >= RATE_HZ * 2 * MAX_SECONDS:
        raise LocalVoiceUnavailable(
            "Local synthesis did not produce bounded complete audio."
        )
    output = io.BytesIO()
    with wave.open(output, "wb") as wav:
        wav.setparams((1, 2, RATE_HZ, 0, "NONE", "not compressed"))
        wav.writeframes(pcm)
    return output.getvalue()
