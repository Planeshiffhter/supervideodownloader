"""Bounded local single-page PNG OCR preview; no attachment indexing or release."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from core.prod_batch14.repositories import DomainValidationError

MAX_UPLOAD = 2 * 1024 * 1024
MAX_PIXELS = 4_000_000
MAX_TOKENS = 2000


class LocalOcrUnavailable(RuntimeError):
    """Local extraction did not complete successfully."""


def png_dimensions(data: bytes) -> tuple[int, int]:
    """Accept a bounded non-animated PNG with no compressed metadata."""
    if (
        not isinstance(data, bytes)
        or not 45 <= len(data) <= MAX_UPLOAD
        or not data.startswith(b"\x89PNG\r\n\x1a\n")
    ):
        raise DomainValidationError("Expected bounded PNG data.")
    offset = 8
    size = None
    seen_data = False
    compressed = bytearray()
    expected_size = 0
    stride = 0
    for index in range(512):
        if offset + 12 > len(data):
            break
        length, kind = struct.unpack_from(">I4s", data, offset)
        end = offset + 12 + length
        if end > len(data):
            break
        payload = data[offset + 8 : end - 4]
        if zlib.crc32(kind + payload) != struct.unpack_from(">I", data, end - 4)[0]:
            break
        if index == 0:
            if kind != b"IHDR" or length != 13:
                break
            width, height, depth, color, compression, filtering, interlace = (
                struct.unpack(">IIBBBBB", payload)
            )
            if not (
                1 <= width <= 4096
                and 1 <= height <= 4096
                and width * height <= MAX_PIXELS
                and depth == 8
                and color in (0, 2, 4, 6)
                and compression == filtering == interlace == 0
            ):
                break
            size = (width, height)
            stride = 1 + width * {0: 1, 2: 3, 4: 2, 6: 4}[color]
            expected_size = stride * height
        elif kind == b"IDAT":
            seen_data = True
            compressed.extend(payload)
        elif kind == b"IEND":
            if size and seen_data and length == 0 and end == len(data):
                try:
                    decoder = zlib.decompressobj()
                    raw = decoder.decompress(compressed, expected_size + 1)
                    if (
                        len(raw) == expected_size
                        and decoder.eof
                        and not decoder.unused_data
                        and all(raw[i] <= 4 for i in range(0, expected_size, stride))
                    ):
                        return size
                except zlib.error:
                    pass
            break
        elif (
            kind not in (b"pHYs", b"sRGB", b"gAMA", b"cHRM")
            or seen_data
            or length > 768
        ):
            break
        offset = end
    raise DomainValidationError("PNG structure, dimensions or metadata not supported.")


def local_preview(data: bytes, *, executable: str | None = None) -> dict:
    width, height = png_dimensions(data)
    binary = executable or shutil.which("tesseract")
    if not binary:
        raise LocalOcrUnavailable("Local OCR engine is unavailable.")
    with tempfile.TemporaryDirectory(prefix="svd-ocr-") as tmp:
        Path(tmp, "page.png").write_bytes(data)
        try:
            result = subprocess.run(
                [binary, "page.png", "stdout", "-l", "eng", "--psm", "6", "tsv"],
                cwd=tmp,
                env={"PATH": os.defpath, "LC_ALL": "C.UTF-8", "OMP_THREAD_LIMIT": "1"},
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise LocalOcrUnavailable("Local OCR failed.") from error
    if len(result.stdout) > 2 * MAX_UPLOAD:
        raise LocalOcrUnavailable("Extraction output exceeds preview budget.")
    try:
        reader = csv.DictReader(
            io.StringIO(result.stdout.decode("utf-8")),
            delimiter="\t",
            quoting=csv.QUOTE_NONE,
        )
        if reader.fieldnames != [
            "level",
            "page_num",
            "block_num",
            "par_num",
            "line_num",
            "word_num",
            "left",
            "top",
            "width",
            "height",
            "conf",
            "text",
        ]:
            raise ValueError("Unexpected TSV header")
        tokens = []
        for row in reader:
            if row["level"] != "5":
                continue
            text = row["text"].strip()
            if not text:
                continue
            left, top, w, h = (int(row[k]) for k in ("left", "top", "width", "height"))
            confidence = float(row["conf"]) / 100
            if (
                len(tokens) >= MAX_TOKENS
                or len(text) > 256
                or not (
                    0 <= confidence <= 1
                    and 0 <= left < left + w <= width
                    and 0 <= top < top + h <= height
                    and row["page_num"] == "1"
                )
            ):
                raise ValueError("Invalid OCR word")
            tokens.append(
                {
                    "page_num": 1,
                    "text": text,
                    "confidence": confidence,
                    "bbox": [
                        left / width,
                        top / height,
                        (left + w) / width,
                        (top + h) / height,
                    ],
                }
            )
    except (ValueError, TypeError, KeyError, AttributeError, csv.Error) as error:
        raise LocalOcrUnavailable("Local OCR output could not be validated.") from error
    return {
        "engine": "tesseract",
        "language": "eng",
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "image_width": width,
        "image_height": height,
        "tokens": tokens,
        "engine_invoked": True,
        "review_required": True,
        "release_authoritative": False,
        "external_model_called": False,
        "coordinate_space": "normalized_0_1",
    }
