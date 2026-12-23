"""Verified download to a local file from an explicitly approved HTTPS origin."""

import hashlib
import hmac
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import SplitResult, quote, urlsplit


MAX_TRANSFER_BYTES = 256 * 1024**2


class TransportError(RuntimeError):
    """The endpoint or transfer did not satisfy the transport contract."""


def _origin(url: SplitResult) -> tuple[str, int]:
    if (
        url.scheme != "https"
        or not url.hostname
        or not re.fullmatch(r"[a-z0-9.-]+", url.hostname)
        or url.port == 0
        or url.username is not None
        or url.password is not None
    ):
        raise TransportError("A credential-free HTTPS origin is required.")
    return url.hostname, url.port or 443


def normalize_asset_url(url: str, *, approved_origin: str | None = None) -> str:
    """Validate the worker URL contract without resolving or contacting an origin."""
    try:
        target = urlsplit(url)
        host, port = _origin(target)
        approved = urlsplit(approved_origin) if approved_origin is not None else None
        if approved is not None and (
            _origin(approved) != (host, port)
            or approved.path not in ("", "/")
            or approved.query
            or approved.fragment
        ):
            raise TransportError("Target is outside the approved HTTPS origin.")
    except ValueError as error:
        raise TransportError("Invalid HTTPS origin or target.") from error
    if (
        target.query
        or target.fragment
        or "\\" in url
        or any(ord(char) <= 32 or ord(char) == 127 for char in url)
    ):
        raise TransportError(
            "The asset URL must not contain a query, fragment, or unsafe characters."
        )
    return f"https://{host}:{port}" + quote(
        target.path or "/", safe="/%:@!$&'()*+,;=-._~"
    )


def fetch_verified_asset(
    url: str,
    destination: Path,
    *,
    approved_origin: str,
    expected_bytes: int,
    expected_sha256: str,
    ca_bundle: Path | None = None,
) -> str:
    """Try HTTP/3 and confirmed HTTP/2; publish only verified bytes.

    The caller must configure an origin they control. This adapter is not exposed
    to queue clients, and credentials, URL queries and redirects are disallowed.
    """
    normalized_url = normalize_asset_url(url, approved_origin=approved_origin)
    if (
        type(expected_bytes) is not int
        or not 1 <= expected_bytes <= MAX_TRANSFER_BYTES
        or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256)
    ):
        raise TransportError("A bounded byte count and a SHA-256 digest are required.")
    if os.path.lexists(destination):
        raise FileExistsError(destination)

    flags = [
        "curl",
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--globoff",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "3",
        "--max-time",
        "30",
        "--max-filesize",
        str(expected_bytes),
        "--header",
        "Accept-Encoding: identity",
        "--write-out",
        "%{http_version} %{http_code}",
    ]
    if ca_bundle is not None:
        flags.extend(("--cacert", str(ca_bundle)))

    with TemporaryDirectory(prefix=".f01-transfer-", dir=destination.parent) as stage:
        pending = Path(stage) / "download"
        pending.touch(mode=0o600)
        try:
            version = subprocess.run(
                ["curl", "--disable", "--version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=True,
            ).stdout
            release = re.match(r"curl (\d+)\.(\d+)", version)
            if release is None or tuple(map(int, release.groups())) < (8, 4):
                raise TransportError(
                    "curl 8.4 or newer is required for the transfer size limit."
                )
            support = next(
                (
                    line.split()[1:]
                    for line in version.splitlines()
                    if line.startswith("Features:")
                ),
                [],
            )
            if "HTTP2" not in support:
                raise TransportError("curl must support HTTP/2.")
            modes = (
                [("--http3-only", "3"), ("--http2", "2")]
                if "HTTP3" in support
                else [("--http2", "2")]
            )
            quic_failure = None
            for mode, protocol in modes:
                result = subprocess.run(
                    [*flags, mode, "--output", str(pending), "--url", normalized_url],
                    capture_output=True,
                    text=True,
                    timeout=32,
                    check=False,
                )
                if result.returncode == 0:
                    if result.stdout.split() != [protocol, "200"]:
                        raise TransportError(
                            "The origin did not return the required HTTPS protocol and status."
                        )
                    break
                if protocol == "3" and result.returncode in {7, 28, 95, 96}:
                    quic_failure = result.returncode
                    continue
                earlier = (
                    f" after HTTP/3 failed (curl status {quic_failure})"
                    if quic_failure is not None
                    else ""
                )
                raise TransportError(
                    f"HTTP/{protocol} transfer failed"
                    f" (curl status {result.returncode}){earlier}."
                )
            else:
                raise TransportError("No HTTPS transfer completed.")
        except (OSError, subprocess.SubprocessError) as error:
            raise TransportError(
                "Unable to run the configured HTTPS transport."
            ) from error

        if pending.stat().st_size != expected_bytes:
            raise TransportError("Response length does not match the expected size.")
        with pending.open("rb") as content:
            digest = hashlib.file_digest(content, "sha256").hexdigest()
        if not hmac.compare_digest(digest, expected_sha256.lower()):
            raise TransportError("Response digest does not match the expected SHA-256.")
        os.link(pending, destination)
        return f"HTTP/{protocol}"
