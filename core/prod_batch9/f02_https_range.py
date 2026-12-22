"""Strict HTTPS range reads for an operator-approved, immutable public asset."""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from contextlib import closing
from urllib.parse import urlsplit

from core.prod_batch9.repositories import (
    DomainValidationError,
    SSRFBlockedError,
    validate_public_https_url,
)

MAX_RANGE_BYTES = 8 * 1024**2
_SOCKET_TIMEOUT = 10
_BODY_DEADLINE = 30
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_STRONG_ETAG = re.compile(r'"[!#-~]{0,200}"')


def _resolve_public_ipv4(host: str, port: int) -> str:
    """Resolve and validate all IPv4 answers before connecting to a numeric IP."""
    addresses = socket.getaddrinfo(
        host, port, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP
    )
    if not addresses:
        raise SSRFBlockedError("No public IPv4 address found for the approved source.")
    for family, _, _, _, sockaddr in addresses:
        address = ipaddress.ip_address(sockaddr[0])
        if (
            family != socket.AF_INET
            or address.version != 4
            or not address.is_global
            or address.is_multicast
            or address.is_reserved
        ):
            raise SSRFBlockedError(
                "The approved source resolved to a non-public IP address."
            )
    return addresses[0][4][0]


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, context: ssl.SSLContext):
        super().__init__(host, port, context=context, timeout=_SOCKET_TIMEOUT)
        self._address = address
        self._tls_context = context

    def connect(self) -> None:
        # Do not resolve the host a second time after address validation.
        # Keep the original approved hostname for TLS verification and SNI.
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(self.timeout)
            raw.connect((self._address, self.port))
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _get_range(
    connection: http.client.HTTPSConnection,
    target: str,
    *,
    offset: int,
    length: int,
    total_bytes: int,
    etag: str,
) -> bytes:
    if (
        type(offset) is not int
        or type(length) is not int
        or offset < 0
        or not 1 <= length <= MAX_RANGE_BYTES
        or offset + length > total_bytes
    ):
        raise DomainValidationError("Invalid HTTPS byte range.")
    end = offset + length - 1
    deadline = time.monotonic() + _BODY_DEADLINE
    connection.request(
        "GET",
        target,
        headers={
            "Range": f"bytes={offset}-{end}",
            "If-Match": etag,
            "Accept-Encoding": "identity",
            "Connection": "close",
        },
    )
    with closing(connection.getresponse()) as response:
        expected_range = f"bytes {offset}-{end}/{total_bytes}"  # RFC 9110
        if (
            response.status != 206
            or response.headers.get_all("Content-Range") != [expected_range]
            or response.headers.get_all("Content-Length") != [str(length)]
            or response.headers.get_all("ETag") != [etag]
            or response.headers.get_all("Transfer-Encoding") is not None
            or response.headers.get_all("Content-Encoding") not in (None, ["identity"])
        ):
            raise DomainValidationError(
                "Origin did not return the exact approved asset range.",
                code="HTTPS_RANGE_RESPONSE_MISMATCH",
            )

        data = bytearray()
        while len(data) < length:
            if time.monotonic() >= deadline:
                raise TimeoutError("HTTPS range read exceeded its time budget.")
            chunk = response.read1(min(length - len(data), 64 * 1024))
            if not chunk:
                raise DomainValidationError(
                    "Origin returned an incomplete range.", code="HTTPS_RANGE_TRUNCATED"
                )
            data.extend(chunk)
        if time.monotonic() >= deadline:
            raise TimeoutError("HTTPS range read exceeded its time budget.")
        return bytes(data)


def validate_exact_asset_url(approved_url: str) -> tuple[str, int, str]:
    try:
        clean = validate_public_https_url(approved_url)
        target = urlsplit(clean)
        host = target.hostname or ""
        port = target.port if target.port is not None else 443
    except ValueError as error:
        raise DomainValidationError("Invalid approved HTTPS source.") from error
    if (
        clean != approved_url
        or not _HOST.fullmatch(host)
        or ".." in host
        or not 1 <= port <= 65535
        or target.username is not None
        or target.password is not None
        or "?" in clean
        or "#" in clean
        or "\\" in clean
        or any(ord(char) < 33 or ord(char) > 126 for char in clean)
    ):
        raise DomainValidationError("A credential-free exact HTTPS URL is required.")
    return host, port, target.path or "/"


class ApprovedHttpsRangeReader:
    """Read bounded ranges from one exact URL, using system TLS trust.

    The operator must supply the authorized URL, expected total byte count
    and strong ETag of the immutable source. No redirects, private addresses,
    proxy environment, credentials or signed query parameters are accepted.
    Only public IPv4 transport is currently supported.
    """

    def __init__(self, approved_url: str, *, total_bytes: int, etag: str):
        host, port, path = validate_exact_asset_url(approved_url)
        if (
            not isinstance(etag, str)
            or not _STRONG_ETAG.fullmatch(etag)
            or type(total_bytes) is not int
            or not 1 <= total_bytes <= 2**63 - 1
        ):
            raise DomainValidationError("A size and strong ETag are required.")
        self._approved_url = approved_url
        self._host = host
        self._port = port
        self._target = path
        self._total_bytes = total_bytes
        self._etag = etag
        self._context = ssl.create_default_context()

    def __call__(self, source_url: str, offset: int, length: int) -> bytes:
        if source_url != self._approved_url:
            raise SSRFBlockedError("Fetch URL is not the approved source URL.")
        if (
            type(offset) is not int
            or type(length) is not int
            or offset < 0
            or not 1 <= length <= MAX_RANGE_BYTES
            or offset + length > self._total_bytes
        ):
            raise DomainValidationError("Invalid HTTPS byte range.")
        address = _resolve_public_ipv4(self._host, self._port)
        with closing(
            _PinnedHttpsConnection(self._host, self._port, address, self._context)
        ) as connection:
            return _get_range(
                connection,
                self._target,
                offset=offset,
                length=length,
                total_bytes=self._total_bytes,
                etag=self._etag,
            )
