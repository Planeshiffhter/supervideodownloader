"""Integration and fail-closed transport tests using only an owned TLS fixture."""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from core.prod_batch9.f02_https_range import (
    ApprovedHttpsRangeReader,
    _PinnedHttpsConnection,
    _get_range,
    _resolve_public_ipv4,
)
from core.prod_batch9.f02_resumable_blake3 import ResumableBlake3FetcherService
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    SSRFBlockedError,
    blake2b_256_hex,
)

URL = "https://models.example.com/dataset.bin"
DATA = b"abcdefghij"
ETAG = '"fixture-v1"'


@pytest.fixture
def tls_origin(tmp_path):
    cert = tmp_path / "fixture.crt"
    key = tmp_path / "fixture.key"
    openssl = shutil.which("openssl")
    if openssl is None and os.name == "nt":
        bundled = (
            Path(os.environ.get("ProgramFiles", "C:/Program Files"))
            / "Git/usr/bin/openssl.exe"
        )
        if bundled.is_file():
            openssl = str(bundled)
    if openssl is None:
        pytest.fail("OpenSSL is required for the isolated TLS integration fixture.")
    config = tmp_path / "openssl.cnf"
    config.write_text(
        "[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
        "[dn]\nCN = localhost\n[ext]\nsubjectAltName = DNS:localhost\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-config",
            str(config),
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    client_context = ssl.create_default_context(cafile=str(cert))
    requests = []
    state = {"mode": "normal"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            range_header = self.headers.get("Range")
            requests.append((range_header, self.headers.get("If-Match")))
            start, end = map(int, range_header.removeprefix("bytes=").split("-"))
            mode = state["mode"]
            if mode == "interrupt" and start == 4:
                self.send_error(503)
                return
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "/other")
                self.end_headers()
                return
            data = DATA[start : end + 1]
            self.send_response(200 if mode == "whole" else 206)
            self.send_header("ETag", '"other-version"' if mode == "etag" else ETAG)
            self.send_header(
                "Content-Range",
                f"bytes {start}-{end}/{len(DATA) + (1 if mode == 'wrong-total' else 0)}",
            )
            self.send_header("Content-Length", str(len(data)))
            if mode == "duplicate-length":
                self.send_header("Content-Length", str(len(data)))
            if mode == "encoded":
                self.send_header("Content-Encoding", "gzip")
            if mode == "transfer-encoding":
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(data if mode != "truncated" else data[:-1])

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def read(url, offset, length):
        assert url == URL
        # Only this isolated local fixture uses the response layer directly.
        # The public adapter separately enforces the production destination policy.
        with closing(
            _PinnedHttpsConnection(
                state.get("tls_hostname", "localhost"),
                server.server_port,
                "127.0.0.1",
                client_context,
            )
        ) as conn:
            return _get_range(
                conn,
                "/dataset.bin",
                offset=offset,
                length=length,
                total_bytes=len(DATA),
                etag=ETAG,
            )

    try:
        yield read, state, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_https_range_resume_on_real_tls_fixture(tmp_path, tls_origin):
    read, state, requests = tls_origin
    dbpath = tmp_path / "network-resume.db"
    identity = dict(tenant_id="tenant", actor_id="operator")

    def reopen():
        return ResumableBlake3FetcherService(
            Batch9SqliteDatabase(
                dbpath, signing_secret="s" * 32, encryption_key="e" * 32
            )
        )

    service = reopen()
    _, job = service.create_fetch(
        **identity,
        source_url=URL,
        dataset_name="fixture",
        total_bytes=len(DATA),
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(DATA),
    )
    path = tmp_path / "private.part"
    state["mode"] = "interrupt"
    with path.open("w+b") as artifact:
        path.chmod(0o600)
        with pytest.raises(DomainValidationError):
            service.run_resume(
                **identity,
                fetch_id=job["id"],
                expected_version=job["version"],
                artifact=artifact,
                read_range=read,
            )
    service = reopen()
    snapshot = service.get_fetch(tenant_id="tenant", fetch_id=job["id"])
    assert snapshot["bytes_verified"] == 4
    state["mode"] = "normal"
    with path.open("r+b") as artifact:
        final = service.run_resume(
            **identity,
            fetch_id=job["id"],
            expected_version=snapshot["version"],
            artifact=artifact,
            read_range=read,
        )
    assert final["status"] == "completed"
    assert path.read_bytes() == DATA
    assert requests == [
        ("bytes=0-3", ETAG),
        ("bytes=4-7", ETAG),
        ("bytes=4-7", ETAG),
        ("bytes=8-9", ETAG),
    ]


@pytest.mark.parametrize(
    "mode",
    [
        "redirect",
        "whole",
        "etag",
        "wrong-total",
        "duplicate-length",
        "encoded",
        "transfer-encoding",
        "truncated",
    ],
)
def test_https_range_rejects_unusable_responses(tls_origin, mode):
    read, state, requests = tls_origin
    state["mode"] = mode
    with pytest.raises(DomainValidationError):
        read(URL, 0, 4)
    assert len(requests) == 1


def test_tls_hostname_is_verified_even_with_pinned_address(tls_origin):
    read, state, requests = tls_origin
    state["tls_hostname"] = "wrong.example"
    with pytest.raises(ssl.SSLCertVerificationError):
        read(URL, 0, 4)
    assert requests == []


def test_production_adapter_rejects_unapproved_url_and_private_dns(monkeypatch):
    reader = ApprovedHttpsRangeReader(URL, total_bytes=10, etag=ETAG)

    def no_dns(*args, **kwargs):
        pytest.fail("Unapproved requests must not resolve a destination")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    with pytest.raises(DomainValidationError):
        reader("https://models.example.com/other", 0, 4)
    with pytest.raises(DomainValidationError):
        reader(URL, 8, 4)
    with pytest.raises(DomainValidationError):
        ApprovedHttpsRangeReader("https://127.0.0.1/file", total_bytes=10, etag=ETAG)
    with pytest.raises(DomainValidationError):
        ApprovedHttpsRangeReader(URL, total_bytes=10, etag='W/"weak"')

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("8.8.8.8", 443),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 443),
            ),
        ],
    )
    with pytest.raises(SSRFBlockedError):
        _resolve_public_ipv4("models.example.com", 443)


def test_https_worker_persists_source_version_across_restart(tmp_path, monkeypatch):
    from core.prod_batch9 import f02_https_range as transport

    dbpath = tmp_path / "bound-etag.db"
    identity = dict(tenant_id="tenant", actor_id="operator")

    def reopen():
        return ResumableBlake3FetcherService(
            Batch9SqliteDatabase(
                dbpath,
                signing_secret="s" * 32,
                encryption_key="e" * 32,
            )
        )

    service = reopen()
    _, job = service.create_fetch(
        **identity,
        source_url=URL,
        dataset_name="fixture",
        total_bytes=len(DATA),
        chunk_size_bytes=4,
        expected_blake2b_256=blake2b_256_hex(DATA),
    )
    calls = []

    class Connection:
        def __init__(self, host, port, address, context):
            assert host == "models.example.com"
            assert port == 443 and address == "8.8.8.8"
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname

        def close(self):
            pass

    def read(connection, target, *, offset, length, total_bytes, etag):
        assert target == "/dataset.bin" and total_bytes == len(DATA) and etag == ETAG
        calls.append((offset, length))
        return DATA[offset : offset + length]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("8.8.8.8", 443),
            )
        ],
    )
    monkeypatch.setattr(transport, "_PinnedHttpsConnection", Connection)
    monkeypatch.setattr(transport, "_get_range", read)
    path = tmp_path / "bound-source.part"
    with path.open("w+b") as artifact:
        path.chmod(0o600)
        state = service.run_https_resume(
            **identity,
            fetch_id=job["id"],
            expected_version=job["version"],
            artifact=artifact,
            approved_url=URL,
            etag=ETAG,
            max_chunks=1,
        )
    assert state["bytes_verified"] == 4
    assert "https_etag_sha256" in state["payload"]
    assert ETAG not in str(state["payload"])
    service = reopen()
    with path.open("r+b") as artifact:
        args = dict(
            **identity,
            fetch_id=job["id"],
            expected_version=state["version"],
            artifact=artifact,
            approved_url=URL,
        )
        with pytest.raises(DomainValidationError) as changed:
            service.run_https_resume(**args, etag='"different-version"')
        assert changed.value.code == "HTTPS_SOURCE_VERSION_CONFLICT"
        assert calls == [(0, 4)]
        final = service.run_https_resume(**args, etag=ETAG)
    assert final["status"] == "completed"
    assert calls == [(0, 4), (4, 4), (8, 2)]
    assert path.read_bytes() == DATA
