"""Verify the F01 adapter against a certificate-validated local HTTP/3 server."""

from __future__ import annotations

import asyncio
import hashlib
import socket
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from aioquic.asyncio import QuicConnectionProtocol
from aioquic.asyncio.server import QuicServer
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

from core.prod_batch9.f01_https_transport import TransportError, fetch_verified_asset

PAYLOAD = b"authorized HTTP/3 fixture\n"


class FixtureProtocol(QuicConnectionProtocol):
    http = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if self.http is None:
            return
        for request in self.http.handle_event(event):
            if not isinstance(request, HeadersReceived):
                continue
            headers = dict(request.headers)
            if headers.get(b":method") != b"GET" or headers.get(b":path") != b"/asset":
                self.http.send_headers(
                    request.stream_id, [(b":status", b"404")], end_stream=True
                )
                continue
            self.http.send_headers(
                request.stream_id,
                [
                    (b":status", b"200"),
                    (b"content-length", str(len(PAYLOAD)).encode()),
                ],
            )
            self.http.send_data(request.stream_id, PAYLOAD, end_stream=True)
        self.transmit()


async def main():
    with TemporaryDirectory(prefix="svd-f01-h3-") as name:
        directory = Path(name)
        key, cert = directory / "key.pem", directory / "cert.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            capture_output=True,
            check=True,
            timeout=10,
        )
        config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
        config.load_cert_chain(str(cert), str(key))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            (
                transport,
                server,
            ) = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: QuicServer(
                    configuration=config, create_protocol=FixtureProtocol
                ),
                sock=listener,
            )
            try:
                origin = f"https://127.0.0.1:{port}"
                arguments = {
                    "approved_origin": origin,
                    "expected_bytes": len(PAYLOAD),
                    "expected_sha256": hashlib.sha256(PAYLOAD).hexdigest(),
                }
                artifact = directory / "artifact"
                protocol = await asyncio.to_thread(
                    fetch_verified_asset,
                    origin + "/asset",
                    artifact,
                    ca_bundle=cert,
                    **arguments,
                )
                assert protocol == "HTTP/3" and artifact.read_bytes() == PAYLOAD
                invalid = directory / "unverified"
                for options, message in [
                    (arguments, "curl status 60"),
                    (
                        arguments | {"ca_bundle": cert, "expected_sha256": "0" * 64},
                        "digest",
                    ),
                ]:
                    try:
                        await asyncio.to_thread(
                            fetch_verified_asset, origin + "/asset", invalid, **options
                        )
                    except TransportError as error:
                        if message not in str(error):
                            raise
                    else:
                        raise AssertionError(
                            "Unverified transfer unexpectedly succeeded."
                        )
                    assert not invalid.exists()
            finally:
                server.close()
                transport.close()
                await asyncio.sleep(0)
    print(
        "F01: real HTTP/3 succeeded; untrusted certificate and wrong digest rejected."
    )


if __name__ == "__main__":
    asyncio.run(main())
