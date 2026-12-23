"""Exercise real, certificate-verified HTTP/2 against an isolated local origin."""

import hashlib
import subprocess
import time

import pytest

from core.prod_batch9.f01_https_transport import TransportError, fetch_verified_asset

PAYLOAD = b"authorized network transfer\n"


def test_fetch_verified_asset_rejects_unapproved_origin_before_connect(tmp_path):
    output = tmp_path / "artifact.bin"
    with pytest.raises(TransportError, match="approved HTTPS origin"):
        fetch_verified_asset(
            "https://unapproved.example/archive",
            output,
            approved_origin="https://approved.example",
            expected_bytes=len(PAYLOAD),
            expected_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
        )
    assert not output.exists()


def test_fetch_verified_asset_uses_http2_and_rejects_wrong_digest(tmp_path):
    cert = tmp_path / "certificate.pem"
    key = tmp_path / "key.pem"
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
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        capture_output=True,
        check=True,
        timeout=10,
    )
    server = """
      const http2 = require('node:http2'), fs = require('node:fs');
      const server = http2.createSecureServer({
        key: fs.readFileSync(process.argv[1]), cert: fs.readFileSync(process.argv[2]),
        allowHTTP1: false
      });
      const bytes = Buffer.from('authorized network transfer\\n');
      server.on('stream', (stream) => {
        stream.respond({':status': 200, 'content-length': bytes.length});
        stream.end(bytes);
      });
      server.listen(0, '127.0.0.1', () => console.log(server.address().port));
    """
    port_file = tmp_path / "port.txt"
    with (
        port_file.open("w") as stdout,
        subprocess.Popen(
            ["node", "-e", server, str(key), str(cert)], stdout=stdout
        ) as child,
    ):
        try:
            deadline = time.monotonic() + 5
            while not (port := port_file.read_text().strip()):
                if child.poll() is not None or time.monotonic() >= deadline:
                    pytest.fail("The test HTTPS origin did not listen.")
                time.sleep(0.05)
            origin = f"https://localhost:{int(port)}"
            untrusted = tmp_path / "untrusted.bin"
            with pytest.raises(TransportError, match="curl status"):
                fetch_verified_asset(
                    origin + "/asset",
                    untrusted,
                    approved_origin=origin,
                    expected_bytes=len(PAYLOAD),
                    expected_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
                )
            assert not untrusted.exists()
            output = tmp_path / "artifact.bin"
            assert (
                fetch_verified_asset(
                    origin + "/asset",
                    output,
                    approved_origin=origin,
                    expected_bytes=len(PAYLOAD),
                    expected_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
                    ca_bundle=cert,
                )
                == "HTTP/2"
            )
            assert output.read_bytes() == PAYLOAD

            invalid = tmp_path / "unverified.bin"
            with pytest.raises(TransportError, match="digest"):
                fetch_verified_asset(
                    origin + "/asset",
                    invalid,
                    approved_origin=origin,
                    expected_bytes=len(PAYLOAD),
                    expected_sha256="0" * 64,
                    ca_bundle=cert,
                )
            assert not invalid.exists()
            assert not list(tmp_path.glob(".f01-transfer-*"))
        finally:
            child.terminate()
            child.wait(timeout=5)


@pytest.mark.parametrize(
    ("results", "attempts", "error"),
    [
        (
            [28, 7],
            ["--http3-only", "--http2"],
            r"HTTP/2.*curl status 7.*HTTP/3.*curl status 28",
        ),
        ([60], ["--http3-only"], r"HTTP/3.*curl status 60"),
    ],
)
def test_transport_retains_both_errors_but_never_falls_back_on_bad_cert(
    tmp_path, monkeypatch, results, attempts, error
):
    observed = []
    pending_codes = iter(results)

    def run(args, **opts):
        if "--version" in args:
            return subprocess.CompletedProcess(
                args, 0, stdout="curl 8.14.1\nFeatures: HTTP2 HTTP3\n"
            )
        observed.append(next(arg for arg in args if arg in attempts))
        return subprocess.CompletedProcess(
            args, next(pending_codes), stdout="", stderr="must not be exposed"
        )

    monkeypatch.setattr(subprocess, "run", run)
    target = tmp_path / "artifact.bin"
    with pytest.raises(TransportError, match=error) as caught:
        fetch_verified_asset(
            "https://approved.example/asset",
            target,
            approved_origin="https://approved.example",
            expected_bytes=len(PAYLOAD),
            expected_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
        )
    assert "must not be exposed" not in str(caught.value)
    assert observed == attempts
    assert not target.exists()
