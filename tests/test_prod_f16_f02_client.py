"""Strict typed client responses and local-only request boundary."""

import pytest

from core.prod_batch12.f16_f02_client import ContractError, F02Client, FetchStatus


def test_typed_status_rejects_extra_private_fields_and_wrong_types():
    data = dict(
        id="f02_" + "a" * 24,
        dataset_name="fixture",
        total_bytes=3,
        bytes_verified=0,
        status="queued",
        version=1,
    )
    assert FetchStatus.parse(data).version == 1
    for invalid in (
        {"source_url": "private"},
        {"version": True},
        {"bytes_verified": 4},
        {"status": "unknown"},
    ):
        with pytest.raises(ContractError):
            FetchStatus.parse(data | invalid)


def test_client_rejects_path_and_credential_injection_before_connect():
    with pytest.raises(ValueError):
        F02Client(0, "fixture")
    with pytest.raises(ValueError):
        F02Client(8080, "abc\r\n")
    client = F02Client(8080, "fixture")
    with pytest.raises(ValueError):
        client.get("../secret")
    with pytest.raises(ValueError):
        client.create(
            source_url="https://example.com",
            dataset_name="fixture",
            total_bytes=3,
            idempotency_key="once",
        )


def test_loopback_client_does_not_follow_redirects():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from core.prod_batch12.f16_f02_client import ApiError

    requests = []

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/second")
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Redirect) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with pytest.raises(ApiError) as error:
                F02Client(server.server_port, "fixture").list()
            assert error.value.status == 302
            assert len(requests) == 1
        finally:
            server.shutdown()
            thread.join(timeout=5)
