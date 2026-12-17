from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
import urllib.parse
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any


def _load_sibling_module(short_name: str) -> ModuleType:
    try:
        if short_name == "multi_stream_http_3_quic_accelerator_schema":
            from core.multi_stream import (
                multi_stream_http_3_quic_accelerator_schema as mod,
            )

            return mod
        if short_name == "multi_stream_http_3_quic_accelerator_service":
            from core.multi_stream import (
                multi_stream_http_3_quic_accelerator_service as mod,
            )

            return mod
    except ImportError:
        pass

    full_name = f"core.multi_stream.{short_name}"
    existing = sys.modules.get(full_name)
    if existing is not None:
        return existing

    file_path = Path(__file__).resolve().with_name(f"{short_name}.py")
    spec = importlib.util.spec_from_file_location(full_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load sibling module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(full_name, None)
        raise
    return mod


schema_mod = _load_sibling_module("multi_stream_http_3_quic_accelerator_schema")
service_mod = _load_sibling_module("multi_stream_http_3_quic_accelerator_service")

BASE_PATH = "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator"
_MAX_BODY_BYTES = 10 * 1024 * 1024
_STATUS_REASONS: dict[int, str] = {
    200: "OK",
    201: "Created",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    422: "Unprocessable Entity",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


class _HttpRequestParseError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class AcceleratorHttpServer:
    def __init__(
        self,
        service: service_mod.MultiStreamHttp3QuicAcceleratorService,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self._service = service
        self._host = host
        self._port = port
        self._server: asyncio.Server | None = None
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._bound_address: tuple[str, int] | None = None

    @property
    def bound_address(self) -> tuple[str, int] | None:
        return self._bound_address

    async def start(self) -> tuple[str, int]:
        if self._server is not None and self._bound_address is not None:
            return self._bound_address
        self._server = await asyncio.start_server(
            self._on_client_connected,
            host=self._host,
            port=self._port,
        )
        sockets = self._server.sockets
        if not sockets:
            raise RuntimeError("Server started without bound sockets")
        sockname = sockets[0].getsockname()
        self._bound_address = (str(sockname[0]), int(sockname[1]))
        return self._bound_address

    async def stop(self) -> None:
        server = self._server
        self._server = None
        self._bound_address = None
        if server is not None:
            server.close()
            await server.wait_closed()
        if self._active_tasks:
            tasks = list(self._active_tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._active_tasks.clear()

    def _on_client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_connection(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _read_http_request(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[str, str, dict[str, str], bytes] | None:
        raw_request_line = await reader.readline()
        if not raw_request_line:
            return None
        try:
            request_line = raw_request_line.decode("latin-1").strip()
        except UnicodeDecodeError as exc:
            raise _HttpRequestParseError("Invalid request line encoding", 400) from exc

        parts = request_line.split(" ")
        if len(parts) != 3:
            raise _HttpRequestParseError("Malformed HTTP request line", 400)
        method, target, _version = parts

        headers: dict[str, str] = {}
        while True:
            raw_line = await reader.readline()
            if not raw_line:
                break
            line = raw_line.decode("latin-1").rstrip("\r\n")
            if line == "":
                break
            if ":" not in line:
                raise _HttpRequestParseError("Malformed HTTP header", 400)
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

        body = b""
        if headers.get("transfer-encoding", "").lower() == "chunked":
            chunks: list[bytes] = []
            total = 0
            while True:
                size_line = await reader.readline()
                if not size_line:
                    break
                size_str = size_line.decode("latin-1").strip().split(";", 1)[0]
                try:
                    chunk_size = int(size_str, 16)
                except ValueError as exc:
                    raise _HttpRequestParseError("Invalid chunk size", 400) from exc
                if chunk_size < 0:
                    raise _HttpRequestParseError("Negative chunk size", 400)
                if chunk_size == 0:
                    await reader.readline()
                    break
                total += chunk_size
                if total > _MAX_BODY_BYTES:
                    raise _HttpRequestParseError("Request body too large", 413)
                chunk = await reader.readexactly(chunk_size)
                await reader.readexactly(2)
                chunks.append(chunk)
            body = b"".join(chunks)
        elif "content-length" in headers:
            try:
                content_length = int(headers["content-length"])
            except ValueError as exc:
                raise _HttpRequestParseError("Invalid Content-Length header", 400) from exc
            if content_length < 0:
                raise _HttpRequestParseError("Negative Content-Length header", 400)
            if content_length > _MAX_BODY_BYTES:
                raise _HttpRequestParseError("Request body too large", 413)
            if content_length > 0:
                body = await reader.readexactly(content_length)

        return (method.upper(), target, headers, body)

    @staticmethod
    def _extract_principal(headers: dict[str, str]) -> service_mod.Principal:
        tenant_id = headers.get("x-tenant-id", "").strip()
        principal_id = headers.get("x-principal-id", "").strip()
        raw_roles = headers.get("x-principal-roles", "")
        roles = frozenset(r.strip() for r in raw_roles.split(",") if r.strip())
        zed_token = headers.get("x-zed-token")
        return service_mod.Principal(
            principal_id=principal_id,
            tenant_id=tenant_id,
            roles=roles,
            zed_token=zed_token.strip() if zed_token and zed_token.strip() else None,
        )

    @staticmethod
    async def _send_json(
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        reason = _STATUS_REASONS.get(status_code, "OK")
        lines = [
            f"HTTP/1.1 {status_code} {reason}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        header_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(header_bytes + body)
        await writer.drain()

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        code: str,
        message: str,
        correlation_id: str,
        *,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        envelope = schema_mod.ErrorEnvelope(
            code=code,
            message=message,
            retryable=retryable,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details or {},
        )
        await self._send_json(
            writer,
            status_code,
            envelope.to_dict(),
            {"X-Correlation-Id": correlation_id},
        )

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        correlation_id = uuid.uuid4().hex
        try:
            parsed = await self._read_http_request(reader)
            if parsed is None:
                return
            method, target, headers, body = parsed
            correlation_id = headers.get("x-correlation-id", "").strip() or correlation_id
            path = urllib.parse.urlsplit(target).path

            if method == "GET" and path == "/healthz":
                await self._send_json(
                    writer,
                    200,
                    self._service.healthz(),
                    {"X-Correlation-Id": correlation_id},
                )
                return

            normalized_path = path.rstrip("/") if path != "/" else "/"
            if normalized_path == BASE_PATH:
                if method != "POST":
                    await self._send_json(
                        writer,
                        405,
                        {"error": "Method not allowed", "code": "OWN18_METHOD_NOT_ALLOWED"},
                        {"X-Correlation-Id": correlation_id},
                    )
                    return
                await self._handle_post_submit(writer, headers, body, correlation_id)
                return

            prefix = f"{BASE_PATH}/"
            if path.startswith(prefix):
                remainder = path[len(prefix) :]
                if remainder.endswith("/stream") and "/" not in remainder[:-7]:
                    job_id = urllib.parse.unquote(remainder[:-7])
                    if method != "GET":
                        await self._send_json(
                            writer,
                            405,
                            {"error": "Method not allowed", "code": "OWN18_METHOD_NOT_ALLOWED"},
                            {"X-Correlation-Id": correlation_id},
                        )
                        return
                    await self._handle_get_stream(writer, headers, job_id, correlation_id)
                    return

                if remainder and "/" not in remainder:
                    job_id = urllib.parse.unquote(remainder)
                    if method != "GET":
                        await self._send_json(
                            writer,
                            405,
                            {"error": "Method not allowed", "code": "OWN18_METHOD_NOT_ALLOWED"},
                            {"X-Correlation-Id": correlation_id},
                        )
                        return
                    await self._handle_get_job(writer, headers, job_id, correlation_id)
                    return

            await self._send_json(
                writer,
                404,
                {"error": "Route not found", "code": "OWN18_NOT_FOUND"},
                {"X-Correlation-Id": correlation_id},
            )
        except _HttpRequestParseError as exc:
            await self._send_json(
                writer,
                exc.status_code,
                {"error": str(exc), "code": "OWN18_BAD_REQUEST"},
                {"X-Correlation-Id": correlation_id},
            )
        except asyncio.IncompleteReadError:
            await self._send_json(
                writer,
                400,
                {"error": "Incomplete HTTP request body", "code": "OWN18_BAD_REQUEST"},
                {"X-Correlation-Id": correlation_id},
            )
        except Exception as exc:
            await self._send_json(
                writer,
                500,
                {"error": f"Internal server error: {exc}", "code": "OWN18_INTERNAL_ERROR"},
                {"X-Correlation-Id": correlation_id},
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_post_submit(
        self,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        body: bytes,
        correlation_id: str,
    ) -> None:
        principal = self._extract_principal(headers)
        if not principal.principal_id or not principal.tenant_id:
            await self._send_json(
                writer,
                401,
                {
                    "error": "Missing authentication headers (X-Tenant-Id, X-Principal-Id)",
                    "code": "OWN18_UNAUTHORIZED",
                },
                {"X-Correlation-Id": correlation_id},
            )
            return

        idempotency_key = headers.get("idempotency-key", "").strip()
        if not idempotency_key:
            await self._send_json(
                writer,
                400,
                {
                    "error": "Missing required Idempotency-Key header",
                    "code": "OWN18_MISSING_IDEMPOTENCY_KEY",
                },
                {"X-Correlation-Id": correlation_id},
            )
            return

        try:
            raw_payload = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            await self._send_json(
                writer,
                400,
                {"error": f"Invalid JSON body: {exc}", "code": "OWN18_INVALID_JSON"},
                {"X-Correlation-Id": correlation_id},
            )
            return

        if not isinstance(raw_payload, dict):
            await self._send_json(
                writer,
                400,
                {"error": "JSON body must be an object", "code": "OWN18_INVALID_JSON"},
                {"X-Correlation-Id": correlation_id},
            )
            return

        try:
            result = await self._service.submit(
                principal=principal,
                raw_payload=raw_payload,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            )
        except service_mod.AuthorizationError as exc:
            await self._send_error(writer, exc.status_code, exc.code, str(exc), correlation_id)
            return
        except service_mod.SsrfBlockedError as exc:
            await self._send_error(writer, exc.status_code, exc.code, str(exc), correlation_id)
            return
        except schema_mod.SchemaValidationError as exc:
            await self._send_error(
                writer,
                422,
                exc.code,
                str(exc),
                correlation_id,
                details={"field": exc.field} if exc.field else {},
            )
            return
        except service_mod.PoolUnavailableError as exc:
            await self._send_error(
                writer,
                exc.status_code,
                "OWN18_PROVIDER_UNAVAILABLE",
                str(exc),
                correlation_id,
                retryable=exc.retryable,
            )
            return

        status_code = 200 if result.idempotent_replay else 201
        await self._send_json(
            writer,
            status_code,
            result.to_dict(),
            {
                "X-Correlation-Id": result.correlation_id or correlation_id,
                "X-Idempotent-Replay": "true" if result.idempotent_replay else "false",
            },
        )

    async def _handle_get_job(
        self,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        job_id: str,
        correlation_id: str,
    ) -> None:
        principal = self._extract_principal(headers)
        try:
            job = self._service.get_job(principal, job_id, correlation_id=correlation_id)
        except service_mod.AuthorizationError as exc:
            await self._send_error(writer, exc.status_code, exc.code, str(exc), correlation_id)
            return

        if job is None:
            await self._send_json(
                writer,
                404,
                {"error": f"Job not found: {job_id}", "code": "OWN18_NOT_FOUND"},
                {"X-Correlation-Id": correlation_id},
            )
            return

        await self._send_json(
            writer,
            200,
            job,
            {"X-Correlation-Id": correlation_id},
        )

    async def _handle_get_stream(
        self,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        job_id: str,
        correlation_id: str,
    ) -> None:
        principal = self._extract_principal(headers)
        events: list[Any] = []
        try:
            async for event in self._service.stream_events(principal, job_id):
                events.append(event)
        except service_mod.AuthorizationError as exc:
            await self._send_error(writer, exc.status_code, exc.code, str(exc), correlation_id)
            return
        except KeyError:
            await self._send_json(
                writer,
                404,
                {"error": f"Job not found: {job_id}", "code": "OWN18_NOT_FOUND"},
                {"X-Correlation-Id": correlation_id},
            )
            return

        header_lines = [
            "HTTP/1.1 200 OK",
            "Content-Type: text/event-stream",
            "Cache-Control: no-cache",
            "Connection: close",
            f"X-Correlation-Id: {correlation_id}",
        ]
        writer.write(("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1"))
        await writer.drain()

        for event in events:
            writer.write(event.to_sse_frame().encode("utf-8"))
            await writer.drain()


async def _degraded_pool_executor(
    _plan: Any,
    _config: service_mod.ResilienceConfig,
) -> dict[str, Any]:
    raise service_mod.PoolUnavailableError(
        "Simulated degraded HTTP/3 QUIC pool",
        status_code=503,
        retryable=True,
    )


async def run_server(
    host: str,
    port: int,
    db_path: Path,
    *,
    simulate_degraded_pool: bool = False,
) -> None:
    pool_executor = _degraded_pool_executor if simulate_degraded_pool else None
    service = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=db_path,
        pool_executor=pool_executor,
    )
    server = AcceleratorHttpServer(service=service, host=host, port=port)
    try:
        bound_host, bound_port = await server.start()
        print(
            json.dumps(
                {
                    "status": "listening",
                    "host": bound_host,
                    "port": bound_port,
                    "base_path": BASE_PATH,
                    "db_path": str(db_path),
                    "simulate_degraded_pool": simulate_degraded_pool,
                }
            ),
            flush=True,
        )
        stop_event = asyncio.Event()
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()
        service.close()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the Multi-Stream HTTP/3 QUIC Accelerator HTTP/1.1 + SSE server."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=0, help="Bind port (0 for ephemeral)")
    parser.add_argument(
        "--db-path",
        type=Path,
        required=True,
        help="Path to SQLite state database file",
    )
    parser.add_argument(
        "--simulate-degraded-pool",
        action="store_true",
        help="Simulate upstream pool failure to exercise deterministic offline fallback",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    asyncio.run(
        run_server(
            host=args.host,
            port=args.port,
            db_path=args.db_path,
            simulate_degraded_pool=args.simulate_degraded_pool,
        )
    )


__all__ = [
    "BASE_PATH",
    "AcceleratorHttpServer",
    "run_server",
]
