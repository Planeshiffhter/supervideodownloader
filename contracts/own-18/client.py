"""Typed Python 3.13 stdlib-only HTTP/SSE client and contract validator for OWN-18.

Implements:
- ``AcceleratorClient``: async HTTP/1.1 + Server-Sent Events client built on
  ``asyncio.open_connection`` with zero third-party dependencies.
- ``ContractValidator``: loads the frozen Q2-27 OWN-18 OpenAPI 3.1.0 spec and
  Draft 2020-12 JSON Schemas from ``contracts/own-18/`` and validates specs,
  email extract payloads, SSE event payloads, and ``[SES-2]`` error envelopes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from datetime import datetime
import json
from pathlib import Path
import re
import ssl
from typing import Any
from urllib.parse import quote, urlparse

OPENAPI_FILENAME = "contracts.download.rpc.v1.openapi.yaml"
EMAIL_EXTRACT_SCHEMA_FILENAME = "contracts.email.extract.v1.schema.json"
SSE_EVENT_SCHEMA_FILENAME = (
    "com.aether.r13.multi_stream_http_3_quic_accelerator.v1.schema.json"
)

ACCELERATOR_BASE_PATH = (
    "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator"
)
HEALTHZ_PATH = "/healthz"

SSE_EVENT_TYPE = "com.aether.r13.multi_stream_http_3_quic_accelerator.v1"
EMAIL_EXTRACT_CONTRACT_VERSION = "contracts.email.extract.v1"
PROVIDER_UNAVAILABLE_CODE = "OWN18_PROVIDER_UNAVAILABLE"

REQUIRED_OPENAPI_PATHS: tuple[str, ...] = (
    HEALTHZ_PATH,
    ACCELERATOR_BASE_PATH,
    f"{ACCELERATOR_BASE_PATH}/{{job_id}}",
    f"{ACCELERATOR_BASE_PATH}/{{job_id}}/stream",
)

REQUIRED_OPENAPI_HEADERS: tuple[str, ...] = (
    "X-Tenant-Id",
    "X-Principal-Id",
    "X-Principal-Roles",
    "Idempotency-Key",
    "X-Zed-Token",
    "X-Correlation-Id",
)

REQUIRED_OPENAPI_SCHEMAS: tuple[str, ...] = (
    "AcceleratorRequest",
    "DagNode",
    "CompiledPlan",
    "CompiledSegment",
    "JobResponse",
    "ErrorEnvelope",
    "StateTransition",
    "AcceleratorEvent",
    "HealthResponse",
    "EmailExtractRef",
)

ERROR_ENVELOPE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "code",
        "message",
        "retryable",
        "degraded_fallback_used",
        "correlation_id",
        "details",
    }
)


def _format_roles(roles: Sequence[str] | str) -> str:
    if isinstance(roles, str):
        return roles
    return ",".join(role.strip() for role in roles if role.strip())


def _is_valid_datetime(value: str) -> bool:
    if "T" not in value and "t" not in value:
        return False
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_valid_uri(value: str) -> bool:
    parsed = urlparse(value)
    return bool(parsed.scheme and (parsed.netloc or parsed.path))


def _resolve_json_pointer(root: Mapping[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported external or relative $ref: {ref}")
    current: Any = root
    for segment in ref[2:].split("/"):
        unescaped = segment.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, Mapping) or unescaped not in current:
            raise KeyError(f"Unable to resolve $ref segment {unescaped!r} in {ref}")
        current = current[unescaped]
    return current


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def _validate_against_schema(
    instance: Any,
    schema: Mapping[str, Any],
    root_schema: Mapping[str, Any],
    path: str = "$",
) -> list[str]:
    """Validate a JSON-compatible value against a Draft 2020-12 JSON Schema subset."""
    errors: list[str] = []

    if "$ref" in schema:
        try:
            target = _resolve_json_pointer(root_schema, str(schema["$ref"]))
        except (KeyError, ValueError) as exc:
            return [f"{path}: {exc}"]
        if not isinstance(target, Mapping):
            return [f"{path}: $ref target is not an object schema"]
        errors.extend(_validate_against_schema(instance, target, root_schema, path))
        return errors

    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _matches_json_type(instance, expected_type):
            errors.append(
                f"{path}: expected type '{expected_type}', got '{type(instance).__name__}'"
            )
            return errors
    elif isinstance(expected_type, list):
        if not any(_matches_json_type(instance, t) for t in expected_type):
            errors.append(
                f"{path}: expected one of types {expected_type}, got '{type(instance).__name__}'"
            )
            return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected constant {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in allowed enum {schema['enum']!r}")

    if isinstance(instance, str):
        min_length = schema.get("minLength")
        if isinstance(min_length, int) and len(instance) < min_length:
            errors.append(f"{path}: string length {len(instance)} < minLength {min_length}")
        max_length = schema.get("maxLength")
        if isinstance(max_length, int) and len(instance) > max_length:
            errors.append(f"{path}: string length {len(instance)} > maxLength {max_length}")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, instance) is None:
            errors.append(f"{path}: string {instance!r} does not match pattern {pattern!r}")
        fmt = schema.get("format")
        if fmt == "date-time" and not _is_valid_datetime(instance):
            errors.append(f"{path}: invalid RFC 3339 date-time {instance!r}")
        elif fmt == "uri" and not _is_valid_uri(instance):
            errors.append(f"{path}: invalid URI {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and instance < minimum:
            errors.append(f"{path}: value {instance} < minimum {minimum}")
        maximum = schema.get("maximum")
        if isinstance(maximum, (int, float)) and instance > maximum:
            errors.append(f"{path}: value {instance} > maximum {maximum}")

    if isinstance(instance, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and len(instance) < min_items:
            errors.append(f"{path}: array length {len(instance)} < minItems {min_items}")
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and len(instance) > max_items:
            errors.append(f"{path}: array length {len(instance)} > maxItems {max_items}")
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(instance):
                errors.extend(
                    _validate_against_schema(
                        item, item_schema, root_schema, f"{path}[{idx}]"
                    )
                )

    if isinstance(instance, dict):
        required_fields = schema.get("required", [])
        if isinstance(required_fields, list):
            for field in required_fields:
                if field not in instance:
                    errors.append(f"{path}: missing required field '{field}'")

        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        if isinstance(properties, Mapping):
            for key, prop_schema in properties.items():
                if key in instance and isinstance(prop_schema, Mapping):
                    errors.extend(
                        _validate_against_schema(
                            instance[key], prop_schema, root_schema, f"{path}.{key}"
                        )
                    )
            for key, val in instance.items():
                if key not in properties:
                    if additional is False:
                        errors.append(f"{path}: unexpected additional property '{key}'")
                    elif isinstance(additional, Mapping):
                        errors.extend(
                            _validate_against_schema(
                                val, additional, root_schema, f"{path}.{key}"
                            )
                        )

    return errors


def _decode_chunked_body(raw_body: bytes) -> bytes:
    """Decode an HTTP/1.1 Transfer-Encoding: chunked payload."""
    out = bytearray()
    pos = 0
    total = len(raw_body)
    while pos < total:
        line_end = raw_body.find(b"\r\n", pos)
        if line_end == -1:
            break
        size_token = raw_body[pos:line_end].split(b";", 1)[0].strip()
        if not size_token:
            break
        chunk_size = int(size_token, 16)
        pos = line_end + 2
        if chunk_size == 0:
            break
        out.extend(raw_body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    """Parse raw text/event-stream content into structured {id, event, data} dicts."""
    frames: list[dict[str, Any]] = []
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    for block in normalized.split("\n\n"):
        if not block.strip():
            continue
        event_id: str | None = None
        event_name: str | None = None
        data_lines: list[str] = []
        for line in block.split("\n"):
            if not line or line.startswith(":"):
                continue
            field, sep, value = line.partition(":")
            if sep and value.startswith(" "):
                value = value[1:]
            if field == "id":
                event_id = value
            elif field == "event":
                event_name = value
            elif field == "data":
                data_lines.append(value)
        if event_id is None and event_name is None and not data_lines:
            continue
        raw_data = "\n".join(data_lines)
        parsed_data: Any = raw_data
        if raw_data:
            try:
                parsed_data = json.loads(raw_data)
            except json.JSONDecodeError:
                parsed_data = raw_data
        frames.append(
            {
                "id": event_id,
                "event": event_name,
                "data": parsed_data,
            }
        )
    return frames


class AcceleratorClient:
    """Async HTTP/1.1 and SSE client for OWN-18 using ``asyncio.open_connection``."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        *,
        timeout: float = 15.0,
        use_ssl: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.use_ssl = use_ssl

    async def _send_raw_request(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        ssl_context = ssl.create_default_context() if self.use_ssl else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=ssl_context),
            timeout=self.timeout,
        )
        try:
            host_header = (
                self.host
                if (self.port == 80 and not self.use_ssl)
                or (self.port == 443 and self.use_ssl)
                else f"{self.host}:{self.port}"
            )
            request_headers: dict[str, str] = {
                "Host": host_header,
                "Connection": "close",
            }
            if headers:
                request_headers.update(headers)
            if body or method in ("POST", "PUT", "PATCH"):
                request_headers.setdefault("Content-Length", str(len(body)))

            header_lines = [f"{method} {path} HTTP/1.1"]
            header_lines.extend(f"{k}: {v}" for k, v in request_headers.items())
            raw_request = ("\r\n".join(header_lines) + "\r\n\r\n").encode("utf-8") + body

            writer.write(raw_request)
            await asyncio.wait_for(writer.drain(), timeout=self.timeout)

            status_line = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not status_line:
                raise ConnectionError("Server closed connection before sending HTTP status line")
            status_parts = status_line.decode("latin-1").strip().split(" ", 2)
            if len(status_parts) < 2 or not status_parts[1].isdigit():
                raise ValueError(f"Malformed HTTP status line: {status_line!r}")
            status_code = int(status_parts[1])

            response_headers: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
                if not line or line in (b"\r\n", b"\n"):
                    break
                decoded = line.decode("latin-1").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    response_headers[k.strip().lower()] = v.strip()

            transfer_encoding = response_headers.get("transfer-encoding", "").lower()
            content_length_str = response_headers.get("content-length")

            if "chunked" in transfer_encoding:
                raw_payload = await asyncio.wait_for(reader.read(), timeout=self.timeout)
                payload = _decode_chunked_body(raw_payload)
            elif content_length_str is not None and content_length_str.isdigit():
                payload = await asyncio.wait_for(
                    reader.readexactly(int(content_length_str)),
                    timeout=self.timeout,
                )
            else:
                payload = await asyncio.wait_for(reader.read(), timeout=self.timeout)

            return status_code, response_headers, payload
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    @staticmethod
    def _decode_json_body(payload: bytes) -> dict[str, Any]:
        if not payload:
            return {}
        decoded = json.loads(payload.decode("utf-8"))
        if isinstance(decoded, dict):
            return decoded
        return {"data": decoded}

    @staticmethod
    def _build_auth_headers(
        tenant_id: str,
        principal_id: str,
        roles: Sequence[str] | str,
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "X-Tenant-Id": tenant_id,
            "X-Principal-Id": principal_id,
            "X-Principal-Roles": _format_roles(roles),
        }
        if zed_token is not None:
            headers["X-Zed-Token"] = zed_token
        if correlation_id is not None:
            headers["X-Correlation-Id"] = correlation_id
        return headers

    async def healthz(self) -> tuple[int, dict[str, Any]]:
        """Call ``GET /healthz`` and return ``(status_code, body_dict)``."""
        status, _, payload = await self._send_raw_request(
            "GET",
            HEALTHZ_PATH,
            headers={"Accept": "application/json"},
        )
        return status, self._decode_json_body(payload)

    async def submit(
        self,
        tenant_id: str,
        principal_id: str,
        roles: Sequence[str] | str,
        idempotency_key: str,
        payload: dict[str, Any],
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Call ``POST /api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator``."""
        headers = self._build_auth_headers(
            tenant_id=tenant_id,
            principal_id=principal_id,
            roles=roles,
            zed_token=zed_token,
            correlation_id=correlation_id,
        )
        headers["Idempotency-Key"] = idempotency_key
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        status, resp_headers, resp_payload = await self._send_raw_request(
            "POST",
            ACCELERATOR_BASE_PATH,
            headers=headers,
            body=body,
        )
        return status, resp_headers, self._decode_json_body(resp_payload)

    async def get_job(
        self,
        tenant_id: str,
        principal_id: str,
        roles: Sequence[str] | str,
        job_id: str,
        zed_token: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Call ``GET /api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator/{job_id}``."""
        headers = self._build_auth_headers(
            tenant_id=tenant_id,
            principal_id=principal_id,
            roles=roles,
            zed_token=zed_token,
        )
        headers["Accept"] = "application/json"
        encoded_job_id = quote(job_id, safe="")
        status, _, resp_payload = await self._send_raw_request(
            "GET",
            f"{ACCELERATOR_BASE_PATH}/{encoded_job_id}",
            headers=headers,
        )
        return status, self._decode_json_body(resp_payload)

    async def stream_events(
        self,
        tenant_id: str,
        principal_id: str,
        roles: Sequence[str] | str,
        job_id: str,
        zed_token: str | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Call ``GET .../multi-stream-http-3-quic-accelerator/{job_id}/stream`` and parse SSE frames."""
        headers = self._build_auth_headers(
            tenant_id=tenant_id,
            principal_id=principal_id,
            roles=roles,
            zed_token=zed_token,
        )
        headers["Accept"] = "text/event-stream"
        encoded_job_id = quote(job_id, safe="")
        status, resp_headers, resp_payload = await self._send_raw_request(
            "GET",
            f"{ACCELERATOR_BASE_PATH}/{encoded_job_id}/stream",
            headers=headers,
        )
        content_type = resp_headers.get("content-type", "").lower()
        if status == 200 or "text/event-stream" in content_type:
            frames = _parse_sse_frames(resp_payload.decode("utf-8"))
            return status, frames
        if resp_payload:
            try:
                error_body = self._decode_json_body(resp_payload)
                return status, [{"id": None, "event": "error", "data": error_body}]
            except json.JSONDecodeError:
                return status, [
                    {"id": None, "event": "error", "data": resp_payload.decode("utf-8", errors="replace")}
                ]
        return status, []


class ContractValidator:
    """Loads OWN-18 contracts from disk and validates OpenAPI, JSON Schemas, and error envelopes."""

    def __init__(self, contracts_dir: Path | str | None = None) -> None:
        self.contracts_dir = (
            Path(contracts_dir)
            if contracts_dir is not None
            else Path(__file__).resolve().parent
        )
        self.openapi_path = self.contracts_dir / OPENAPI_FILENAME
        self.email_extract_schema_path = (
            self.contracts_dir / EMAIL_EXTRACT_SCHEMA_FILENAME
        )
        self.sse_event_schema_path = self.contracts_dir / SSE_EVENT_SCHEMA_FILENAME

        self.openapi_text: str = self.openapi_path.read_text(encoding="utf-8")
        self.email_extract_schema: dict[str, Any] = json.loads(
            self.email_extract_schema_path.read_text(encoding="utf-8")
        )
        self.sse_event_schema: dict[str, Any] = json.loads(
            self.sse_event_schema_path.read_text(encoding="utf-8")
        )

    def validate_openapi_spec(self) -> list[str]:
        """Verify OpenAPI 3.1.0 header, paths, headers, schemas, and required OWN-18 tokens."""
        errors: list[str] = []
        text = self.openapi_text

        if not re.search(r"(?m)^openapi:\s*['\"]?3\.1\.0['\"]?\s*$", text):
            errors.append("OpenAPI specification must declare 'openapi: 3.1.0'.")

        for path in REQUIRED_OPENAPI_PATHS:
            if f"{path}:" not in text:
                errors.append(f"OpenAPI specification is missing required path: {path}")

        for header in REQUIRED_OPENAPI_HEADERS:
            if header not in text:
                errors.append(f"OpenAPI specification is missing header: {header}")

        for schema_name in REQUIRED_OPENAPI_SCHEMAS:
            if not re.search(rf"(?m)^\s+{re.escape(schema_name)}:\s*$", text):
                errors.append(
                    f"OpenAPI specification is missing components/schemas/{schema_name}"
                )

        if PROVIDER_UNAVAILABLE_CODE not in text:
            errors.append(
                f"OpenAPI specification is missing error code: {PROVIDER_UNAVAILABLE_CODE}"
            )

        if SSE_EVENT_TYPE not in text:
            errors.append(
                f"OpenAPI specification is missing SSE event identifier: {SSE_EVENT_TYPE}"
            )

        if EMAIL_EXTRACT_CONTRACT_VERSION not in text:
            errors.append(
                "OpenAPI specification is missing email extract contract identifier: "
                f"{EMAIL_EXTRACT_CONTRACT_VERSION}"
            )

        return errors

    def validate_email_extract_payload(self, payload: dict[str, Any]) -> list[str]:
        """Validate a payload against ``contracts.email.extract.v1.schema.json``."""
        if not isinstance(payload, dict):
            return ["$: payload must be a JSON object"]
        return _validate_against_schema(
            payload, self.email_extract_schema, self.email_extract_schema
        )

    def validate_event_payload(self, event: dict[str, Any]) -> list[str]:
        """Validate an event dict against ``com.aether.r13.multi_stream_http_3_quic_accelerator.v1.schema.json``."""
        if not isinstance(event, dict):
            return ["$: event payload must be a JSON object"]
        return _validate_against_schema(
            event, self.sse_event_schema, self.sse_event_schema
        )

    def validate_error_envelope(self, envelope: dict[str, Any]) -> list[str]:
        """Verify exact [SES-2] ErrorEnvelope fields and strict Python types."""
        errors: list[str] = []
        if not isinstance(envelope, dict):
            return ["$: error envelope must be a JSON object"]

        keys = set(envelope.keys())
        missing = sorted(ERROR_ENVELOPE_REQUIRED_FIELDS - keys)
        extra = sorted(keys - ERROR_ENVELOPE_REQUIRED_FIELDS)
        for field in missing:
            errors.append(f"$: missing required [SES-2] field '{field}'")
        for field in extra:
            errors.append(f"$: unexpected [SES-2] field '{field}'")

        code = envelope.get("code")
        if "code" in envelope and (not isinstance(code, str) or not code.strip()):
            errors.append("$.code: must be a non-empty string")

        message = envelope.get("message")
        if "message" in envelope and (
            not isinstance(message, str) or not message.strip()
        ):
            errors.append("$.message: must be a non-empty string")

        retryable = envelope.get("retryable")
        if "retryable" in envelope and not isinstance(retryable, bool):
            errors.append("$.retryable: must be a boolean")

        degraded = envelope.get("degraded_fallback_used")
        if "degraded_fallback_used" in envelope and not isinstance(degraded, bool):
            errors.append("$.degraded_fallback_used: must be a boolean")

        correlation_id = envelope.get("correlation_id")
        if "correlation_id" in envelope and (
            not isinstance(correlation_id, str) or not correlation_id.strip()
        ):
            errors.append("$.correlation_id: must be a non-empty string")

        details = envelope.get("details")
        if "details" in envelope and not isinstance(details, dict):
            errors.append("$.details: must be a JSON object (dict)")

        return errors


__all__ = [
    "ACCELERATOR_BASE_PATH",
    "AcceleratorClient",
    "ContractValidator",
    "EMAIL_EXTRACT_CONTRACT_VERSION",
    "EMAIL_EXTRACT_SCHEMA_FILENAME",
    "ERROR_ENVELOPE_REQUIRED_FIELDS",
    "HEALTHZ_PATH",
    "OPENAPI_FILENAME",
    "PROVIDER_UNAVAILABLE_CODE",
    "REQUIRED_OPENAPI_HEADERS",
    "REQUIRED_OPENAPI_PATHS",
    "REQUIRED_OPENAPI_SCHEMAS",
    "SSE_EVENT_SCHEMA_FILENAME",
    "SSE_EVENT_TYPE",
]
