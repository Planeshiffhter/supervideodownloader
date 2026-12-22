"""Typed Python client for the mounted F02 v2 loopback queue contract.

Uses a separately issued foundation credential; F16 grant metadata is not
a substitute for the runtime authorization guard. No worker or release API.
"""

from __future__ import annotations

import http.client
import json
import re
from dataclasses import dataclass

COLLECTION = "/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher"
STATUS_VALUES = frozenset(
    {
        "queued",
        "streaming",
        "paused",
        "backpressured",
        "verifying",
        "completed",
        "failed",
        "cancelled",
    }
)
MAX_RESPONSE_BYTES = 1024 * 1024


class ContractError(ValueError):
    """A response did not match the installed contract."""


class ApiError(RuntimeError):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(f"F02 HTTP {status}: {code}")


@dataclass(frozen=True, slots=True)
class FetchStatus:
    id: str
    dataset_name: str
    total_bytes: int
    bytes_verified: int
    status: str
    version: int

    @classmethod
    def parse(cls, value: object) -> FetchStatus:
        if (
            not isinstance(value, dict)
            or set(value)
            != {
                "id",
                "dataset_name",
                "total_bytes",
                "bytes_verified",
                "status",
                "version",
            }
            or not isinstance(value["id"], str)
            or not re.fullmatch(r"f02_[0-9a-f]{24}", value["id"])
            or not isinstance(value["dataset_name"], str)
            or type(value["total_bytes"]) is not int
            or value["total_bytes"] < 1
            or type(value["bytes_verified"]) is not int
            or not 0 <= value["bytes_verified"] <= value["total_bytes"]
            or not isinstance(value["status"], str)
            or value["status"] not in STATUS_VALUES
            or type(value["version"]) is not int
            or value["version"] < 1
        ):
            raise ContractError("Invalid F02 status response.")
        return cls(**value)


class F02Client:
    """Fixed 127.0.0.1 port, no HTTP redirect following or proxy environment."""

    def __init__(self, port: int, api_key: str):
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Valid loopback port required.")
        if not isinstance(api_key, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,512}", api_key
        ):
            raise ValueError("A valid foundation credential is required.")
        self._port = port
        self._api_key = api_key

    @staticmethod
    def _path(fetch_id: str) -> str:
        if not isinstance(fetch_id, str) or not re.fullmatch(
            r"f02_[0-9a-f]{24}", fetch_id
        ):
            raise ValueError("Invalid fetch ID.")
        return COLLECTION + "/" + fetch_id

    def _request(self, method: str, path: str, expected: int, *, body=None, key=None):
        headers = {"X-API-Key": self._api_key, "Accept": "application/json"}
        payload = None
        if body is not None:
            payload = json.dumps(body, allow_nan=False).encode()
            headers["Content-Type"] = "application/json"
        if key is not None:
            if not isinstance(key, str) or not re.fullmatch(r"[\x21-\x7e]{1,128}", key):
                raise ValueError("Non-empty printable idempotency key required.")
            headers["Idempotency-Key"] = key
        connection = http.client.HTTPConnection("127.0.0.1", self._port, timeout=5)
        try:
            connection.request(method, path, body=payload, headers=headers)
            with connection.getresponse() as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ContractError("F02 response exceeds client limit.")
                if response.status != expected:
                    code = "UNEXPECTED_RESPONSE"
                    try:
                        error = json.loads(raw)
                        if isinstance(error, dict):
                            candidate = error.get("code")
                            if isinstance(error.get("error"), dict):
                                candidate = error["error"].get("code", candidate)
                            if isinstance(candidate, str) and re.fullmatch(
                                r"[A-Z0-9_]{1,80}", candidate
                            ):
                                code = candidate
                    except (ValueError, UnicodeError):
                        pass
                    raise ApiError(response.status, code)
                if (
                    response.getheader("Content-Type", "").split(";")[0].strip()
                    != "application/json"
                ):
                    raise ContractError("Expected JSON status response.")
                if response.getheader("Cache-Control") != "no-store":
                    raise ContractError("Private status must not be cacheable.")
                try:
                    return json.loads(raw)
                except (ValueError, UnicodeError) as error:
                    raise ContractError("Invalid F02 JSON response.") from error
        finally:
            connection.close()

    def create(
        self,
        *,
        source_url: str,
        dataset_name: str,
        total_bytes: int,
        idempotency_key: str,
        expected_blake3: str | None = None,
        expected_blake2b_256: str | None = None,
        chunk_size_bytes: int = 1048576,
    ) -> FetchStatus:
        if (expected_blake3 is None) == (expected_blake2b_256 is None):
            raise ValueError("Exactly one expected digest is required.")
        if not idempotency_key:
            raise ValueError("Idempotency key required.")
        body = dict(
            source_url=source_url,
            dataset_name=dataset_name,
            total_bytes=total_bytes,
            chunk_size_bytes=chunk_size_bytes,
        )
        if expected_blake3 is not None:
            body["expected_blake3"] = expected_blake3
        else:
            body["expected_blake2b_256"] = expected_blake2b_256
        return FetchStatus.parse(
            self._request("POST", COLLECTION, 201, body=body, key=idempotency_key)
        )

    def get(self, fetch_id: str) -> FetchStatus:
        return FetchStatus.parse(self._request("GET", self._path(fetch_id), 200))

    def list(self) -> tuple[FetchStatus, ...]:
        result = self._request("GET", COLLECTION, 200)
        if (
            not isinstance(result, dict)
            or set(result) != {"items", "limit"}
            or result["limit"] != 100
            or not isinstance(result["items"], list)
            or len(result["items"]) > 100
        ):
            raise ContractError("Invalid F02 collection response.")
        return tuple(FetchStatus.parse(item) for item in result["items"])

    def cancel(self, fetch_id: str, *, expected_version: int) -> FetchStatus:
        if type(expected_version) is not int or expected_version < 1:
            raise ValueError("Positive version required.")
        return FetchStatus.parse(
            self._request(
                "POST",
                self._path(fetch_id) + "/cancel",
                200,
                body={"expected_version": expected_version},
            )
        )
