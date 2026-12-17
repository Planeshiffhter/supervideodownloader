"""R13-F27: Enterprise SSO (SAML/OIDC), SCIM 2.0 & Immutable Audit Log Adapter.

THIN-ADAPTER (Owner R22, OWN-19 ``contracts.auth.rebac.grpc.v1``, deps R07/R22, [SES-5]).

Implements:
- OIDC ID-Token & SAML 2.0 envelope assertion verification (issuer, audience,
  nonce, clock-skew-bounded expiry, HMAC-SHA256 signature, and IdP-group-to-role mapping).
- Atomic SCIM 2.0 Users/Groups (PUT/PATCH/DELETE) to R22 Zanzibar tuple diff mapper
  inside a single SQLite transaction (<50ms propagation SLA).
- Append-only SHA-256 hash-chained immutable audit log with DB triggers and
  cryptographic chain verification detecting tampering or deletion.
- [SES-1] Tenant isolation, Idempotency-Key deduplication (201/200/409), cross-tenant
  IDOR protection (404), SSRF validation on upstream IdP/R22 URLs, fail-closed writes.
- [SES-2] Circuit breaker (5 failures / 30s recovery), 3 jittered retries on 429/5xx,
  structured ``OWN19_PROVIDER_UNAVAILABLE`` error envelope, durable local SCIM staging
  and audit fallback (<500ms).
- [SES-3] Non-blocking OTel span ring buffer (1000 events) and static feature flags.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import random
import re
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

FEATURE_ID = "R13-F27"
OWNER_ID = "R22"
CONTRACT_REF = "contracts.auth.rebac.grpc.v1"
CLOUDEVENT_TYPE = "com.aether.r13.sso_saml_oidc_scim_immutable_audit_log.v1"
BASE_ENDPOINT = "/api/v2/supervideodownloader/sso-saml-oidc-scim-immutable-audit-log"
PROVIDER_UNAVAILABLE_CODE = "OWN19_PROVIDER_UNAVAILABLE"
GENESIS_HASH = "0" * 64

_SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_.:@/-]{1,128}$")
_SAFE_TUPLE_PART_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,128}$")
_SCHEMA_RELATIVE_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "own-19"
    / "com.aether.r13.sso_saml_oidc_scim_immutable_audit_log.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SSRFValidationError(Exception):
    """Raised when an upstream URL fails SSRF security validation."""


class SSOAssertionError(Exception):
    """Raised when an OIDC or SAML assertion fails verification (fail-closed)."""

    def __init__(self, reason: str, *, code: str = "SSO_ASSERTION_INVALID") -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


class IdempotencyConflictError(Exception):
    """Raised when an Idempotency-Key is reused with a different payload."""


class UpstreamTransportError(Exception):
    """Raised by an R22 ReBAC transport on upstream HTTP or network failure."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.message = message


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_iso(dt: datetime | None = None) -> str:
    target = dt if dt is not None else _utc_now()
    return target.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(data: str) -> str:
    return parseChecksum(hashlib.sha256(data.encode("utf-8")).hexdigest())


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _validate_identifier(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_TOKEN_RE.match(cleaned):
        raise ValueError(f"Invalid {field_name}: {value!r}")
    return cleaned


def _validate_tuple_component(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_TUPLE_PART_RE.match(cleaned):
        raise ValueError(f"Invalid tuple {field_name}: {value!r}")
    return cleaned


# ---------------------------------------------------------------------------
# Frozen Dataclasses (slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F27 ([SES-3])."""

    sso_oidc_enabled: bool = True
    sso_saml_enabled: bool = True
    scim_atomic_sync_enabled: bool = True
    immutable_audit_log_enabled: bool = True
    degraded_local_fallback_enabled: bool = True
    sse_streaming_enabled: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "sso_oidc_enabled": self.sso_oidc_enabled,
            "sso_saml_enabled": self.sso_saml_enabled,
            "scim_atomic_sync_enabled": self.scim_atomic_sync_enabled,
            "immutable_audit_log_enabled": self.immutable_audit_log_enabled,
            "degraded_local_fallback_enabled": self.degraded_local_fallback_enabled,
            "sse_streaming_enabled": self.sse_streaming_enabled,
        }


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    """Circuit breaker configuration ([SES-2]: 5 failures / 30s recovery)."""

    failure_threshold: int = 5
    recovery_timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class SpanEvent:
    """Single non-blocking OpenTelemetry span record."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_iso: str
    duration_ms: float
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "name": self.name,
            "status": self.status,
            "start_time_iso": self.start_time_iso,
            "duration_ms": round(self.duration_ms, 4),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class RebacTuple:
    """Zanzibar/R22 relationship tuple ``object_ref#relation@subject_ref``."""

    object_ref: str
    relation: str
    subject_ref: str

    def __post_init__(self) -> None:
        _validate_tuple_component(self.object_ref, "object_ref")
        _validate_tuple_component(self.relation, "relation")
        _validate_tuple_component(self.subject_ref, "subject_ref")

    def to_zanzibar(self) -> str:
        return f"{self.object_ref}#{self.relation}@{self.subject_ref}"

    @classmethod
    def from_zanzibar(cls, raw: str) -> RebacTuple:
        if "#" not in raw or "@" not in raw:
            raise ValueError(f"Malformed Zanzibar tuple: {raw!r}")
        object_ref, rest = raw.split("#", 1)
        relation, subject_ref = rest.split("@", 1)
        return cls(object_ref=object_ref, relation=relation, subject_ref=subject_ref)


@dataclass(frozen=True, slots=True)
class RebacTupleDiff:
    """Minimal atomic add/remove diff for R22 relationship tuples."""

    added: tuple[RebacTuple, ...] = ()
    removed: tuple[RebacTuple, ...] = ()

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "added": [item.to_zanzibar() for item in self.added],
            "removed": [item.to_zanzibar() for item in self.removed],
        }


@dataclass(frozen=True, slots=True)
class TrustedIssuerConfig:
    """Trusted OIDC/SAML Identity Provider configuration."""

    issuer: str
    audience: str
    shared_secret: str
    group_role_map: Mapping[str, str] = field(default_factory=dict)
    jwks_url: str | None = None
    metadata_url: str | None = None
    max_clock_skew_seconds: int = 30


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """OWN-19 CloudEvents v1.0 envelope."""

    specversion: str
    id: str
    source: str
    type: str
    subject: str
    time: str
    datacontenttype: str
    tenantid: str
    correlationid: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "subject": self.subject,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "tenantid": self.tenantid,
            "correlationid": self.correlationid,
            "data": dict(self.data),
        }


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Structured error envelope for [SES-2] degraded / unavailable responses."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class SSOAssertionResult:
    """Verified OIDC/SAML assertion output."""

    protocol: str
    issuer: str
    subject: str
    audience: str
    nonce: str | None
    groups: tuple[str, ...]
    mapped_roles: tuple[str, ...]
    expires_at: str
    audit_entry_hash: str
    audit_prev_hash: str
    correlation_id: str
    cloudevent: CloudEventEnvelope

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "issuer": self.issuer,
            "subject": self.subject,
            "audience": self.audience,
            "nonce": self.nonce,
            "groups": list(self.groups),
            "mapped_roles": list(self.mapped_roles),
            "expires_at": self.expires_at,
            "audit_entry_hash": self.audit_entry_hash,
            "audit_prev_hash": self.audit_prev_hash,
            "correlation_id": self.correlation_id,
            "cloudevent": self.cloudevent.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class ScimSyncRequest:
    """Normalized SCIM 2.0 Users/Groups sync request."""

    tenant_id: str
    idempotency_key: str
    operation: str
    resource_type: str
    resource_id: str
    actor_id: str
    members: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    active: bool = True
    patch_operations: tuple[dict[str, Any], ...] = ()
    correlation_id: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "operation": self.operation.upper(),
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "actor_id": self.actor_id,
            "members": sorted(set(self.members)),
            "roles": sorted(set(self.roles)),
            "groups": sorted(set(self.groups)),
            "active": self.active,
            "patch_operations": list(self.patch_operations),
        }


@dataclass(frozen=True, slots=True)
class ScimSyncResult:
    """Outcome of an atomic SCIM-to-R22 tuple synchronization."""

    sync_id: str
    tenant_id: str
    idempotency_key: str
    status: str
    http_status: int
    replayed: bool
    diff: RebacTupleDiff
    propagation_latency_ms: float
    audit_entry_hash: str
    audit_prev_hash: str
    degraded_fallback_used: bool
    correlation_id: str
    cloudevent: CloudEventEnvelope | None
    error_envelope: StructuredErrorEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        if self.error_envelope is not None:
            return self.error_envelope.to_dict()
        return {
            "sync_id": self.sync_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "replayed": self.replayed,
            "diff": self.diff.to_dict(),
            "propagation_latency_ms": round(self.propagation_latency_ms, 4),
            "audit_entry_hash": self.audit_entry_hash,
            "audit_prev_hash": self.audit_prev_hash,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "cloudevent": self.cloudevent.to_dict() if self.cloudevent is not None else None,
        }


@dataclass(frozen=True, slots=True)
class AuditLogEntry:
    """Append-only hash-chained audit log record."""

    seq: int
    id: str
    tenant_id: str
    event_type: str
    actor_id: str
    resource_ref: str
    payload_json: str
    prev_hash: str
    entry_hash: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "id": self.id,
            "tenant_id": self.tenant_id,
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "resource_ref": self.resource_ref,
            "payload": json.loads(self.payload_json),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class AuditChainVerification:
    """Result of cryptographic verification over a tenant's immutable audit chain."""

    tenant_id: str
    valid: bool
    checked_entries: int
    broken_index: int | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "broken_index": self.broken_index,
            "reason": self.reason,
        }


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Ring Buffer
# ---------------------------------------------------------------------------


class OTelRingBuffer:
    """Fixed-capacity non-blocking OpenTelemetry span ring buffer (default 1000)."""

    def __init__(self, capacity: int = 1000) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._buffer: deque[SpanEvent] = deque(maxlen=capacity)

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def size(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        *,
        name: str,
        status: str,
        duration_ms: float,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> SpanEvent:
        event = SpanEvent(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time_iso=_utc_iso(),
            duration_ms=max(0.0, duration_ms),
            attributes=dict(attributes) if attributes else {},
        )
        self._buffer.append(event)
        return event

    def snapshot(self) -> list[SpanEvent]:
        return list(self._buffer)


# ---------------------------------------------------------------------------
# [SES-1] SSRF Protection
# ---------------------------------------------------------------------------


class SSRFValidator:
    """Validates upstream IdP JWKS/metadata and R22 URLs against SSRF attacks."""

    _BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
        {
            "localhost",
            "localhost.localdomain",
            "ip6-localhost",
            "ip6-loopback",
            "metadata.google.internal",
            "metadata",
            "instance-data",
        }
    )
    _BLOCKED_SUFFIXES: tuple[str, ...] = (
        ".localhost",
        ".local",
        ".internal",
        ".home.arpa",
        ".corp",
    )

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str] | None = None,
        require_https: bool = True,
    ) -> None:
        self._allowed_hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts else None
        self._require_https = require_https

    def validate(self, url: str) -> str:
        if not isinstance(url, str) or not url.strip():
            raise SSRFValidationError("Upstream URL must be a non-empty string")
        cleaned = url.strip()
        parsed = urlparse(cleaned)

        allowed_schemes = {"https"} if self._require_https else {"https", "http"}
        if parsed.scheme.lower() not in allowed_schemes:
            raise SSRFValidationError(
                f"Disallowed URL scheme {parsed.scheme!r}; expected {sorted(allowed_schemes)}"
            )

        if parsed.username or parsed.password:
            raise SSRFValidationError("Embedded credentials in upstream URL are forbidden")

        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise SSRFValidationError("Upstream URL is missing a hostname")

        if hostname in self._BLOCKED_HOSTNAMES or any(
            hostname.endswith(suffix) for suffix in self._BLOCKED_SUFFIXES
        ):
            raise SSRFValidationError(f"Blocked internal or metadata hostname: {hostname!r}")

        parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            parsed_ip = ipaddress.ip_address(hostname)
        except ValueError:
            parsed_ip = None

        if parsed_ip is not None:
            effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = parsed_ip
            if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
                effective_ip = parsed_ip.ipv4_mapped
            if (
                effective_ip.is_private
                or effective_ip.is_loopback
                or effective_ip.is_link_local
                or effective_ip.is_multicast
                or effective_ip.is_reserved
                or effective_ip.is_unspecified
                or not effective_ip.is_global
            ):
                raise SSRFValidationError(f"Blocked non-public IP address: {hostname!r}")

        if self._allowed_hosts is not None and hostname not in self._allowed_hosts:
            raise SSRFValidationError(f"Hostname {hostname!r} is not in allowlist")

        return cleaned


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Three-state circuit breaker (closed -> open -> half_open)."""

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or CircuitBreakerConfig()
        self._clock = clock
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def failure_count(self) -> int:
        return self._failure_count

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        elapsed = self._clock() - self._opened_at
        if elapsed >= self._config.recovery_timeout_seconds:
            return "half_open"
        return "open"

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self._config.failure_threshold:
            self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Upstream R22 ReBAC Transport
# ---------------------------------------------------------------------------


class R22RebacTransport(Protocol):
    """Protocol for propagating ReBAC tuple diffs to Owner R22."""

    async def apply_tuple_diff(
        self,
        *,
        tenant_id: str,
        sync_id: str,
        diff: RebacTupleDiff,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def close(self) -> None: ...


class AiohttpR22RebacTransport:
    """aiohttp transport to R22 ReBAC gRPC-gateway / REST endpoint with SSRF checks."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        ssrf_validator: SSRFValidator | None = None,
        timeout_seconds: float = 2.0,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        validator = ssrf_validator or SSRFValidator()
        self._endpoint_url = validator.validate(endpoint_url)
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._owns_session = session is None
        self._session = session

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
            self._owns_session = True
        return self._session

    async def apply_tuple_diff(
        self,
        *,
        tenant_id: str,
        sync_id: str,
        diff: RebacTupleDiff,
        correlation_id: str,
    ) -> dict[str, Any]:
        session = await self._ensure_session()
        payload = {
            "contract": CONTRACT_REF,
            "tenant_id": tenant_id,
            "sync_id": sync_id,
            "writes": [item.to_zanzibar() for item in diff.added],
            "deletes": [item.to_zanzibar() for item in diff.removed],
        }
        headers = {
            "Content-Type": "application/json",
            "X-Tenant-ID": tenant_id,
            "X-Correlation-ID": correlation_id,
        }
        try:
            async with session.post(self._endpoint_url, json=payload, headers=headers) as resp:
                if resp.status == 429 or resp.status >= 500:
                    body = await resp.text()
                    raise UpstreamTransportError(
                        f"R22 upstream returned HTTP {resp.status}: {body[:200]}",
                        status_code=resp.status,
                        retryable=True,
                    )
                if resp.status >= 400:
                    body = await resp.text()
                    raise UpstreamTransportError(
                        f"R22 upstream rejected request HTTP {resp.status}: {body[:200]}",
                        status_code=resp.status,
                        retryable=False,
                    )
                return dict(await resp.json())
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise UpstreamTransportError(
                f"R22 upstream transport failure: {exc}",
                status_code=None,
                retryable=True,
            ) from exc

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


# ---------------------------------------------------------------------------
# SSO Assertion Verifier (OIDC ID-Token & SAML Envelope)
# ---------------------------------------------------------------------------


def create_oidc_id_token(
    claims: Mapping[str, Any],
    shared_secret: str,
    *,
    header: Mapping[str, Any] | None = None,
) -> str:
    """Create a deterministic HS256 OIDC ID-Token compact JWS."""
    hdr = dict(header) if header is not None else {"alg": "HS256", "typ": "JWT"}
    hdr_b64 = _b64url_encode(_canonical_json(hdr).encode("utf-8"))
    payload_b64 = _b64url_encode(_canonical_json(dict(claims)).encode("utf-8"))
    signing_input = f"{hdr_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(shared_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{hdr_b64}.{payload_b64}.{_b64url_encode(sig)}"


def create_saml_assertion(
    assertion_body: Mapping[str, Any],
    shared_secret: str,
) -> dict[str, Any]:
    """Create a deterministic HMAC-SHA256 signed SAML envelope dictionary."""
    body = dict(assertion_body)
    body.pop("Signature", None)
    canonical = _canonical_json(body).encode("utf-8")
    signature = hmac.new(shared_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {**body, "Signature": signature}


class SSOAssertionVerifier:
    """Fail-closed OIDC ID-Token and SAML 2.0 assertion verifier."""

    def __init__(
        self,
        trusted_issuers: Mapping[str, TrustedIssuerConfig],
        *,
        ssrf_validator: SSRFValidator | None = None,
    ) -> None:
        self._ssrf = ssrf_validator or SSRFValidator()
        self._issuers: dict[str, TrustedIssuerConfig] = {}
        for issuer_key, cfg in trusted_issuers.items():
            if cfg.jwks_url is not None:
                self._ssrf.validate(cfg.jwks_url)
            if cfg.metadata_url is not None:
                self._ssrf.validate(cfg.metadata_url)
            self._issuers[issuer_key] = cfg

    def register_issuer(self, cfg: TrustedIssuerConfig) -> None:
        if cfg.jwks_url is not None:
            self._ssrf.validate(cfg.jwks_url)
        if cfg.metadata_url is not None:
            self._ssrf.validate(cfg.metadata_url)
        self._issuers[cfg.issuer] = cfg

    def verify_oidc(
        self,
        token: str,
        *,
        expected_nonce: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(token, str) or token.count(".") != 2:
            raise SSOAssertionError("Malformed OIDC ID-Token", code="OIDC_MALFORMED")

        hdr_b64, payload_b64, sig_b64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(hdr_b64).decode("utf-8"))
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise SSOAssertionError("Invalid OIDC token encoding", code="OIDC_DECODE_ERROR") from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise SSOAssertionError("Unsupported OIDC algorithm", code="OIDC_UNSUPPORTED_ALG")
        if not isinstance(claims, dict):
            raise SSOAssertionError("Invalid OIDC claims payload", code="OIDC_INVALID_CLAIMS")

        issuer = claims.get("iss")
        if not isinstance(issuer, str) or issuer not in self._issuers:
            raise SSOAssertionError("Unknown or untrusted OIDC issuer", code="SSO_UNKNOWN_ISSUER")
        cfg = self._issuers[issuer]

        signing_input = f"{hdr_b64}.{payload_b64}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(cfg.shared_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_sig, sig_b64):
            raise SSOAssertionError("OIDC signature verification failed", code="SSO_BAD_SIGNATURE")

        aud = claims.get("aud")
        aud_valid = (isinstance(aud, str) and aud == cfg.audience) or (
            isinstance(aud, list) and cfg.audience in aud
        )
        if not aud_valid:
            raise SSOAssertionError("OIDC audience mismatch", code="SSO_AUDIENCE_MISMATCH")

        token_nonce = claims.get("nonce")
        if expected_nonce is not None:
            if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, expected_nonce):
                raise SSOAssertionError("OIDC nonce mismatch", code="SSO_NONCE_MISMATCH")

        now_ts = (now or _utc_now()).timestamp()
        skew = cfg.max_clock_skew_seconds

        exp = claims.get("exp")
        if not isinstance(exp, (int, float)):
            raise SSOAssertionError("OIDC token missing exp claim", code="SSO_MISSING_EXP")
        if now_ts > float(exp) + skew:
            raise SSOAssertionError("OIDC token has expired", code="SSO_EXPIRED")

        nbf = claims.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)):
                raise SSOAssertionError("OIDC token has invalid nbf claim", code="SSO_INVALID_NBF")
            if now_ts + skew < float(nbf):
                raise SSOAssertionError("OIDC token not yet valid (clock skew exceeded)", code="SSO_CLOCK_SKEW")

        iat = claims.get("iat")
        if iat is not None and isinstance(iat, (int, float)):
            if float(iat) > now_ts + skew:
                raise SSOAssertionError("OIDC iat is too far in the future", code="SSO_CLOCK_SKEW")

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise SSOAssertionError("OIDC token missing sub claim", code="SSO_MISSING_SUBJECT")

        raw_groups = claims.get("groups", [])
        groups = tuple(sorted({str(g) for g in raw_groups})) if isinstance(raw_groups, list) else ()
        mapped_roles = tuple(
            sorted({cfg.group_role_map[g] for g in groups if g in cfg.group_role_map})
        )
        return {
            "protocol": "oidc",
            "issuer": issuer,
            "subject": subject.strip(),
            "audience": cfg.audience,
            "nonce": token_nonce if isinstance(token_nonce, str) else None,
            "groups": groups,
            "mapped_roles": mapped_roles,
            "expires_at": _utc_iso(datetime.fromtimestamp(float(exp), tz=UTC)),
        }

    def verify_saml(
        self,
        envelope: Mapping[str, Any],
        *,
        expected_nonce: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(envelope, Mapping):
            raise SSOAssertionError("Malformed SAML envelope", code="SAML_MALFORMED")

        issuer = envelope.get("Issuer")
        if not isinstance(issuer, str) or issuer not in self._issuers:
            raise SSOAssertionError("Unknown or untrusted SAML issuer", code="SSO_UNKNOWN_ISSUER")
        cfg = self._issuers[issuer]

        provided_sig = envelope.get("Signature")
        if not isinstance(provided_sig, str) or not provided_sig:
            raise SSOAssertionError("Missing SAML signature", code="SSO_BAD_SIGNATURE")

        body_without_sig = {k: v for k, v in envelope.items() if k != "Signature"}
        expected_sig = hmac.new(
            cfg.shared_secret.encode("utf-8"),
            _canonical_json(body_without_sig).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise SSOAssertionError("SAML signature verification failed", code="SSO_BAD_SIGNATURE")

        audience = envelope.get("Audience")
        if audience != cfg.audience:
            raise SSOAssertionError("SAML audience mismatch", code="SSO_AUDIENCE_MISMATCH")

        nonce = envelope.get("InResponseTo") or envelope.get("Nonce")
        if expected_nonce is not None:
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
                raise SSOAssertionError("SAML nonce/InResponseTo mismatch", code="SSO_NONCE_MISMATCH")

        now_ts = (now or _utc_now()).timestamp()
        skew = cfg.max_clock_skew_seconds

        not_on_or_after_raw = envelope.get("NotOnOrAfter")
        if not isinstance(not_on_or_after_raw, str):
            raise SSOAssertionError("SAML assertion missing NotOnOrAfter", code="SSO_MISSING_EXP")
        try:
            not_on_or_after = datetime.fromisoformat(not_on_or_after_raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise SSOAssertionError("Invalid SAML NotOnOrAfter timestamp", code="SSO_INVALID_EXP") from exc
        if now_ts > not_on_or_after.timestamp() + skew:
            raise SSOAssertionError("SAML assertion has expired", code="SSO_EXPIRED")

        not_before_raw = envelope.get("NotBefore")
        if not_before_raw is not None:
            if not isinstance(not_before_raw, str):
                raise SSOAssertionError("Invalid SAML NotBefore field", code="SSO_INVALID_NBF")
            try:
                not_before = datetime.fromisoformat(not_before_raw.replace("Z", "+00:00"))
            except ValueError as exc:
                raise SSOAssertionError("Invalid SAML NotBefore timestamp", code="SSO_INVALID_NBF") from exc
            if now_ts + skew < not_before.timestamp():
                raise SSOAssertionError("SAML assertion not yet valid (clock skew exceeded)", code="SSO_CLOCK_SKEW")

        subject = envelope.get("Subject")
        if not isinstance(subject, str) or not subject.strip():
            raise SSOAssertionError("SAML assertion missing Subject", code="SSO_MISSING_SUBJECT")

        raw_groups = envelope.get("Groups", [])
        groups = tuple(sorted({str(g) for g in raw_groups})) if isinstance(raw_groups, list) else ()
        mapped_roles = tuple(
            sorted({cfg.group_role_map[g] for g in groups if g in cfg.group_role_map})
        )
        return {
            "protocol": "saml",
            "issuer": issuer,
            "subject": subject.strip(),
            "audience": cfg.audience,
            "nonce": nonce if isinstance(nonce, str) else None,
            "groups": groups,
            "mapped_roles": mapped_roles,
            "expires_at": _utc_iso(not_on_or_after),
        }


# ---------------------------------------------------------------------------
# SQLite Store: Atomic SCIM-to-R22 Tuples + Append-Only Hash-Chained Audit Log
# ---------------------------------------------------------------------------


def _compute_audit_entry_hash(
    *,
    prev_hash: str,
    entry_id: str,
    tenant_id: str,
    event_type: str,
    actor_id: str,
    resource_ref: str,
    payload_json: str,
    created_at: str,
) -> str:
    canonical = _canonical_json(
        {
            "id": entry_id,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "resource_ref": resource_ref,
            "payload": json.loads(payload_json),
            "created_at": created_at,
        }
    )
    return _sha256_hex(f"{prev_hash}|{canonical}")


class SsoScimAuditStore:
    """SQLite persistence for SCIM syncs, R22 tuples, fallback staging, and immutable audit logs."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(
            self._db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute("PRAGMA foreign_keys = ON;")
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_enterprise_scim_sync_f27 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_immutable_audit_f27 (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    resource_ref TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_f27_tenant_seq
                ON supervideodownloader_immutable_audit_f27 (tenant_id, seq);
                """
            )
            cur.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_f27_no_update
                BEFORE UPDATE ON supervideodownloader_immutable_audit_f27
                BEGIN
                    SELECT RAISE(ABORT, 'supervideodownloader_immutable_audit_f27 is append-only');
                END;
                """
            )
            cur.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_f27_no_delete
                BEFORE DELETE ON supervideodownloader_immutable_audit_f27
                BEGIN
                    SELECT RAISE(ABORT, 'supervideodownloader_immutable_audit_f27 is append-only');
                END;
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_rebac_tuples_f27 (
                    tenant_id TEXT NOT NULL,
                    object_ref TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    subject_ref TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, object_ref, relation, subject_ref)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_scim_fallback_queue_f27 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    sync_id TEXT NOT NULL,
                    diff_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
        finally:
            cur.close()

    def _get_latest_audit_hash_unlocked(self, cur: sqlite3.Cursor, tenant_id: str) -> str:
        row = cur.execute(
            """
            SELECT entry_hash
            FROM supervideodownloader_immutable_audit_f27
            WHERE tenant_id = ?
            ORDER BY seq DESC
            LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        return str(row["entry_hash"]) if row is not None else GENESIS_HASH

    def _insert_audit_unlocked(
        self,
        cur: sqlite3.Cursor,
        *,
        tenant_id: str,
        event_type: str,
        actor_id: str,
        resource_ref: str,
        payload: Mapping[str, Any],
        created_at: str,
    ) -> tuple[str, str]:
        prev_hash = self._get_latest_audit_hash_unlocked(cur, tenant_id)
        entry_id = f"aud_{uuid.uuid4().hex}"
        payload_json = _canonical_json(dict(payload))
        entry_hash = _compute_audit_entry_hash(
            prev_hash=prev_hash,
            entry_id=entry_id,
            tenant_id=tenant_id,
            event_type=event_type,
            actor_id=actor_id,
            resource_ref=resource_ref,
            payload_json=payload_json,
            created_at=created_at,
        )
        cur.execute(
            """
            INSERT INTO supervideodownloader_immutable_audit_f27 (
                id, tenant_id, event_type, actor_id, resource_ref,
                payload_json, prev_hash, entry_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                event_type,
                actor_id,
                resource_ref,
                payload_json,
                prev_hash,
                entry_hash,
                created_at,
            ),
        )
        return prev_hash, entry_hash

    def append_audit_entry(
        self,
        *,
        tenant_id: str,
        event_type: str,
        actor_id: str,
        resource_ref: str,
        payload: Mapping[str, Any],
    ) -> tuple[str, str]:
        _validate_identifier(tenant_id, "tenant_id")
        now_iso = _utc_iso()
        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE;")
            prev_hash, entry_hash = self._insert_audit_unlocked(
                cur,
                tenant_id=tenant_id,
                event_type=event_type,
                actor_id=actor_id,
                resource_ref=resource_ref,
                payload=payload,
                created_at=now_iso,
            )
            cur.execute("COMMIT;")
            return prev_hash, entry_hash
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK;")
            raise
        finally:
            cur.close()

    def _compute_scim_diff_unlocked(
        self,
        cur: sqlite3.Cursor,
        req: ScimSyncRequest,
    ) -> RebacTupleDiff:
        op = req.operation.upper()
        if op not in {"PUT", "PATCH", "DELETE"}:
            raise ValueError(f"Unsupported SCIM operation: {req.operation!r}")

        rtype = req.resource_type
        if rtype not in {"Group", "Groups", "User", "Users"}:
            raise ValueError(f"Unsupported SCIM resource_type: {req.resource_type!r}")

        is_group = rtype in {"Group", "Groups"}
        tenant_obj = f"tenant:{_validate_tuple_component(req.tenant_id, 'tenant_id')}"

        if is_group:
            gid = _validate_tuple_component(req.resource_id, "resource_id")
            group_obj = f"group:{gid}"
            rows = cur.execute(
                """
                SELECT object_ref, relation, subject_ref
                FROM supervideodownloader_rebac_tuples_f27
                WHERE tenant_id = ?
                  AND (
                    (object_ref = ? AND relation = 'member')
                    OR (object_ref = ? AND subject_ref = ?)
                  )
                """,
                (req.tenant_id, group_obj, tenant_obj, group_obj),
            ).fetchall()
            current_tuples = {
                RebacTuple(r["object_ref"], r["relation"], r["subject_ref"]) for r in rows
            }

            if op == "DELETE":
                desired_tuples: set[RebacTuple] = set()
            elif op == "PUT":
                desired_tuples = set()
                for uid in req.members:
                    clean_uid = _validate_tuple_component(uid, "member")
                    desired_tuples.add(RebacTuple(group_obj, "member", f"user:{clean_uid}"))
                for role in req.roles:
                    clean_role = _validate_tuple_component(role, "role")
                    desired_tuples.add(RebacTuple(tenant_obj, clean_role, group_obj))
            else:
                desired_tuples = set(current_tuples)
                for patch_op in req.patch_operations:
                    action = str(patch_op.get("op", "")).lower()
                    path = str(patch_op.get("path", "")).lower()
                    raw_val = patch_op.get("value", [])
                    values = [raw_val] if isinstance(raw_val, str) else list(raw_val or [])
                    if path == "members":
                        if action == "replace":
                            desired_tuples = {
                                t
                                for t in desired_tuples
                                if not (t.object_ref == group_obj and t.relation == "member")
                            }
                            for uid in values:
                                clean_uid = _validate_tuple_component(str(uid), "member")
                                desired_tuples.add(RebacTuple(group_obj, "member", f"user:{clean_uid}"))
                        elif action == "add":
                            for uid in values:
                                clean_uid = _validate_tuple_component(str(uid), "member")
                                desired_tuples.add(RebacTuple(group_obj, "member", f"user:{clean_uid}"))
                        elif action == "remove":
                            for uid in values:
                                clean_uid = _validate_tuple_component(str(uid), "member")
                                desired_tuples.discard(
                                    RebacTuple(group_obj, "member", f"user:{clean_uid}")
                                )
                        else:
                            raise ValueError(f"Unsupported SCIM PATCH op: {action!r}")
                    elif path == "roles":
                        if action == "replace":
                            desired_tuples = {
                                t
                                for t in desired_tuples
                                if not (t.object_ref == tenant_obj and t.subject_ref == group_obj)
                            }
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.add(RebacTuple(tenant_obj, clean_role, group_obj))
                        elif action == "add":
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.add(RebacTuple(tenant_obj, clean_role, group_obj))
                        elif action == "remove":
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.discard(RebacTuple(tenant_obj, clean_role, group_obj))
                        else:
                            raise ValueError(f"Unsupported SCIM PATCH op: {action!r}")
                    else:
                        raise ValueError(f"Unsupported SCIM PATCH path: {path!r}")
        else:
            uid = _validate_tuple_component(req.resource_id, "resource_id")
            user_subj = f"user:{uid}"
            rows = cur.execute(
                """
                SELECT object_ref, relation, subject_ref
                FROM supervideodownloader_rebac_tuples_f27
                WHERE tenant_id = ? AND subject_ref = ?
                """,
                (req.tenant_id, user_subj),
            ).fetchall()
            current_tuples = {
                RebacTuple(r["object_ref"], r["relation"], r["subject_ref"]) for r in rows
            }

            if op == "DELETE" or not req.active:
                desired_tuples = set()
            elif op == "PUT":
                desired_tuples = set()
                for gid in req.groups:
                    clean_gid = _validate_tuple_component(gid, "group")
                    desired_tuples.add(RebacTuple(f"group:{clean_gid}", "member", user_subj))
                for role in req.roles:
                    clean_role = _validate_tuple_component(role, "role")
                    desired_tuples.add(RebacTuple(tenant_obj, clean_role, user_subj))
            else:
                desired_tuples = set(current_tuples)
                for patch_op in req.patch_operations:
                    action = str(patch_op.get("op", "")).lower()
                    path = str(patch_op.get("path", "")).lower()
                    raw_val = patch_op.get("value", [])
                    if path == "active":
                        if raw_val is False:
                            desired_tuples.clear()
                        continue
                    values = [raw_val] if isinstance(raw_val, str) else list(raw_val or [])
                    if path == "groups":
                        if action == "replace":
                            desired_tuples = {
                                t for t in desired_tuples if not t.object_ref.startswith("group:")
                            }
                            for gid in values:
                                clean_gid = _validate_tuple_component(str(gid), "group")
                                desired_tuples.add(RebacTuple(f"group:{clean_gid}", "member", user_subj))
                        elif action == "add":
                            for gid in values:
                                clean_gid = _validate_tuple_component(str(gid), "group")
                                desired_tuples.add(RebacTuple(f"group:{clean_gid}", "member", user_subj))
                        elif action == "remove":
                            for gid in values:
                                clean_gid = _validate_tuple_component(str(gid), "group")
                                desired_tuples.discard(
                                    RebacTuple(f"group:{clean_gid}", "member", user_subj)
                                )
                        else:
                            raise ValueError(f"Unsupported SCIM PATCH op: {action!r}")
                    elif path == "roles":
                        if action == "replace":
                            desired_tuples = {
                                t for t in desired_tuples if t.object_ref != tenant_obj
                            }
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.add(RebacTuple(tenant_obj, clean_role, user_subj))
                        elif action == "add":
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.add(RebacTuple(tenant_obj, clean_role, user_subj))
                        elif action == "remove":
                            for role in values:
                                clean_role = _validate_tuple_component(str(role), "role")
                                desired_tuples.discard(RebacTuple(tenant_obj, clean_role, user_subj))
                        else:
                            raise ValueError(f"Unsupported SCIM PATCH op: {action!r}")
                    else:
                        raise ValueError(f"Unsupported SCIM PATCH path: {path!r}")

        added = tuple(sorted(desired_tuples - current_tuples, key=lambda t: t.to_zanzibar()))
        removed = tuple(sorted(current_tuples - desired_tuples, key=lambda t: t.to_zanzibar()))
        return RebacTupleDiff(added=added, removed=removed)

    def apply_scim_sync_atomic(
        self,
        req: ScimSyncRequest,
    ) -> dict[str, Any]:
        """Atomically compute minimal tuple diff, persist tuples, sync record, and audit entry."""
        _validate_identifier(req.tenant_id, "tenant_id")
        _validate_identifier(req.idempotency_key, "idempotency_key")

        canonical_req = req.canonical_payload()
        request_fingerprint = _sha256_hex(_canonical_json(canonical_req))
        now_iso = _utc_iso()

        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE;")

            existing = cur.execute(
                """
                SELECT id, status, payload_json, audit_checksum, created_at, updated_at
                FROM supervideodownloader_enterprise_scim_sync_f27
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (req.tenant_id, req.idempotency_key),
            ).fetchone()

            if existing is not None:
                stored_payload = json.loads(existing["payload_json"])
                if stored_payload.get("request_fingerprint") != request_fingerprint:
                    cur.execute("ROLLBACK;")
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {req.idempotency_key!r} already used with a different payload"
                    )
                cur.execute("COMMIT;")
                return {
                    "sync_id": str(existing["id"]),
                    "status": str(existing["status"]),
                    "http_status": 200,
                    "replayed": True,
                    "diff": RebacTupleDiff(
                        added=tuple(
                            RebacTuple.from_zanzibar(x)
                            for x in stored_payload.get("diff", {}).get("added", [])
                        ),
                        removed=tuple(
                            RebacTuple.from_zanzibar(x)
                            for x in stored_payload.get("diff", {}).get("removed", [])
                        ),
                    ),
                    "audit_entry_hash": str(existing["audit_checksum"]),
                    "audit_prev_hash": str(stored_payload.get("audit_prev_hash", GENESIS_HASH)),
                }

            diff = self._compute_scim_diff_unlocked(cur, req)

            for tup in diff.removed:
                cur.execute(
                    """
                    DELETE FROM supervideodownloader_rebac_tuples_f27
                    WHERE tenant_id = ? AND object_ref = ? AND relation = ? AND subject_ref = ?
                    """,
                    (req.tenant_id, tup.object_ref, tup.relation, tup.subject_ref),
                )

            for tup in diff.added:
                cur.execute(
                    """
                    INSERT OR IGNORE INTO supervideodownloader_rebac_tuples_f27 (
                        tenant_id, object_ref, relation, subject_ref, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (req.tenant_id, tup.object_ref, tup.relation, tup.subject_ref, now_iso),
                )

            sync_id = f"scim_{uuid.uuid4().hex}"
            event_type = f"SCIM_{req.operation.upper()}"
            resource_ref = f"{req.resource_type.lower()}:{req.resource_id}"
            prev_hash, entry_hash = self._insert_audit_unlocked(
                cur,
                tenant_id=req.tenant_id,
                event_type=event_type,
                actor_id=req.actor_id,
                resource_ref=resource_ref,
                payload={
                    "sync_id": sync_id,
                    "operation": event_type,
                    "resource_type": req.resource_type,
                    "resource_id": req.resource_id,
                    "diff": diff.to_dict(),
                },
                created_at=now_iso,
            )

            stored_record_payload = {
                "request_fingerprint": request_fingerprint,
                "request": canonical_req,
                "diff": diff.to_dict(),
                "audit_prev_hash": prev_hash,
            }
            cur.execute(
                """
                INSERT INTO supervideodownloader_enterprise_scim_sync_f27 (
                    id, tenant_id, idempotency_key, status,
                    payload_json, audit_checksum, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sync_id,
                    req.tenant_id,
                    req.idempotency_key,
                    "SYNCED",
                    _canonical_json(stored_record_payload),
                    entry_hash,
                    now_iso,
                    now_iso,
                ),
            )
            cur.execute("COMMIT;")
            return {
                "sync_id": sync_id,
                "status": "SYNCED",
                "http_status": 201,
                "replayed": False,
                "diff": diff,
                "audit_entry_hash": entry_hash,
                "audit_prev_hash": prev_hash,
            }
        except IdempotencyConflictError:
            raise
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK;")
            raise
        finally:
            cur.close()

    def stage_degraded_fallback(
        self,
        *,
        tenant_id: str,
        sync_id: str,
        actor_id: str,
        diff: RebacTupleDiff,
        reason: str,
    ) -> tuple[str, str]:
        """Durably stage SCIM tuple diff for async R22 replay and append fallback audit entry."""
        now_iso = _utc_iso()
        fallback_id = f"fb_{uuid.uuid4().hex}"
        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE;")
            cur.execute(
                """
                INSERT INTO supervideodownloader_scim_fallback_queue_f27 (
                    id, tenant_id, sync_id, diff_json, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    fallback_id,
                    tenant_id,
                    sync_id,
                    _canonical_json(diff.to_dict()),
                    "STAGED",
                    now_iso,
                ),
            )
            cur.execute(
                """
                UPDATE supervideodownloader_enterprise_scim_sync_f27
                SET status = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                ("DEGRADED_STAGED", now_iso, sync_id, tenant_id),
            )
            prev_hash, entry_hash = self._insert_audit_unlocked(
                cur,
                tenant_id=tenant_id,
                event_type="SCIM_FALLBACK_STAGED",
                actor_id=actor_id,
                resource_ref=f"sync:{sync_id}",
                payload={
                    "sync_id": sync_id,
                    "fallback_id": fallback_id,
                    "reason": reason,
                    "diff": diff.to_dict(),
                },
                created_at=now_iso,
            )
            cur.execute("COMMIT;")
            return prev_hash, entry_hash
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK;")
            raise
        finally:
            cur.close()

    def get_sync_record(self, tenant_id: str, sync_id: str) -> dict[str, Any] | None:
        """Fetch SCIM sync record scoped strictly to tenant_id (cross-tenant returns None -> 404)."""
        row = self._conn.execute(
            """
            SELECT id, tenant_id, idempotency_key, status,
                   payload_json, audit_checksum, created_at, updated_at
            FROM supervideodownloader_enterprise_scim_sync_f27
            WHERE id = ? AND tenant_id = ?
            """,
            (sync_id, tenant_id),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "idempotency_key": str(row["idempotency_key"]),
            "status": str(row["status"]),
            "payload": json.loads(row["payload_json"]),
            "audit_checksum": str(row["audit_checksum"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_tuples(self, tenant_id: str) -> list[RebacTuple]:
        rows = self._conn.execute(
            """
            SELECT object_ref, relation, subject_ref
            FROM supervideodownloader_rebac_tuples_f27
            WHERE tenant_id = ?
            ORDER BY object_ref, relation, subject_ref
            """,
            (tenant_id,),
        ).fetchall()
        return [RebacTuple(r["object_ref"], r["relation"], r["subject_ref"]) for r in rows]

    def list_fallback_staged(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT id, tenant_id, sync_id, diff_json, status, created_at
            FROM supervideodownloader_scim_fallback_queue_f27
            WHERE tenant_id = ?
            ORDER BY created_at ASC
            """,
            (tenant_id,),
        ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "sync_id": str(r["sync_id"]),
                "diff": json.loads(r["diff_json"]),
                "status": str(r["status"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def list_audit_entries(self, tenant_id: str, limit: int = 100) -> list[AuditLogEntry]:
        rows = self._conn.execute(
            """
            SELECT seq, id, tenant_id, event_type, actor_id, resource_ref,
                   payload_json, prev_hash, entry_hash, created_at
            FROM supervideodownloader_immutable_audit_f27
            WHERE tenant_id = ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (tenant_id, limit),
        ).fetchall()
        return [
            AuditLogEntry(
                seq=int(r["seq"]),
                id=str(r["id"]),
                tenant_id=str(r["tenant_id"]),
                event_type=str(r["event_type"]),
                actor_id=str(r["actor_id"]),
                resource_ref=str(r["resource_ref"]),
                payload_json=str(r["payload_json"]),
                prev_hash=str(r["prev_hash"]),
                entry_hash=str(r["entry_hash"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def verify_audit_chain(self, tenant_id: str) -> AuditChainVerification:
        """Verify SHA-256 hash chain integrity for a tenant, detecting tampering or deletion."""
        entries = self.list_audit_entries(tenant_id, limit=1_000_000)
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(entries):
            if entry.prev_hash != expected_prev:
                return AuditChainVerification(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=idx + 1,
                    broken_index=idx,
                    reason=(
                        f"Chain link mismatch at index {idx} (seq={entry.seq}): "
                        f"expected prev_hash={expected_prev[:12]}..., got {entry.prev_hash[:12]}..."
                    ),
                )
            recomputed = _compute_audit_entry_hash(
                prev_hash=entry.prev_hash,
                entry_id=entry.id,
                tenant_id=entry.tenant_id,
                event_type=entry.event_type,
                actor_id=entry.actor_id,
                resource_ref=entry.resource_ref,
                payload_json=entry.payload_json,
                created_at=entry.created_at,
            )
            if not hmac.compare_digest(recomputed, entry.entry_hash):
                return AuditChainVerification(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=idx + 1,
                    broken_index=idx,
                    reason=(
                        f"Hash tamper detected at index {idx} (seq={entry.seq}): "
                        f"recomputed {recomputed[:12]}... != stored {entry.entry_hash[:12]}..."
                    ),
                )
            expected_prev = entry.entry_hash

        return AuditChainVerification(
            tenant_id=tenant_id,
            valid=True,
            checked_entries=len(entries),
            broken_index=None,
            reason=None,
        )

    def close(self) -> None:
        self._conn.close()


# ---------------------------------------------------------------------------
# OWN-19 CloudEvent Schema Validator (stdlib-only)
# ---------------------------------------------------------------------------


def _matches_json_type(value: Any, expected: str | list[str]) -> bool:
    types = [expected] if isinstance(expected, str) else expected
    for t in types:
        if t == "null" and value is None:
            return True
        if t == "boolean" and isinstance(value, bool):
            return True
        if t == "string" and isinstance(value, str):
            return True
        if t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if t == "array" and isinstance(value, list):
            return True
        if t == "object" and isinstance(value, dict):
            return True
    return False


def _validate_node(value: Any, schema: Mapping[str, Any], path: str, errors: list[str]) -> None:
    if "type" in schema and not _matches_json_type(value, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(value).__name__}")
        return

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], value):
            errors.append(f"{path}: value {value!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time":
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"{path}: invalid date-time {value!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")

    if isinstance(value, list) and "items" in schema:
        item_schema = schema["items"]
        for i, item in enumerate(value):
            _validate_node(item, item_schema, f"{path}[{i}]", errors)

    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req_key in schema.get("required", []):
            if req_key not in value:
                errors.append(f"{path}: missing required property {req_key!r}")
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected additional property {key!r}")
        for key, prop_schema in props.items():
            if key in value:
                _validate_node(value[key], prop_schema, f"{path}.{key}", errors)


def validate_cloudevent_against_schema(
    event: Mapping[str, Any],
    schema_path: Path | None = None,
) -> list[str]:
    """Validate a CloudEvent dict against the OWN-19 JSON Schema. Returns violation list."""
    target = schema_path or _SCHEMA_RELATIVE_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    errors: list[str] = []
    _validate_node(dict(event), schema, "$", errors)
    return errors


# ---------------------------------------------------------------------------
# Main Thin-Adapter Orchestrator
# ---------------------------------------------------------------------------


class SsoScimAuditAdapter:
    """Thin-Adapter orchestrating SSO verification, SCIM-to-R22 sync, audit log, and SSE."""

    def __init__(
        self,
        *,
        store: SsoScimAuditStore,
        verifier: SSOAssertionVerifier,
        transport: R22RebacTransport | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        ssrf_validator: SSRFValidator | None = None,
        otel: OTelRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
        max_retries: int = 3,
        base_backoff_seconds: float = 0.005,
        max_backoff_seconds: float = 0.025,
        rng: random.Random | None = None,
    ) -> None:
        self.store = store
        self.verifier = verifier
        self.transport = transport
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.ssrf_validator = ssrf_validator or SSRFValidator()
        self.otel = otel or OTelRingBuffer(capacity=1000)
        self.feature_flags = feature_flags or FeatureFlags()
        self._max_retries = max(0, max_retries)
        self._base_backoff_seconds = base_backoff_seconds
        self._max_backoff_seconds = max_backoff_seconds
        self._rng = rng or random.Random()
        self._sse_history: dict[str, deque[dict[str, Any]]] = {}
        self._sse_subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    def _build_cloudevent(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        subject: str,
        operation: str,
        actor_id: str,
        status: str,
        audit_entry_hash: str,
        audit_prev_hash: str,
        degraded_fallback_used: bool,
        propagation_latency_ms: float,
        sync_id: str | None = None,
        scim_resource_type: str | None = None,
        tuples_added: list[str] | None = None,
        tuples_removed: list[str] | None = None,
        sso_protocol: str | None = None,
        idp_issuer: str | None = None,
        mapped_roles: list[str] | None = None,
    ) -> CloudEventEnvelope:
        return CloudEventEnvelope(
            specversion="1.0",
            id=f"ce_{uuid.uuid4().hex}",
            source=BASE_ENDPOINT,
            type=CLOUDEVENT_TYPE,
            subject=subject,
            time=_utc_iso(),
            datacontenttype="application/json",
            tenantid=tenant_id,
            correlationid=correlation_id,
            data={
                "contract_ref": CONTRACT_REF,
                "owner": OWNER_ID,
                "feature_id": FEATURE_ID,
                "operation": operation,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "status": status,
                "sync_id": sync_id,
                "scim_resource_type": scim_resource_type,
                "tuples_added": tuples_added or [],
                "tuples_removed": tuples_removed or [],
                "sso_protocol": sso_protocol,
                "idp_issuer": idp_issuer,
                "mapped_roles": mapped_roles or [],
                "audit_entry_hash": audit_entry_hash,
                "audit_prev_hash": audit_prev_hash,
                "degraded_fallback_used": degraded_fallback_used,
                "propagation_latency_ms": round(propagation_latency_ms, 4),
            },
        )

    def _publish_sse(self, tenant_id: str, event_name: str, payload: dict[str, Any]) -> None:
        if not self.feature_flags.sse_streaming_enabled:
            return
        frame = {
            "id": f"sse_{uuid.uuid4().hex[:12]}",
            "event": event_name,
            "data": payload,
        }
        history = self._sse_history.setdefault(tenant_id, deque(maxlen=100))
        history.append(frame)
        for queue in self._sse_subscribers.get(tenant_id, []):
            if not queue.full():
                queue.put_nowait(frame)

    def get_sse_history(self, tenant_id: str) -> list[dict[str, Any]]:
        return list(self._sse_history.get(tenant_id, ()))

    async def verify_sso_assertion(
        self,
        *,
        tenant_id: str,
        protocol: str,
        assertion: str | Mapping[str, Any],
        expected_nonce: str | None = None,
        correlation_id: str | None = None,
        now: datetime | None = None,
    ) -> SSOAssertionResult:
        _validate_identifier(tenant_id, "tenant_id")
        corr_id = correlation_id or f"corr_{uuid.uuid4().hex}"
        proto = protocol.strip().lower()
        t0 = time.perf_counter()

        if proto == "oidc" and not self.feature_flags.sso_oidc_enabled:
            raise SSOAssertionError("OIDC verification is disabled", code="FEATURE_DISABLED")
        if proto == "saml" and not self.feature_flags.sso_saml_enabled:
            raise SSOAssertionError("SAML verification is disabled", code="FEATURE_DISABLED")
        if proto not in {"oidc", "saml"}:
            raise SSOAssertionError(f"Unsupported SSO protocol: {protocol!r}", code="UNSUPPORTED_PROTOCOL")

        operation = "SSO_OIDC_VERIFY" if proto == "oidc" else "SSO_SAML_VERIFY"
        try:
            if proto == "oidc":
                if not isinstance(assertion, str):
                    raise SSOAssertionError("OIDC assertion must be a JWT string", code="OIDC_MALFORMED")
                verified = self.verifier.verify_oidc(assertion, expected_nonce=expected_nonce, now=now)
            else:
                if not isinstance(assertion, Mapping):
                    raise SSOAssertionError("SAML assertion must be a JSON envelope", code="SAML_MALFORMED")
                verified = self.verifier.verify_saml(assertion, expected_nonce=expected_nonce, now=now)
        except SSOAssertionError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if self.feature_flags.immutable_audit_log_enabled:
                self.store.append_audit_entry(
                    tenant_id=tenant_id,
                    event_type=f"{operation}_REJECTED",
                    actor_id="anonymous",
                    resource_ref=f"sso:{proto}",
                    payload={"code": exc.code, "reason": exc.reason, "correlation_id": corr_id},
                )
            self.otel.emit(
                name=f"r13.f27.{proto}.verify",
                status="ERROR",
                duration_ms=elapsed_ms,
                trace_id=corr_id,
                attributes={"tenant_id": tenant_id, "error_code": exc.code},
            )
            raise

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        prev_hash, entry_hash = (GENESIS_HASH, GENESIS_HASH)
        if self.feature_flags.immutable_audit_log_enabled:
            prev_hash, entry_hash = self.store.append_audit_entry(
                tenant_id=tenant_id,
                event_type=operation,
                actor_id=verified["subject"],
                resource_ref=f"sso:{proto}:{verified['issuer']}",
                payload={
                    "issuer": verified["issuer"],
                    "subject": verified["subject"],
                    "groups": list(verified["groups"]),
                    "mapped_roles": list(verified["mapped_roles"]),
                    "correlation_id": corr_id,
                },
            )

        event = self._build_cloudevent(
            tenant_id=tenant_id,
            correlation_id=corr_id,
            subject=f"sso:{proto}:{verified['subject']}",
            operation=operation,
            actor_id=verified["subject"],
            status="VERIFIED",
            audit_entry_hash=entry_hash,
            audit_prev_hash=prev_hash,
            degraded_fallback_used=False,
            propagation_latency_ms=elapsed_ms,
            sso_protocol=proto,
            idp_issuer=verified["issuer"],
            mapped_roles=list(verified["mapped_roles"]),
        )
        self._publish_sse(tenant_id, "sso.verified", event.to_dict())
        self.otel.emit(
            name=f"r13.f27.{proto}.verify",
            status="OK",
            duration_ms=elapsed_ms,
            trace_id=corr_id,
            attributes={
                "tenant_id": tenant_id,
                "issuer": verified["issuer"],
                "roles_count": len(verified["mapped_roles"]),
            },
        )
        return SSOAssertionResult(
            protocol=proto,
            issuer=verified["issuer"],
            subject=verified["subject"],
            audience=verified["audience"],
            nonce=verified["nonce"],
            groups=verified["groups"],
            mapped_roles=verified["mapped_roles"],
            expires_at=verified["expires_at"],
            audit_entry_hash=entry_hash,
            audit_prev_hash=prev_hash,
            correlation_id=corr_id,
            cloudevent=event,
        )

    async def _propagate_to_r22_with_retries(
        self,
        *,
        tenant_id: str,
        sync_id: str,
        diff: RebacTupleDiff,
        correlation_id: str,
    ) -> tuple[bool, str | None]:
        """Propagate tuple diff to upstream R22 with circuit breaker and 3 jittered retries."""
        if self.transport is None:
            return True, None

        if not self.circuit_breaker.allow_request():
            return False, "Circuit breaker is open for R22 ReBAC provider"

        last_error: str | None = None
        total_attempts = 1 + self._max_retries
        for attempt in range(total_attempts):
            try:
                await self.transport.apply_tuple_diff(
                    tenant_id=tenant_id,
                    sync_id=sync_id,
                    diff=diff,
                    correlation_id=correlation_id,
                )
                self.circuit_breaker.record_success()
                return True, None
            except UpstreamTransportError as exc:
                last_error = exc.message
                self.circuit_breaker.record_failure()
                if not exc.retryable or attempt >= self._max_retries or not self.circuit_breaker.allow_request():
                    return False, last_error
                backoff = min(
                    self._max_backoff_seconds,
                    self._base_backoff_seconds * (2**attempt),
                )
                jittered = backoff * (0.5 + self._rng.random() * 0.5)
                await asyncio.sleep(jittered)

        return False, last_error or "Upstream R22 ReBAC provider unavailable"

    async def sync_scim(self, req: ScimSyncRequest) -> ScimSyncResult:
        """Atomically map SCIM 2.0 mutation to R22 tuples, audit log, and propagate."""
        if not self.feature_flags.scim_atomic_sync_enabled:
            raise ValueError("SCIM atomic sync feature flag is disabled")

        corr_id = req.correlation_id or f"corr_{uuid.uuid4().hex}"
        t0 = time.perf_counter()

        local = self.store.apply_scim_sync_atomic(req)
        local_latency_ms = (time.perf_counter() - t0) * 1000.0
        diff: RebacTupleDiff = local["diff"]
        sync_id: str = local["sync_id"]
        audit_entry_hash: str = local["audit_entry_hash"]
        audit_prev_hash: str = local["audit_prev_hash"]
        op_name = f"SCIM_{req.operation.upper()}"

        if local["replayed"]:
            event = self._build_cloudevent(
                tenant_id=req.tenant_id,
                correlation_id=corr_id,
                subject=f"{req.resource_type.lower()}:{req.resource_id}",
                operation=op_name,
                actor_id=req.actor_id,
                status=local["status"],
                audit_entry_hash=audit_entry_hash,
                audit_prev_hash=audit_prev_hash,
                degraded_fallback_used=local["status"] == "DEGRADED_STAGED",
                propagation_latency_ms=local_latency_ms,
                sync_id=sync_id,
                scim_resource_type=req.resource_type,
                tuples_added=[t.to_zanzibar() for t in diff.added],
                tuples_removed=[t.to_zanzibar() for t in diff.removed],
            )
            self.otel.emit(
                name="r13.f27.scim.sync",
                status="OK",
                duration_ms=local_latency_ms,
                trace_id=corr_id,
                attributes={"tenant_id": req.tenant_id, "replayed": True},
            )
            return ScimSyncResult(
                sync_id=sync_id,
                tenant_id=req.tenant_id,
                idempotency_key=req.idempotency_key,
                status=local["status"],
                http_status=200,
                replayed=True,
                diff=diff,
                propagation_latency_ms=local_latency_ms,
                audit_entry_hash=audit_entry_hash,
                audit_prev_hash=audit_prev_hash,
                degraded_fallback_used=local["status"] == "DEGRADED_STAGED",
                correlation_id=corr_id,
                cloudevent=event,
            )

        propagated, failure_reason = await self._propagate_to_r22_with_retries(
            tenant_id=req.tenant_id,
            sync_id=sync_id,
            diff=diff,
            correlation_id=corr_id,
        )
        total_latency_ms = (time.perf_counter() - t0) * 1000.0

        if not propagated:
            fb_prev_hash, fb_entry_hash = audit_prev_hash, audit_entry_hash
            if self.feature_flags.degraded_local_fallback_enabled:
                fb_prev_hash, fb_entry_hash = self.store.stage_degraded_fallback(
                    tenant_id=req.tenant_id,
                    sync_id=sync_id,
                    actor_id=req.actor_id,
                    diff=diff,
                    reason=failure_reason or "R22 provider unavailable",
                )
            fallback_latency_ms = (time.perf_counter() - t0) * 1000.0
            error_env = StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=self.feature_flags.degraded_local_fallback_enabled,
                correlation_id=corr_id,
                details={
                    "sync_id": sync_id,
                    "circuit_state": self.circuit_breaker.state,
                    "reason": failure_reason,
                    "audit_entry_hash": fb_entry_hash,
                    "fallback_latency_ms": round(fallback_latency_ms, 4),
                    "tuples_staged": diff.to_dict(),
                },
            )
            event = self._build_cloudevent(
                tenant_id=req.tenant_id,
                correlation_id=corr_id,
                subject=f"{req.resource_type.lower()}:{req.resource_id}",
                operation=op_name,
                actor_id=req.actor_id,
                status="DEGRADED_STAGED",
                audit_entry_hash=fb_entry_hash,
                audit_prev_hash=fb_prev_hash,
                degraded_fallback_used=True,
                propagation_latency_ms=fallback_latency_ms,
                sync_id=sync_id,
                scim_resource_type=req.resource_type,
                tuples_added=[t.to_zanzibar() for t in diff.added],
                tuples_removed=[t.to_zanzibar() for t in diff.removed],
            )
            self._publish_sse(req.tenant_id, "scim.degraded_staged", event.to_dict())
            self.otel.emit(
                name="r13.f27.scim.sync",
                status="DEGRADED",
                duration_ms=fallback_latency_ms,
                trace_id=corr_id,
                attributes={
                    "tenant_id": req.tenant_id,
                    "code": PROVIDER_UNAVAILABLE_CODE,
                    "circuit_state": self.circuit_breaker.state,
                },
            )
            return ScimSyncResult(
                sync_id=sync_id,
                tenant_id=req.tenant_id,
                idempotency_key=req.idempotency_key,
                status="DEGRADED_STAGED",
                http_status=503,
                replayed=False,
                diff=diff,
                propagation_latency_ms=fallback_latency_ms,
                audit_entry_hash=fb_entry_hash,
                audit_prev_hash=fb_prev_hash,
                degraded_fallback_used=True,
                correlation_id=corr_id,
                cloudevent=event,
                error_envelope=error_env,
            )

        event = self._build_cloudevent(
            tenant_id=req.tenant_id,
            correlation_id=corr_id,
            subject=f"{req.resource_type.lower()}:{req.resource_id}",
            operation=op_name,
            actor_id=req.actor_id,
            status="SYNCED",
            audit_entry_hash=audit_entry_hash,
            audit_prev_hash=audit_prev_hash,
            degraded_fallback_used=False,
            propagation_latency_ms=total_latency_ms,
            sync_id=sync_id,
            scim_resource_type=req.resource_type,
            tuples_added=[t.to_zanzibar() for t in diff.added],
            tuples_removed=[t.to_zanzibar() for t in diff.removed],
        )
        self._publish_sse(req.tenant_id, "scim.synced", event.to_dict())
        self.otel.emit(
            name="r13.f27.scim.sync",
            status="OK",
            duration_ms=total_latency_ms,
            trace_id=corr_id,
            attributes={
                "tenant_id": req.tenant_id,
                "tuples_added": len(diff.added),
                "tuples_removed": len(diff.removed),
            },
        )
        return ScimSyncResult(
            sync_id=sync_id,
            tenant_id=req.tenant_id,
            idempotency_key=req.idempotency_key,
            status="SYNCED",
            http_status=201,
            replayed=False,
            diff=diff,
            propagation_latency_ms=total_latency_ms,
            audit_entry_hash=audit_entry_hash,
            audit_prev_hash=audit_prev_hash,
            degraded_fallback_used=False,
            correlation_id=corr_id,
            cloudevent=event,
        )

    async def close(self) -> None:
        if self.transport is not None:
            await self.transport.close()
        self.store.close()


# ---------------------------------------------------------------------------
# aiohttp AppKey & HTTP/SSE Handlers
# ---------------------------------------------------------------------------


ADAPTER_APP_KEY: web.AppKey[SsoScimAuditAdapter] = web.AppKey(
    "r13_f27_sso_scim_audit_adapter",
    SsoScimAuditAdapter,
)


def _require_tenant_id(request: web.Request) -> str:
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    if not tenant_id:
        raise web.HTTPBadRequest(
            text=json.dumps({"error": "Missing required X-Tenant-ID header"}),
            content_type="application/json",
        )
    try:
        return _validate_identifier(tenant_id, "tenant_id")
    except ValueError as exc:
        raise web.HTTPBadRequest(
            text=json.dumps({"error": str(exc)}),
            content_type="application/json",
        ) from exc


async def _handle_sso_verify(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    corr_id = request.headers.get("X-Correlation-ID") or f"corr_{uuid.uuid4().hex}"
    try:
        body = await request.json()
    except (ValueError, json.JSONDecodeError):
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    protocol = str(body.get("protocol", "")).strip().lower()
    assertion = body.get("assertion")
    expected_nonce = body.get("expected_nonce")
    if assertion is None:
        return web.json_response({"error": "Missing assertion field"}, status=400)

    try:
        result = await adapter.verify_sso_assertion(
            tenant_id=tenant_id,
            protocol=protocol,
            assertion=assertion,
            expected_nonce=expected_nonce,
            correlation_id=corr_id,
        )
    except SSOAssertionError as exc:
        return web.json_response(
            {"error": exc.reason, "code": exc.code, "correlation_id": corr_id},
            status=401,
        )
    return web.json_response(result.to_dict(), status=200)


async def _handle_scim_sync(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key:
        return web.json_response({"error": "Missing required Idempotency-Key header"}, status=400)
    corr_id = request.headers.get("X-Correlation-ID") or f"corr_{uuid.uuid4().hex}"

    try:
        body = await request.json()
    except (ValueError, json.JSONDecodeError):
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    try:
        sync_req = ScimSyncRequest(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            operation=str(body.get("operation", "PUT")),
            resource_type=str(body.get("resource_type", "Group")),
            resource_id=str(body.get("resource_id", "")),
            actor_id=str(body.get("actor_id", "scim-provisioner")),
            members=tuple(str(m) for m in body.get("members", [])),
            roles=tuple(str(r) for r in body.get("roles", [])),
            groups=tuple(str(g) for g in body.get("groups", [])),
            active=bool(body.get("active", True)),
            patch_operations=tuple(body.get("Operations", body.get("patch_operations", []))),
            correlation_id=corr_id,
        )
        result = await adapter.sync_scim(sync_req)
    except IdempotencyConflictError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=409)
    except ValueError as exc:
        return web.json_response({"error": str(exc), "correlation_id": corr_id}, status=400)

    return web.json_response(result.to_dict(), status=result.http_status)


async def _handle_get_sync(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    sync_id = request.match_info["sync_id"]
    record = adapter.store.get_sync_record(tenant_id, sync_id)
    if record is None:
        return web.json_response({"error": "Sync record not found"}, status=404)
    return web.json_response(record, status=200)


async def _handle_list_tuples(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    tuples = adapter.store.list_tuples(tenant_id)
    return web.json_response(
        {"tenant_id": tenant_id, "tuples": [t.to_zanzibar() for t in tuples]},
        status=200,
    )


async def _handle_list_audit(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    limit_raw = request.query.get("limit", "100")
    try:
        limit = max(1, min(1000, int(limit_raw)))
    except ValueError:
        return web.json_response({"error": "Invalid limit parameter"}, status=400)

    entries = adapter.store.list_audit_entries(tenant_id, limit=limit)
    payload: dict[str, Any] = {
        "tenant_id": tenant_id,
        "entries": [e.to_dict() for e in entries],
    }
    if request.query.get("verify", "false").lower() == "true":
        payload["verification"] = adapter.store.verify_audit_chain(tenant_id).to_dict()
    return web.json_response(payload, status=200)


async def _handle_verify_audit(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    verification = adapter.store.verify_audit_chain(tenant_id)
    status = 200 if verification.valid else 409
    return web.json_response(verification.to_dict(), status=status)


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id = _require_tenant_id(request)
    if not adapter.feature_flags.sse_streaming_enabled:
        return web.json_response({"error": "SSE streaming disabled"}, status=503)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await response.prepare(request)

    for frame in adapter.get_sse_history(tenant_id):
        chunk = (
            f"id: {frame['id']}\n"
            f"event: {frame['event']}\n"
            f"data: {json.dumps(frame['data'], separators=(',', ':'))}\n\n"
        )
        await response.write(chunk.encode("utf-8"))

    done_payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "status": "complete",
            "events_sent": len(adapter.get_sse_history(tenant_id)),
        },
        separators=(",", ":"),
    )
    await response.write(f"event: progress.complete\ndata: {done_payload}\n\n".encode("utf-8"))
    await response.write_eof()
    return response


async def _handle_telemetry(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    spans = [s.to_dict() for s in adapter.otel.snapshot()]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract_ref": CONTRACT_REF,
            "circuit_state": adapter.circuit_breaker.state,
            "feature_flags": adapter.feature_flags.to_dict(),
            "otel_buffer_capacity": adapter.otel.capacity,
            "otel_buffer_size": adapter.otel.size,
            "spans": spans,
        },
        status=200,
    )


async def _cleanup_adapter(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        await adapter.close()


def register_routes(app: web.Application, adapter: SsoScimAuditAdapter) -> None:
    """Register all R13-F27 REST and SSE routes onto an aiohttp Application."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(BASE_ENDPOINT, _handle_scim_sync)
    app.router.add_post(f"{BASE_ENDPOINT}/scim/sync", _handle_scim_sync)
    app.router.add_get(f"{BASE_ENDPOINT}/scim/sync/{{sync_id}}", _handle_get_sync)
    app.router.add_get(f"{BASE_ENDPOINT}/scim/tuples", _handle_list_tuples)
    app.router.add_post(f"{BASE_ENDPOINT}/sso/verify", _handle_sso_verify)
    app.router.add_get(f"{BASE_ENDPOINT}/audit", _handle_list_audit)
    app.router.add_get(f"{BASE_ENDPOINT}/audit/verify", _handle_verify_audit)
    app.router.add_get(f"{BASE_ENDPOINT}/stream", _handle_sse_stream)
    app.router.add_get(f"{BASE_ENDPOINT}/telemetry", _handle_telemetry)
    app.on_cleanup.append(_cleanup_adapter)


def build_aiohttp_app(adapter: SsoScimAuditAdapter) -> web.Application:
    """Create a standalone aiohttp Application with R13-F27 routes registered."""
    app = web.Application()
    register_routes(app, adapter)
    return app
