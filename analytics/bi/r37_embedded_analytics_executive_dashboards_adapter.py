"""R13-F23: R37 Embedded Analytics & Executive Dashboards Adapter (OWN-15).

Thin-adapter implementation for ``contracts.bi.embed.jwt.v1`` (Owner ``R37``,
Domain ``OWN-15``) inside ``supervideodownloader``.

Features:
- Pure Python 3.13 stdlib short-lived embed JWT engine (RS256 & HS256) with
  strict ``exp <= 900s``, ``kid`` key rotation, JTI revocation list, and
  mandatory ``row_level_security`` tenant binding.
- Tenant-isolated Executive KPI Widget Aggregator (downloads/day, throughput
  P50/P95/P99, error budget, active seats) targeting ``<250ms`` P95 render SLA
  with ``<500ms`` local cached snapshot fallback.
- SQLite persistence (``supervideodownloader_report_schedules_f23``) with
  ``UNIQUE(tenant_id, idempotency_key)`` deduplication (201/200/409) and
  cross-tenant IDOR protection (404).
- [SES-1] SSRF protection on upstream R37 BI embed URLs, standalone RBAC with
  60s ``ZedToken`` read cache, and fail-closed write authorization.
- [SES-2] Circuit breaker (5 failures / 30s open), 3 jittered retries on
  429/5xx, structured ``OWN15_PROVIDER_UNAVAILABLE`` error envelope, and
  degraded local snapshot fallback.
- [SES-3] Non-blocking OTel span ring buffer (1000 events, strict JWT
  redaction) and static feature flags.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import random
import re
import secrets
import socket
import sqlite3
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from app.checksum import parseChecksum

# ---------------------------------------------------------------------------
# Constants & Contract Identifiers
# ---------------------------------------------------------------------------

BASE_ENDPOINT = "/api/v2/supervideodownloader/r37-embedded-analytics-executive-dashboards"
CLOUDEVENT_TYPE = "com.aether.r13.r37_embedded_analytics_executive_dashboards.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r37-embedded-analytics-executive-dashboards"
CONTRACT_ID = "contracts.bi.embed.jwt.v1"
OWNER_ID = "R37"
DOMAIN_ID = "OWN-15"
SQLITE_TABLE_NAME = "supervideodownloader_report_schedules_f23"

MAX_EMBED_JWT_TTL_SECONDS = 900
DEFAULT_EMBED_JWT_TTL_SECONDS = 300
ZED_TOKEN_CACHE_TTL_SECONDS = 60.0
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
UPSTREAM_MAX_RETRIES = 3
OTEL_RING_BUFFER_CAPACITY = 1000

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")
_JWT_PATTERN_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_SENSITIVE_KEY_TOKENS = (
    "jwt",
    "authorization",
    "secret",
    "password",
    "private_key",
    "embed_token",
    "raw_token",
    "signature",
)
_SAFE_TOKEN_META_KEYS = frozenset(
    {
        "jti",
        "kid",
        "alg",
        "ttl_seconds",
        "zed_token_cached",
        "token_revoked",
        "embed_jwt_metadata",
    }
)
# RFC 8017 EMSA-PKCS1-v1_5 DER prefix for SHA-256 DigestInfo
_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class AdapterError(Exception):
    """Base error for R37 Embedded Analytics adapter."""


class SSRFValidationError(AdapterError):
    """Raised when an upstream BI embed URL fails SSRF safety checks."""


class JWTValidationError(AdapterError):
    """Raised when an embed JWT fails minting constraints or verification."""


class IdempotencyConflictError(AdapterError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class RBACError(AdapterError):
    """Raised when authorization fails (fail-closed for writes)."""


class UpstreamProviderUnavailableError(AdapterError):
    """Raised when the upstream R37 BI provider is unavailable."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        correlation_id: str = "",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.correlation_id = correlation_id or str(uuid.uuid4())
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Feature Flags & Immutable Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F23 ([SES-3])."""

    enable_embed_jwt_rs256: bool = True
    enable_executive_widget_fallback: bool = True
    enable_sse_progress_stream: bool = True
    enable_zed_token_read_cache: bool = True
    enforce_ssrf_protection: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "enable_embed_jwt_rs256": self.enable_embed_jwt_rs256,
            "enable_executive_widget_fallback": self.enable_executive_widget_fallback,
            "enable_sse_progress_stream": self.enable_sse_progress_stream,
            "enable_zed_token_read_cache": self.enable_zed_token_read_cache,
            "enforce_ssrf_protection": self.enforce_ssrf_protection,
        }


@dataclass(frozen=True, slots=True)
class ProviderErrorEnvelope:
    """Structured error envelope for [SES-2] upstream degradation/outages."""

    code: str = "OWN15_PROVIDER_UNAVAILABLE"
    retryable: bool = True
    degraded_fallback_used: bool = False
    correlation_id: str = ""
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": self.details,
        }


@dataclass(frozen=True, slots=True)
class EmbedJWTClaims:
    """Validated claims carried by a short-lived R37 embed JWT."""

    iss: str
    aud: str
    iat: int
    nbf: int
    exp: int
    jti: str
    kid: str
    alg: str
    tenant_id: str
    dashboard_id: str
    row_level_security: Mapping[str, Any]

    @property
    def ttl_seconds(self) -> int:
        return self.exp - self.iat

    def to_payload_dict(self) -> dict[str, Any]:
        return {
            "iss": self.iss,
            "aud": self.aud,
            "iat": self.iat,
            "nbf": self.nbf,
            "exp": self.exp,
            "jti": self.jti,
            "tenant_id": self.tenant_id,
            "dashboard_id": self.dashboard_id,
            "row_level_security": dict(self.row_level_security),
        }

    def to_metadata_dict(self) -> dict[str, Any]:
        """Safe metadata representation for CloudEvents and logs (never raw JWT)."""
        return {
            "jti": self.jti,
            "kid": self.kid,
            "alg": self.alg,
            "iss": self.iss,
            "aud": self.aud,
            "iat": self.iat,
            "nbf": self.nbf,
            "exp": self.exp,
            "ttl_seconds": self.ttl_seconds,
            "row_level_security": dict(self.row_level_security),
        }


@dataclass(frozen=True, slots=True)
class TelemetrySample:
    """Single tenant-scoped download/activity sample for executive KPI aggregation."""

    tenant_id: str
    dashboard_id: str
    user_id: str
    throughput_mbps: float
    succeeded: bool
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class WidgetSnapshot:
    """Tenant-isolated executive KPI widget snapshot."""

    tenant_id: str
    dashboard_id: str
    downloads_per_day: float
    throughput_mbps_p50: float
    throughput_mbps_p95: float
    throughput_mbps_p99: float
    error_budget_remaining_pct: float
    active_seats: int
    render_latency_ms: float
    degraded_fallback_used: bool
    captured_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "dashboard_id": self.dashboard_id,
            "downloads_per_day": self.downloads_per_day,
            "throughput_mbps_p50": self.throughput_mbps_p50,
            "throughput_mbps_p95": self.throughput_mbps_p95,
            "throughput_mbps_p99": self.throughput_mbps_p99,
            "error_budget_remaining_pct": self.error_budget_remaining_pct,
            "active_seats": self.active_seats,
            "render_latency_ms": self.render_latency_ms,
            "degraded_fallback_used": self.degraded_fallback_used,
            "captured_at": self.captured_at,
        }


@dataclass(frozen=True, slots=True)
class ReportScheduleRecord:
    """Persisted row from ``supervideodownloader_report_schedules_f23``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "payload": json.loads(self.payload_json),
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class CloudEventEnvelope:
    """OWN-15 CloudEvent v1.0 envelope."""

    id: str
    time: str
    subject: str
    data: Mapping[str, Any]
    specversion: str = "1.0"
    type: str = CLOUDEVENT_TYPE
    source: str = CLOUDEVENT_SOURCE
    datacontenttype: str = "application/json"
    contract: str = CONTRACT_ID
    owner: str = OWNER_ID
    domain: str = DOMAIN_ID

    def to_dict(self) -> dict[str, Any]:
        return {
            "specversion": self.specversion,
            "type": self.type,
            "source": self.source,
            "id": self.id,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "subject": self.subject,
            "contract": self.contract,
            "owner": self.owner,
            "domain": self.domain,
            "data": dict(self.data),
        }


# ---------------------------------------------------------------------------
# Helpers: Base64URL, Canonical JSON & Safe Identifiers
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise JWTValidationError("Empty or invalid base64url segment")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise JWTValidationError("Malformed base64url encoding") from exc


def _canonical_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_audit_checksum(canonical_payload: str) -> str:
    digest = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    return parseChecksum(digest)


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.match(value):
        raise ValueError(f"Invalid {field_name}: must match {_SAFE_ID_RE.pattern}")
    return value


# ---------------------------------------------------------------------------
# Pure Python 3.13 Stdlib RSA Key Generation & RS256 / HS256 JWT Engine
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RSAKeyPair:
    """Pure-Python RSA keypair envelope for RS256 signing and verification."""

    kid: str
    n: int
    e: int
    d: int
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def modulus_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def _is_probable_prime(candidate: int, rounds: int = 16) -> bool:
    """Miller-Rabin primality test using stdlib only."""
    if candidate < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    d_val = candidate - 1
    r_val = 0
    while d_val % 2 == 0:
        d_val //= 2
        r_val += 1

    for _ in range(rounds):
        base = secrets.randbelow(candidate - 3) + 2
        x = pow(base, d_val, candidate)
        if x == 1 or x == candidate - 1:
            continue
        for _ in range(r_val - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(kid: str, *, bits: int = 1024, e: int = 65537) -> RSAKeyPair:
    """Generate a pure-Python RSA keypair suitable for RS256 (PKCS#1 v1.5)."""
    if bits < 512:
        raise ValueError("RSA key size must be at least 512 bits for SHA-256 PKCS#1 v1.5")
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return RSAKeyPair(kid=kid, n=p * q, e=e, d=d)


def _rs256_encode_emsa_pkcs1_v15(signing_input: bytes, modulus_bytes: int) -> bytes:
    digest = hashlib.sha256(signing_input).digest()
    digest_info = _SHA256_DER_PREFIX + digest
    ps_len = modulus_bytes - len(digest_info) - 3
    if ps_len < 8:
        raise JWTValidationError("RSA modulus too small for RS256 PKCS#1 v1.5 encoding")
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info


def _rs256_sign(signing_input: bytes, keypair: RSAKeyPair) -> bytes:
    k = keypair.modulus_bytes
    em = _rs256_encode_emsa_pkcs1_v15(signing_input, k)
    m_int = int.from_bytes(em, "big")
    sig_int = pow(m_int, keypair.d, keypair.n)
    return sig_int.to_bytes(k, "big")


def _rs256_verify(signing_input: bytes, signature: bytes, keypair: RSAKeyPair) -> bool:
    k = keypair.modulus_bytes
    if len(signature) != k:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= keypair.n:
        return False
    m_int = pow(sig_int, keypair.e, keypair.n)
    em_actual = m_int.to_bytes(k, "big")
    em_expected = _rs256_encode_emsa_pkcs1_v15(signing_input, k)
    return hmac.compare_digest(em_actual, em_expected)


class KeyRing:
    """Signing key registry supporting RS256/HS256 and ``kid`` rotation."""

    def __init__(self) -> None:
        self._rsa_keys: dict[str, RSAKeyPair] = {}
        self._hmac_keys: dict[str, bytes] = {}
        self._retired_kids: set[str] = set()
        self._active_kid: str | None = None

    @property
    def active_kid(self) -> str:
        if self._active_kid is None:
            raise JWTValidationError("No active signing key configured in KeyRing")
        return self._active_kid

    def add_rsa_key(self, keypair: RSAKeyPair, *, make_active: bool = True) -> str:
        self._rsa_keys[keypair.kid] = keypair
        self._retired_kids.discard(keypair.kid)
        if make_active or self._active_kid is None:
            self._active_kid = keypair.kid
        return keypair.kid

    def add_hmac_key(self, kid: str, secret: bytes, *, make_active: bool = True) -> str:
        if len(secret) < 32:
            raise ValueError("HMAC signing secret must be at least 32 bytes")
        self._hmac_keys[kid] = secret
        self._retired_kids.discard(kid)
        if make_active or self._active_kid is None:
            self._active_kid = kid
        return kid

    def rotate_rsa_key(self, new_kid: str, *, bits: int = 1024) -> RSAKeyPair:
        keypair = generate_rsa_keypair(new_kid, bits=bits)
        self.add_rsa_key(keypair, make_active=True)
        return keypair

    def rotate_hmac_key(self, new_kid: str, secret: bytes | None = None) -> str:
        raw_secret = secret if secret is not None else secrets.token_bytes(32)
        return self.add_hmac_key(new_kid, raw_secret, make_active=True)

    def retire_key(self, kid: str) -> None:
        self._retired_kids.add(kid)
        self._rsa_keys.pop(kid, None)
        self._hmac_keys.pop(kid, None)
        if self._active_kid == kid:
            remaining = list(self._rsa_keys.keys()) + list(self._hmac_keys.keys())
            self._active_kid = remaining[-1] if remaining else None

    def get_key(self, kid: str) -> tuple[str, RSAKeyPair | bytes]:
        if kid in self._retired_kids:
            raise JWTValidationError(f"Signing key '{kid}' has been retired")
        if kid in self._rsa_keys:
            return ("RS256", self._rsa_keys[kid])
        if kid in self._hmac_keys:
            return ("HS256", self._hmac_keys[kid])
        raise JWTValidationError(f"Unknown signing key id '{kid}'")

    def list_active_kids(self) -> list[str]:
        return sorted(list(self._rsa_keys.keys()) + list(self._hmac_keys.keys()))


class JTIRevocationList:
    """In-memory JTI revocation registry with automatic expiry pruning."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._revoked: dict[str, float] = {}

    def revoke(self, jti: str, *, exp: int | None = None) -> None:
        self.prune()
        now = self._clock()
        expiry = float(exp) if exp is not None else now + MAX_EMBED_JWT_TTL_SECONDS
        self._revoked[jti] = expiry

    def is_revoked(self, jti: str) -> bool:
        self.prune()
        return jti in self._revoked

    def prune(self) -> int:
        now = self._clock()
        expired = [jti for jti, exp_ts in self._revoked.items() if exp_ts <= now]
        for jti in expired:
            del self._revoked[jti]
        return len(expired)

    def count(self) -> int:
        self.prune()
        return len(self._revoked)


class EmbedJWTEngine:
    """Short-lived embed JWT minting and verification engine (RS256 & HS256)."""

    def __init__(
        self,
        *,
        key_ring: KeyRing | None = None,
        revocation_list: JTIRevocationList | None = None,
        issuer: str = "urn:aether:supervideodownloader:r37-bi",
        audience: str = "urn:aether:r37:embedded-analytics",
        clock: Callable[[], float] = time.time,
        clock_skew_seconds: int = 0,
        enable_rs256: bool = True,
    ) -> None:
        if key_ring is None:
            key_ring = KeyRing()
            if enable_rs256:
                key_ring.rotate_rsa_key("r37-rsa-k1", bits=1024)
            else:
                key_ring.rotate_hmac_key("r37-hmac-k1")
        self.key_ring = key_ring
        self.revocation_list = revocation_list or JTIRevocationList(clock=clock)
        self.issuer = issuer
        self.audience = audience
        self._clock = clock
        self.clock_skew_seconds = max(0, clock_skew_seconds)

    def mint(
        self,
        *,
        tenant_id: str,
        dashboard_id: str,
        row_level_security: Mapping[str, Any] | None = None,
        ttl_seconds: int = DEFAULT_EMBED_JWT_TTL_SECONDS,
        kid: str | None = None,
        jti: str | None = None,
        not_before_offset_seconds: int = 0,
    ) -> tuple[str, EmbedJWTClaims]:
        """Mint a short-lived embed JWT enforcing ``1 <= ttl_seconds <= 900``."""
        _validate_identifier(tenant_id, "tenant_id")
        _validate_identifier(dashboard_id, "dashboard_id")
        if not isinstance(ttl_seconds, int) or ttl_seconds <= 0 or ttl_seconds > MAX_EMBED_JWT_TTL_SECONDS:
            raise JWTValidationError(
                f"ttl_seconds must be an integer between 1 and {MAX_EMBED_JWT_TTL_SECONDS}"
            )

        rls = dict(row_level_security or {})
        if "tenant_id" in rls and rls["tenant_id"] != tenant_id:
            raise JWTValidationError("row_level_security.tenant_id must match tenant_id")
        rls["tenant_id"] = tenant_id

        signing_kid = kid or self.key_ring.active_kid
        alg, key_material = self.key_ring.get_key(signing_kid)

        now_int = int(self._clock())
        nbf = now_int + not_before_offset_seconds
        exp = now_int + ttl_seconds
        token_jti = jti or f"jti_{secrets.token_urlsafe(16)}"

        claims = EmbedJWTClaims(
            iss=self.issuer,
            aud=self.audience,
            iat=now_int,
            nbf=nbf,
            exp=exp,
            jti=token_jti,
            kid=signing_kid,
            alg=alg,
            tenant_id=tenant_id,
            dashboard_id=dashboard_id,
            row_level_security=rls,
        )

        header = {"alg": alg, "typ": "JWT", "kid": signing_kid}
        header_b64 = _b64url_encode(_canonical_json(header).encode("utf-8"))
        payload_b64 = _b64url_encode(_canonical_json(claims.to_payload_dict()).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        if alg == "RS256":
            assert isinstance(key_material, RSAKeyPair)
            signature = _rs256_sign(signing_input, key_material)
        elif alg == "HS256":
            assert isinstance(key_material, bytes)
            signature = hmac.new(key_material, signing_input, hashlib.sha256).digest()
        else:
            raise JWTValidationError(f"Unsupported signing algorithm '{alg}'")

        token = f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"
        return token, claims

    def verify(
        self,
        token: str,
        *,
        expected_tenant_id: str | None = None,
        expected_dashboard_id: str | None = None,
    ) -> EmbedJWTClaims:
        """Verify signature, expiry, nbf, RLS tenant binding, and JTI revocation."""
        if not isinstance(token, str) or token.count(".") != 2:
            raise JWTValidationError("JWT must have exactly three dot-separated segments")

        header_b64, payload_b64, sig_b64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except JWTValidationError:
            raise
        except Exception as exc:
            raise JWTValidationError("Malformed JWT JSON header or payload") from exc

        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise JWTValidationError("JWT header and payload must be JSON objects")

        alg = header.get("alg")
        kid = header.get("kid")
        if alg not in ("RS256", "HS256"):
            raise JWTValidationError(f"Disallowed or unsupported JWT alg: {alg!r}")
        if not isinstance(kid, str) or not kid:
            raise JWTValidationError("JWT header missing valid 'kid'")

        expected_alg, key_material = self.key_ring.get_key(kid)
        if alg != expected_alg:
            raise JWTValidationError(f"JWT alg '{alg}' does not match key '{kid}' algorithm '{expected_alg}'")

        signature = _b64url_decode(sig_b64)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        if alg == "RS256":
            assert isinstance(key_material, RSAKeyPair)
            valid_sig = _rs256_verify(signing_input, signature, key_material)
        else:
            assert isinstance(key_material, bytes)
            expected_sig = hmac.new(key_material, signing_input, hashlib.sha256).digest()
            valid_sig = hmac.compare_digest(signature, expected_sig)

        if not valid_sig:
            raise JWTValidationError("JWT signature verification failed")

        # Validate standard & domain claims
        required_keys = ("iss", "aud", "iat", "nbf", "exp", "jti", "tenant_id", "dashboard_id", "row_level_security")
        for key in required_keys:
            if key not in payload:
                raise JWTValidationError(f"JWT missing required claim '{key}'")

        if payload["iss"] != self.issuer:
            raise JWTValidationError("JWT issuer mismatch")
        if payload["aud"] != self.audience:
            raise JWTValidationError("JWT audience mismatch")

        iat = payload["iat"]
        nbf = payload["nbf"]
        exp = payload["exp"]
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (iat, nbf, exp)):
            raise JWTValidationError("JWT iat, nbf, and exp must be integers")

        if exp <= iat or (exp - iat) > MAX_EMBED_JWT_TTL_SECONDS:
            raise JWTValidationError(f"JWT lifetime exceeds strict {MAX_EMBED_JWT_TTL_SECONDS}s maximum")

        now = self._clock()
        if now + self.clock_skew_seconds < nbf:
            raise JWTValidationError("JWT is not yet valid (nbf)")
        if now - self.clock_skew_seconds >= exp:
            raise JWTValidationError("JWT has expired (exp)")

        jti = payload["jti"]
        if not isinstance(jti, str) or not jti:
            raise JWTValidationError("JWT missing valid 'jti'")
        if self.revocation_list.is_revoked(jti):
            raise JWTValidationError(f"JWT jti '{jti}' has been revoked")

        tenant_id = payload["tenant_id"]
        dashboard_id = payload["dashboard_id"]
        rls = payload["row_level_security"]
        if not isinstance(tenant_id, str) or not isinstance(dashboard_id, str):
            raise JWTValidationError("JWT tenant_id and dashboard_id must be strings")
        if not isinstance(rls, dict) or rls.get("tenant_id") != tenant_id:
            raise JWTValidationError("JWT row_level_security.tenant_id binding mismatch")

        if expected_tenant_id is not None and tenant_id != expected_tenant_id:
            raise JWTValidationError("JWT tenant_id does not match requested tenant")
        if expected_dashboard_id is not None and dashboard_id != expected_dashboard_id:
            raise JWTValidationError("JWT dashboard_id does not match requested dashboard")

        return EmbedJWTClaims(
            iss=payload["iss"],
            aud=payload["aud"],
            iat=iat,
            nbf=nbf,
            exp=exp,
            jti=jti,
            kid=kid,
            alg=alg,
            tenant_id=tenant_id,
            dashboard_id=dashboard_id,
            row_level_security=rls,
        )

    def revoke(self, jti: str, *, exp: int | None = None) -> None:
        self.revocation_list.revoke(jti, exp=exp)


# ---------------------------------------------------------------------------
# [SES-1] SSRF Protection on Upstream R37 BI Embed URLs
# ---------------------------------------------------------------------------


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal cleanly without raising inside an SSRF handler."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def validate_upstream_embed_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> str:
    """Validate an upstream R37 BI embed URL against SSRF vectors.

    Blocks non-HTTPS schemes, embedded credentials, loopback/private/link-local/
    metadata IP addresses, and internal hostnames. Never wraps
    ``raise SSRFValidationError`` inside ``except ValueError:``.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream embed URL must be a non-empty string")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(f"Upstream embed URL must use https scheme, got '{parsed.scheme}'")

    if parsed.username or parsed.password:
        raise SSRFValidationError("Upstream embed URL must not contain embedded credentials")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream embed URL must include a valid hostname")

    forbidden_hostnames = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
    if hostname in forbidden_hostnames or hostname.endswith((".local", ".internal", ".localhost")):
        raise SSRFValidationError(f"Upstream host '{hostname}' is blocked by SSRF policy")

    if allowed_hosts is not None:
        normalized_allow = {h.lower().rstrip(".") for h in allowed_hosts}
        if hostname not in normalized_allow:
            raise SSRFValidationError(f"Upstream host '{hostname}' is not in the allowed BI host list")

    ip_literal = _parse_ip_literal(hostname)
    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise SSRFValidationError(f"Upstream IP '{ip_literal}' is in a forbidden network range")
        return url.strip()

    if dns_resolver is not None:
        port = parsed.port or 443
        try:
            resolved_ips = list(dns_resolver(hostname, port))
        except OSError as exc:
            raise SSRFValidationError(f"DNS resolution failed for upstream host '{hostname}'") from exc

        if not resolved_ips:
            raise SSRFValidationError(f"DNS resolution returned no addresses for '{hostname}'")

        for ip_str in resolved_ips:
            resolved_obj = _parse_ip_literal(ip_str)
            if resolved_obj is None:
                raise SSRFValidationError(f"DNS resolver returned invalid IP '{ip_str}'")
            if _is_forbidden_ip(resolved_obj):
                raise SSRFValidationError(
                    f"Upstream host '{hostname}' resolved to forbidden IP '{resolved_obj}'"
                )

    return url.strip()


# ---------------------------------------------------------------------------
# [SES-1] Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------

READ_PERMISSIONS = frozenset(
    {
        "bi:schedule:read",
        "bi:widget:read",
        "bi:dashboard:read",
        "bi:token:verify",
    }
)
WRITE_PERMISSIONS = frozenset(
    {
        "bi:schedule:write",
        "bi:schedule:delete",
        "bi:token:mint",
        "bi:token:revoke",
    }
)

DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "bi_viewer": READ_PERMISSIONS,
    "bi_analyst": READ_PERMISSIONS | frozenset({"bi:token:mint", "bi:schedule:write"}),
    "bi_admin": READ_PERMISSIONS | WRITE_PERMISSIONS,
}


@dataclass(frozen=True, slots=True)
class _ZedCacheEntry:
    allowed: bool
    expires_at: float


class ZedTokenCache:
    """60-second read-only authorization cache keyed by ZedToken."""

    def __init__(
        self,
        *,
        ttl_seconds: float = ZED_TOKEN_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries: dict[tuple[str, str, str, str, str], _ZedCacheEntry] = {}
        self.hits: int = 0
        self.misses: int = 0

    def get(
        self,
        tenant_id: str,
        principal_id: str,
        permission: str,
        resource: str,
        zed_token: str,
    ) -> bool | None:
        key = (tenant_id, principal_id, permission, resource, zed_token)
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        if self._clock() >= entry.expires_at:
            del self._entries[key]
            self.misses += 1
            return None
        self.hits += 1
        return entry.allowed

    def set(
        self,
        tenant_id: str,
        principal_id: str,
        permission: str,
        resource: str,
        zed_token: str,
        allowed: bool,
    ) -> None:
        key = (tenant_id, principal_id, permission, resource, zed_token)
        self._entries[key] = _ZedCacheEntry(
            allowed=allowed,
            expires_at=self._clock() + self.ttl_seconds,
        )

    def clear(self) -> None:
        self._entries.clear()


PolicyEvaluator = Callable[[str, str, str, str, str], bool]


def _default_policy_evaluator(
    tenant_id: str,
    principal_id: str,
    role: str,
    permission: str,
    resource: str,
) -> bool:
    if not tenant_id or not principal_id:
        return False
    allowed_perms = DEFAULT_ROLE_PERMISSIONS.get(role.lower(), frozenset())
    return permission in allowed_perms


class RBACAuthorizer:
    """Standalone RBAC with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        policy_evaluator: PolicyEvaluator | None = None,
        zed_cache: ZedTokenCache | None = None,
        enable_zed_cache: bool = True,
    ) -> None:
        self._evaluator = policy_evaluator or _default_policy_evaluator
        self.zed_cache = zed_cache or ZedTokenCache()
        self.enable_zed_cache = enable_zed_cache

    def authorize(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        role: str,
        permission: str,
        resource: str,
        zed_token: str | None = None,
    ) -> bool:
        """Authorize a request.

        - Write permissions NEVER consult the ZedToken cache and ALWAYS fail
          closed on missing principal, unknown role, or evaluator exceptions.
        - Read permissions may use the 60s ZedToken cache when a ``zed_token``
          is supplied and caching is enabled.
        """
        is_write = permission in WRITE_PERMISSIONS or permission not in READ_PERMISSIONS
        if not tenant_id or not principal_id:
            raise RBACError("Missing tenant_id or principal_id for authorization")

        if not is_write and self.enable_zed_cache and zed_token:
            cached = self.zed_cache.get(tenant_id, principal_id, permission, resource, zed_token)
            if cached is not None:
                if not cached:
                    raise RBACError(f"Permission '{permission}' denied (cached)")
                return True

        try:
            allowed = bool(self._evaluator(tenant_id, principal_id, role, permission, resource))
        except Exception as exc:
            # Fail-closed on any policy evaluator failure
            raise RBACError(f"Authorization evaluator failed closed for '{permission}'") from exc

        if not is_write and self.enable_zed_cache and zed_token:
            self.zed_cache.set(tenant_id, principal_id, permission, resource, zed_token, allowed)

        if not allowed:
            raise RBACError(f"Principal '{principal_id}' lacks permission '{permission}'")
        return True


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker & Upstream R37 BI Provider Client
# ---------------------------------------------------------------------------


class CircuitBreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Circuit breaker: opens after 5 consecutive failures for 30 seconds."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._state = CircuitBreakerState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitBreakerState:
        if self._state == CircuitBreakerState.OPEN and self._opened_at is not None:
            if self._clock() - self._opened_at >= self.recovery_timeout_seconds:
                self._state = CircuitBreakerState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        current = self.state
        return current in (CircuitBreakerState.CLOSED, CircuitBreakerState.HALF_OPEN)

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._opened_at = None
        self._state = CircuitBreakerState.CLOSED

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._state == CircuitBreakerState.HALF_OPEN or self._consecutive_failures >= self.failure_threshold:
            self._state = CircuitBreakerState.OPEN
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class UpstreamResponse:
    status: int
    body: dict[str, Any]


AsyncTransport = Callable[[str, str, dict[str, str], dict[str, Any] | None], Awaitable[UpstreamResponse]]


class UpstreamBIProviderClient:
    """Resilient client for upstream R37 BI embed & widget snapshot calls."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        allowed_hosts: frozenset[str] | None = None,
        dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        max_retries: int = UPSTREAM_MAX_RETRIES,
        base_backoff_seconds: float = 0.05,
        timeout_seconds: float = 0.4,
        transport: AsyncTransport | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
        enforce_ssrf: bool = True,
    ) -> None:
        self.base_url = base_url
        self.allowed_hosts = allowed_hosts
        self.dns_resolver = dns_resolver
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.max_retries = max_retries
        self.base_backoff_seconds = base_backoff_seconds
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self._sleep = sleep_fn
        self._rng = rng or random.Random()
        self.enforce_ssrf = enforce_ssrf
        self._session: aiohttp.ClientSession | None = None

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def _default_http_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any] | None,
    ) -> UpstreamResponse:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            self._session = aiohttp.ClientSession(timeout=timeout)
        async with self._session.request(method, url, headers=headers, json=payload) as resp:
            try:
                data = await resp.json()
            except Exception:
                data = {"raw": await resp.text()}
            return UpstreamResponse(status=resp.status, body=data if isinstance(data, dict) else {"data": data})

    async def fetch_widget_snapshot(
        self,
        *,
        upstream_url: str,
        tenant_id: str,
        dashboard_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        """Fetch live KPI widget data from upstream R37 BI with SSRF, CB, and 3 jittered retries."""
        if self.enforce_ssrf:
            validated_url = validate_upstream_embed_url(
                upstream_url,
                allowed_hosts=self.allowed_hosts,
                dns_resolver=self.dns_resolver,
            )
        else:
            validated_url = upstream_url

        if not self.circuit_breaker.allow_request():
            raise UpstreamProviderUnavailableError(
                "Circuit breaker is open for upstream R37 BI provider",
                retryable=True,
                correlation_id=correlation_id,
            )

        transport = self._transport or self._default_http_transport
        headers = {
            "X-Tenant-ID": tenant_id,
            "X-Dashboard-ID": dashboard_id,
            "X-Correlation-ID": correlation_id,
        }

        last_error: str = "Upstream provider unavailable"
        last_status: int | None = None
        total_attempts = 1 + self.max_retries

        for attempt in range(total_attempts):
            try:
                response = await transport("GET", validated_url, headers, None)
            except (TimeoutError, ConnectionError, OSError, aiohttp.ClientError) as exc:
                last_error = f"Upstream transport failure: {exc}"
                self.circuit_breaker.record_failure()
                if attempt < self.max_retries and self.circuit_breaker.allow_request():
                    delay = self.base_backoff_seconds * (2**attempt) + self._rng.uniform(0.0, self.base_backoff_seconds)
                    await self._sleep(delay)
                    continue
                raise UpstreamProviderUnavailableError(
                    last_error,
                    retryable=True,
                    correlation_id=correlation_id,
                ) from exc

            if 200 <= response.status < 300:
                self.circuit_breaker.record_success()
                return response.body

            last_status = response.status
            retryable_status = response.status == 429 or 500 <= response.status <= 599
            if retryable_status:
                last_error = f"Upstream R37 BI returned HTTP {response.status}"
                self.circuit_breaker.record_failure()
                if attempt < self.max_retries and self.circuit_breaker.allow_request():
                    delay = self.base_backoff_seconds * (2**attempt) + self._rng.uniform(0.0, self.base_backoff_seconds)
                    await self._sleep(delay)
                    continue
                raise UpstreamProviderUnavailableError(
                    last_error,
                    retryable=True,
                    correlation_id=correlation_id,
                    status_code=last_status,
                )

            # Non-retryable 4xx (other than 429)
            raise UpstreamProviderUnavailableError(
                f"Upstream R37 BI rejected request with HTTP {response.status}",
                retryable=False,
                correlation_id=correlation_id,
                status_code=response.status,
            )

        raise UpstreamProviderUnavailableError(
            last_error,
            retryable=True,
            correlation_id=correlation_id,
            status_code=last_status,
        )


# ---------------------------------------------------------------------------
# [SES-3] Non-Blocking OTel Span Ring Buffer (1000 events, zero JWT leakage)
# ---------------------------------------------------------------------------


def _sanitize_value(key: str, value: Any) -> Any:
    lower_key = key.lower()
    if lower_key not in _SAFE_TOKEN_META_KEYS:
        if any(tok in lower_key for tok in _SENSITIVE_KEY_TOKENS):
            return "[REDACTED]"
    if isinstance(value, str):
        if _JWT_PATTERN_RE.search(value):
            return _JWT_PATTERN_RE.sub("[REDACTED_JWT]", value)
        return value
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(key, item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class SpanRecord:
    """Single immutable OTel span entry stored in the ring buffer."""

    span_id: str
    trace_id: str
    name: str
    status: str
    duration_ms: float
    timestamp: str
    attributes: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "name": self.name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "timestamp": self.timestamp,
            "attributes": dict(self.attributes),
        }


class OTelSpanRingBuffer:
    """Non-blocking 1000-event OTel span ring buffer that never logs raw JWTs."""

    def __init__(self, *, capacity: int = OTEL_RING_BUFFER_CAPACITY) -> None:
        self.capacity = capacity
        self._buffer: deque[SpanRecord] = deque(maxlen=capacity)
        self.dropped_errors: int = 0

    def emit(
        self,
        name: str,
        *,
        status: str = "OK",
        duration_ms: float = 0.0,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> SpanRecord | None:
        try:
            sanitized_attrs = {
                str(k): _sanitize_value(str(k), v) for k, v in (attributes or {}).items()
            }
            record = SpanRecord(
                span_id=secrets.token_hex(8),
                trace_id=trace_id or secrets.token_hex(16),
                name=name,
                status=status,
                duration_ms=round(max(0.0, duration_ms), 3),
                timestamp=datetime.now(UTC).isoformat(),
                attributes=sanitized_attrs,
            )
            self._buffer.append(record)
            return record
        except Exception:
            self.dropped_errors += 1
            return None

    def snapshot(self) -> list[SpanRecord]:
        return list(self._buffer)

    def __len__(self) -> int:
        return len(self._buffer)


# ---------------------------------------------------------------------------
# Executive KPI Widget Aggregator (<250ms P95 SLA + <500ms Cached Fallback)
# ---------------------------------------------------------------------------


def _percentile(sorted_values: Sequence[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(float(sorted_values[0]), 3)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(float(sorted_values[low]), 3)
    weight = rank - low
    interpolated = sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight
    return round(float(interpolated), 3)


class ExecutiveKPIWidgetAggregator:
    """Computes tenant-isolated executive KPI widgets and caches fallback snapshots."""

    def __init__(self, *, slo_target_pct: float = 99.9) -> None:
        self.slo_target_pct = slo_target_pct
        self._samples_by_tenant: dict[str, list[TelemetrySample]] = {}
        self._snapshot_cache: dict[tuple[str, str], WidgetSnapshot] = {}

    def record_samples(self, samples: Sequence[TelemetrySample]) -> int:
        count = 0
        for sample in samples:
            self._samples_by_tenant.setdefault(sample.tenant_id, []).append(sample)
            count += 1
        return count

    def compute_snapshot(
        self,
        tenant_id: str,
        dashboard_id: str,
        *,
        degraded_fallback_used: bool = False,
    ) -> WidgetSnapshot:
        start = time.perf_counter()
        tenant_samples = self._samples_by_tenant.get(tenant_id, [])
        matching = [s for s in tenant_samples if s.dashboard_id == dashboard_id] or tenant_samples

        downloads_per_day = float(len(matching))
        throughputs = sorted(max(0.0, s.throughput_mbps) for s in matching)
        p50 = _percentile(throughputs, 50.0)
        p95 = _percentile(throughputs, 95.0)
        p99 = _percentile(throughputs, 99.0)

        total = len(matching)
        failures = sum(1 for s in matching if not s.succeeded)
        allowed_error_rate = max(1e-6, (100.0 - self.slo_target_pct) / 100.0)
        if total == 0 or failures == 0:
            error_budget_remaining = 100.0
        else:
            observed_error_rate = failures / total
            consumed_ratio = observed_error_rate / allowed_error_rate
            error_budget_remaining = round(max(0.0, min(100.0, (1.0 - consumed_ratio) * 100.0)), 2)

        active_seats = len({s.user_id for s in matching if s.user_id})
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

        snapshot = WidgetSnapshot(
            tenant_id=tenant_id,
            dashboard_id=dashboard_id,
            downloads_per_day=downloads_per_day,
            throughput_mbps_p50=p50,
            throughput_mbps_p95=p95,
            throughput_mbps_p99=p99,
            error_budget_remaining_pct=error_budget_remaining,
            active_seats=active_seats,
            render_latency_ms=elapsed_ms,
            degraded_fallback_used=degraded_fallback_used,
            captured_at=datetime.now(UTC).isoformat(),
        )
        self._snapshot_cache[(tenant_id, dashboard_id)] = snapshot
        return snapshot

    def store_upstream_snapshot(self, tenant_id: str, dashboard_id: str, raw: Mapping[str, Any]) -> WidgetSnapshot:
        start = time.perf_counter()
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        snapshot = WidgetSnapshot(
            tenant_id=tenant_id,
            dashboard_id=dashboard_id,
            downloads_per_day=float(raw.get("downloads_per_day", 0.0)),
            throughput_mbps_p50=float(raw.get("throughput_mbps_p50", 0.0)),
            throughput_mbps_p95=float(raw.get("throughput_mbps_p95", 0.0)),
            throughput_mbps_p99=float(raw.get("throughput_mbps_p99", 0.0)),
            error_budget_remaining_pct=float(raw.get("error_budget_remaining_pct", 100.0)),
            active_seats=int(raw.get("active_seats", 0)),
            render_latency_ms=float(raw.get("render_latency_ms", elapsed_ms)),
            degraded_fallback_used=False,
            captured_at=str(raw.get("captured_at") or datetime.now(UTC).isoformat()),
        )
        self._snapshot_cache[(tenant_id, dashboard_id)] = snapshot
        return snapshot

    def get_cached_fallback(self, tenant_id: str, dashboard_id: str) -> WidgetSnapshot:
        start = time.perf_counter()
        cached = self._snapshot_cache.get((tenant_id, dashboard_id))
        if cached is not None:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            return WidgetSnapshot(
                tenant_id=cached.tenant_id,
                dashboard_id=cached.dashboard_id,
                downloads_per_day=cached.downloads_per_day,
                throughput_mbps_p50=cached.throughput_mbps_p50,
                throughput_mbps_p95=cached.throughput_mbps_p95,
                throughput_mbps_p99=cached.throughput_mbps_p99,
                error_budget_remaining_pct=cached.error_budget_remaining_pct,
                active_seats=cached.active_seats,
                render_latency_ms=elapsed_ms,
                degraded_fallback_used=True,
                captured_at=cached.captured_at,
            )
        return self.compute_snapshot(tenant_id, dashboard_id, degraded_fallback_used=True)


# ---------------------------------------------------------------------------
# SQLite Store: supervideodownloader_report_schedules_f23
# ---------------------------------------------------------------------------


class ReportScheduleStore:
    """Tenant-isolated SQLite repository for ``supervideodownloader_report_schedules_f23``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant_created
                ON {SQLITE_TABLE_NAME} (tenant_id, created_at)
                """
            )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ReportScheduleStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ReportScheduleRecord:
        return ReportScheduleRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def create_idempotent(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: Mapping[str, Any],
    ) -> tuple[ReportScheduleRecord, bool]:
        """Insert a schedule or replay an identical idempotent request.

        Returns ``(record, created)`` where ``created=True`` maps to HTTP 201
        and ``created=False`` maps to HTTP 200. Raises
        ``IdempotencyConflictError`` (HTTP 409) when the same
        ``(tenant_id, idempotency_key)`` is reused with a different payload.
        """
        canonical = _canonical_json(payload)
        checksum = _compute_audit_checksum(canonical)
        now_iso = datetime.now(UTC).isoformat()
        schedule_id = f"sched_{uuid.uuid4().hex[:16]}"

        existing = self.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            if existing.audit_checksum == checksum:
                return existing, False
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' already used with a different payload"
            )

        try:
            with self._conn:
                self._conn.execute(
                    f"""
                    INSERT INTO {SQLITE_TABLE_NAME}
                        (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (schedule_id, tenant_id, idempotency_key, status, canonical, checksum, now_iso, now_iso),
                )
        except sqlite3.IntegrityError as exc:
            existing = self.get_by_idempotency_key(tenant_id, idempotency_key)
            if existing is not None and existing.audit_checksum == checksum:
                return existing, False
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' conflict"
            ) from exc

        record = ReportScheduleRecord(
            id=schedule_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=canonical,
            audit_checksum=checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        return record, True

    def get_by_id(self, tenant_id: str, schedule_id: str) -> ReportScheduleRecord | None:
        cursor = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE id = ? AND tenant_id = ?",
            (schedule_id, tenant_id),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> ReportScheduleRecord | None:
        cursor = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_for_tenant(self, tenant_id: str, *, limit: int = 100) -> list[ReportScheduleRecord]:
        cursor = self._conn.execute(
            f"""
            SELECT * FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 500))),
        )
        return [self._row_to_record(row) for row in cursor.fetchall()]

    def delete_for_tenant(self, tenant_id: str, schedule_id: str) -> bool:
        with self._conn:
            cursor = self._conn.execute(
                f"DELETE FROM {SQLITE_TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            )
            return cursor.rowcount > 0


# ---------------------------------------------------------------------------
# R37 Embedded Analytics & Executive Dashboards Adapter
# ---------------------------------------------------------------------------


class R37EmbeddedAnalyticsAdapter:
    """Thin-adapter coordinator for R13-F23 (OWN-15 / R37)."""

    def __init__(
        self,
        *,
        store: ReportScheduleStore | None = None,
        jwt_engine: EmbedJWTEngine | None = None,
        aggregator: ExecutiveKPIWidgetAggregator | None = None,
        rbac: RBACAuthorizer | None = None,
        upstream_client: UpstreamBIProviderClient | None = None,
        otel: OTelSpanRingBuffer | None = None,
        feature_flags: FeatureFlags | None = None,
    ) -> None:
        self.feature_flags = feature_flags or FeatureFlags()
        self.store = store or ReportScheduleStore(":memory:")
        self.jwt_engine = jwt_engine or EmbedJWTEngine(
            enable_rs256=self.feature_flags.enable_embed_jwt_rs256
        )
        self.aggregator = aggregator or ExecutiveKPIWidgetAggregator()
        self.rbac = rbac or RBACAuthorizer(
            enable_zed_cache=self.feature_flags.enable_zed_token_read_cache
        )
        self.upstream_client = upstream_client or UpstreamBIProviderClient(
            enforce_ssrf=self.feature_flags.enforce_ssrf_protection
        )
        self.otel = otel or OTelSpanRingBuffer()

    async def close(self) -> None:
        await self.upstream_client.close()
        self.store.close()

    def build_cloudevent(
        self,
        *,
        schedule_id: str,
        tenant_id: str,
        dashboard_id: str,
        status: str,
        audit_checksum: str,
        correlation_id: str,
        degraded_fallback_used: bool = False,
        embed_jwt_metadata: Mapping[str, Any] | None = None,
        widget_snapshot: WidgetSnapshot | None = None,
        error_envelope: ProviderErrorEnvelope | None = None,
    ) -> CloudEventEnvelope:
        data: dict[str, Any] = {
            "schedule_id": schedule_id,
            "tenant_id": tenant_id,
            "dashboard_id": dashboard_id,
            "status": status,
            "audit_checksum": audit_checksum,
            "correlation_id": correlation_id,
            "degraded_fallback_used": degraded_fallback_used,
        }
        if embed_jwt_metadata is not None:
            data["embed_jwt_metadata"] = dict(embed_jwt_metadata)
        if widget_snapshot is not None:
            data["widget_snapshot"] = widget_snapshot.to_dict()
        if error_envelope is not None:
            data["error_envelope"] = error_envelope.to_dict()

        return CloudEventEnvelope(
            id=f"evt_{uuid.uuid4().hex}",
            time=datetime.now(UTC).isoformat(),
            subject=f"tenants/{tenant_id}/schedules/{schedule_id}",
            data=data,
        )

    # -----------------------------------------------------------------------
    # Request Context Extraction Helpers
    # -----------------------------------------------------------------------

    @staticmethod
    def _extract_request_context(request: web.Request) -> tuple[str, str, str, str | None, str]:
        tenant_id = request.headers.get("X-Tenant-ID", "").strip()
        if not tenant_id:
            raise ValueError("Missing required X-Tenant-ID header")
        _validate_identifier(tenant_id, "X-Tenant-ID")
        principal_id = request.headers.get("X-Principal-ID", "").strip()
        role = request.headers.get("X-Principal-Role", "bi_viewer").strip()
        zed_token = request.headers.get("X-Zed-Token")
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        return tenant_id, principal_id, role, zed_token, correlation_id

    # -----------------------------------------------------------------------
    # HTTP Handlers
    # -----------------------------------------------------------------------

    async def handle_create_schedule(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:schedule:write",
                resource=f"tenant:{tenant_id}:schedules",
                zed_token=zed_token,
            )
            body = await request.json()
            if not isinstance(body, dict):
                return web.json_response({"error": "Request body must be a JSON object"}, status=400)

            dashboard_id = _validate_identifier(str(body.get("dashboard_id", "")), "dashboard_id")
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if not idempotency_key:
                return web.json_response({"error": "Missing required Idempotency-Key header"}, status=400)

            upstream_embed_url = body.get("upstream_embed_url")
            if upstream_embed_url is not None and self.feature_flags.enforce_ssrf_protection:
                validate_upstream_embed_url(
                    str(upstream_embed_url),
                    allowed_hosts=self.upstream_client.allowed_hosts,
                    dns_resolver=self.upstream_client.dns_resolver,
                )

            ttl_seconds = int(body.get("ttl_seconds", DEFAULT_EMBED_JWT_TTL_SECONDS))
            rls_filters = body.get("row_level_security") or {}
            if not isinstance(rls_filters, dict):
                return web.json_response({"error": "row_level_security must be a JSON object"}, status=400)

            schedule_payload = {
                "dashboard_id": dashboard_id,
                "cron": str(body.get("cron", "0 6 * * *")),
                "upstream_embed_url": upstream_embed_url,
                "ttl_seconds": ttl_seconds,
                "row_level_security": {**rls_filters, "tenant_id": tenant_id},
            }

            record, created = self.store.create_idempotent(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status="scheduled",
                payload=schedule_payload,
            )
            embed_token, claims = self.jwt_engine.mint(
                tenant_id=tenant_id,
                dashboard_id=dashboard_id,
                row_level_security=schedule_payload["row_level_security"],
                ttl_seconds=ttl_seconds,
            )
            snapshot = self.aggregator.compute_snapshot(tenant_id, dashboard_id)
            event = self.build_cloudevent(
                schedule_id=record.id,
                tenant_id=tenant_id,
                dashboard_id=dashboard_id,
                status=record.status,
                audit_checksum=record.audit_checksum,
                correlation_id=correlation_id,
                embed_jwt_metadata=claims.to_metadata_dict(),
                widget_snapshot=snapshot,
            )

            self.otel.emit(
                "r37.schedule.create",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={
                    "tenant_id": tenant_id,
                    "dashboard_id": dashboard_id,
                    "schedule_id": record.id,
                    "created": created,
                    "jti": claims.jti,
                    "kid": claims.kid,
                    "embed_token": embed_token,  # Sanitized to [REDACTED] by OTelSpanRingBuffer
                },
            )
            return web.json_response(
                {
                    "schedule": record.to_dict(),
                    "embed_token": embed_token,
                    "embed_jwt_metadata": claims.to_metadata_dict(),
                    "widget_snapshot": snapshot.to_dict(),
                    "cloudevent": event.to_dict(),
                },
                status=201 if created else 200,
            )
        except RBACError as exc:
            self.otel.emit("r37.schedule.create", status="PERMISSION_DENIED", trace_id=correlation_id)
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except SSRFValidationError as exc:
            self.otel.emit("r37.schedule.create", status="SSRF_BLOCKED", trace_id=correlation_id)
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)
        except IdempotencyConflictError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=409)
        except (JWTValidationError, ValueError, json.JSONDecodeError) as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_list_schedules(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:schedule:read",
                resource=f"tenant:{tenant_id}:schedules",
                zed_token=zed_token,
            )
            records = self.store.list_for_tenant(tenant_id)
            self.otel.emit(
                "r37.schedule.list",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={"tenant_id": tenant_id, "count": len(records)},
            )
            return web.json_response({"schedules": [r.to_dict() for r in records]})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_get_schedule(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            schedule_id = request.match_info["schedule_id"]
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:schedule:read",
                resource=f"tenant:{tenant_id}:schedule:{schedule_id}",
                zed_token=zed_token,
            )
            record = self.store.get_by_id(tenant_id, schedule_id)
            if record is None:
                # Cross-tenant IDOR protection: strictly 404
                return web.json_response({"error": "Schedule not found", "correlation_id": correlation_id}, status=404)

            self.otel.emit(
                "r37.schedule.get",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={"tenant_id": tenant_id, "schedule_id": schedule_id},
            )
            return web.json_response({"schedule": record.to_dict()})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_delete_schedule(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            schedule_id = request.match_info["schedule_id"]
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:schedule:delete",
                resource=f"tenant:{tenant_id}:schedule:{schedule_id}",
                zed_token=zed_token,
            )
            deleted = self.store.delete_for_tenant(tenant_id, schedule_id)
            if not deleted:
                return web.json_response({"error": "Schedule not found", "correlation_id": correlation_id}, status=404)
            return web.json_response({"deleted": True, "schedule_id": schedule_id})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_mint_embed_token(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:token:mint",
                resource=f"tenant:{tenant_id}:embed-token",
                zed_token=zed_token,
            )
            body = await request.json()
            if not isinstance(body, dict):
                return web.json_response({"error": "Request body must be a JSON object"}, status=400)
            dashboard_id = _validate_identifier(str(body.get("dashboard_id", "")), "dashboard_id")
            ttl_seconds = int(body.get("ttl_seconds", DEFAULT_EMBED_JWT_TTL_SECONDS))
            rls = body.get("row_level_security") or {}
            if not isinstance(rls, dict):
                return web.json_response({"error": "row_level_security must be a JSON object"}, status=400)

            token, claims = self.jwt_engine.mint(
                tenant_id=tenant_id,
                dashboard_id=dashboard_id,
                row_level_security=rls,
                ttl_seconds=ttl_seconds,
            )
            self.otel.emit(
                "r37.jwt.mint",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={
                    "tenant_id": tenant_id,
                    "dashboard_id": dashboard_id,
                    "jti": claims.jti,
                    "kid": claims.kid,
                    "alg": claims.alg,
                    "ttl_seconds": claims.ttl_seconds,
                },
            )
            return web.json_response(
                {
                    "embed_token": token,
                    "metadata": claims.to_metadata_dict(),
                },
                status=201,
            )
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except (JWTValidationError, ValueError, json.JSONDecodeError) as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_verify_embed_token(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:token:verify",
                resource=f"tenant:{tenant_id}:embed-token",
                zed_token=zed_token,
            )
            body = await request.json()
            if not isinstance(body, dict) or not isinstance(body.get("embed_token"), str):
                return web.json_response({"error": "Missing embed_token string"}, status=400)

            claims = self.jwt_engine.verify(
                body["embed_token"],
                expected_tenant_id=tenant_id,
                expected_dashboard_id=body.get("dashboard_id"),
            )
            self.otel.emit(
                "r37.jwt.verify",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={"tenant_id": tenant_id, "jti": claims.jti, "kid": claims.kid},
            )
            return web.json_response({"valid": True, "claims": claims.to_metadata_dict()})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except JWTValidationError as exc:
            return web.json_response({"valid": False, "error": str(exc), "correlation_id": correlation_id}, status=401)
        except (ValueError, json.JSONDecodeError) as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_revoke_embed_token(self, request: web.Request) -> web.Response:
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:token:revoke",
                resource=f"tenant:{tenant_id}:embed-token",
                zed_token=zed_token,
            )
            body = await request.json()
            if not isinstance(body, dict) or not isinstance(body.get("jti"), str) or not body["jti"].strip():
                return web.json_response({"error": "Missing valid jti string"}, status=400)
            exp_val = body.get("exp")
            self.jwt_engine.revoke(body["jti"].strip(), exp=int(exp_val) if exp_val is not None else None)
            self.otel.emit(
                "r37.jwt.revoke",
                trace_id=correlation_id,
                attributes={"tenant_id": tenant_id, "jti": body["jti"].strip(), "token_revoked": True},
            )
            return web.json_response({"revoked": True, "jti": body["jti"].strip()})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except (ValueError, json.JSONDecodeError) as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_widget_snapshot(self, request: web.Request) -> web.Response:
        start = time.perf_counter()
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            dashboard_id = _validate_identifier(
                request.query.get("dashboard_id", "exec-overview"),
                "dashboard_id",
            )
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:widget:read",
                resource=f"tenant:{tenant_id}:dashboard:{dashboard_id}",
                zed_token=zed_token,
            )

            upstream_url = request.query.get("upstream_url") or self.upstream_client.base_url
            require_fresh = request.query.get("require_fresh", "false").lower() == "true"

            if upstream_url:
                try:
                    raw = await self.upstream_client.fetch_widget_snapshot(
                        upstream_url=upstream_url,
                        tenant_id=tenant_id,
                        dashboard_id=dashboard_id,
                        correlation_id=correlation_id,
                    )
                    snapshot = self.aggregator.store_upstream_snapshot(tenant_id, dashboard_id, raw)
                    self.otel.emit(
                        "r37.widget.snapshot",
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                        trace_id=correlation_id,
                        attributes={
                            "tenant_id": tenant_id,
                            "dashboard_id": dashboard_id,
                            "degraded_fallback_used": False,
                        },
                    )
                    return web.json_response({"widget_snapshot": snapshot.to_dict()})
                except SSRFValidationError as exc:
                    return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)
                except UpstreamProviderUnavailableError as exc:
                    if self.feature_flags.enable_executive_widget_fallback and not require_fresh:
                        fallback_snapshot = self.aggregator.get_cached_fallback(tenant_id, dashboard_id)
                        envelope = ProviderErrorEnvelope(
                            code="OWN15_PROVIDER_UNAVAILABLE",
                            retryable=exc.retryable,
                            degraded_fallback_used=True,
                            correlation_id=correlation_id,
                            details=str(exc),
                        )
                        self.otel.emit(
                            "r37.widget.snapshot.fallback",
                            status="DEGRADED",
                            duration_ms=(time.perf_counter() - start) * 1000.0,
                            trace_id=correlation_id,
                            attributes={
                                "tenant_id": tenant_id,
                                "dashboard_id": dashboard_id,
                                "degraded_fallback_used": True,
                            },
                        )
                        return web.json_response(
                            {
                                "widget_snapshot": fallback_snapshot.to_dict(),
                                "error": envelope.to_dict(),
                            },
                            status=200,
                        )
                    envelope = ProviderErrorEnvelope(
                        code="OWN15_PROVIDER_UNAVAILABLE",
                        retryable=exc.retryable,
                        degraded_fallback_used=False,
                        correlation_id=correlation_id,
                        details=str(exc),
                    )
                    return web.json_response(envelope.to_dict(), status=503)

            snapshot = self.aggregator.compute_snapshot(tenant_id, dashboard_id)
            self.otel.emit(
                "r37.widget.snapshot",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                trace_id=correlation_id,
                attributes={
                    "tenant_id": tenant_id,
                    "dashboard_id": dashboard_id,
                    "degraded_fallback_used": False,
                },
            )
            return web.json_response({"widget_snapshot": snapshot.to_dict()})
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

    async def handle_sse_events(self, request: web.Request) -> web.StreamResponse:
        correlation_id = request.headers.get("X-Correlation-ID", "").strip() or str(uuid.uuid4())
        try:
            tenant_id, principal_id, role, zed_token, correlation_id = self._extract_request_context(request)
            schedule_id = request.match_info["schedule_id"]
            self.rbac.authorize(
                tenant_id=tenant_id,
                principal_id=principal_id,
                role=role,
                permission="bi:schedule:read",
                resource=f"tenant:{tenant_id}:schedule:{schedule_id}",
                zed_token=zed_token,
            )
        except RBACError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc), "correlation_id": correlation_id}, status=400)

        if not self.feature_flags.enable_sse_progress_stream:
            return web.json_response({"error": "SSE progress streaming is disabled"}, status=503)

        record = self.store.get_by_id(tenant_id, schedule_id)
        if record is None:
            return web.json_response({"error": "Schedule not found", "correlation_id": correlation_id}, status=404)

        payload = json.loads(record.payload_json)
        dashboard_id = str(payload.get("dashboard_id", "exec-overview"))

        response = web.StreamResponse(
            status=200,
            reason="OK",
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
            },
        )
        await response.prepare(request)

        snapshot = self.aggregator.compute_snapshot(tenant_id, dashboard_id)
        stages = ("scheduled", "rendering", "completed")
        for stage in stages:
            event = self.build_cloudevent(
                schedule_id=record.id,
                tenant_id=tenant_id,
                dashboard_id=dashboard_id,
                status=stage,
                audit_checksum=record.audit_checksum,
                correlation_id=correlation_id,
                widget_snapshot=snapshot if stage == "completed" else None,
            )
            frame = (
                f"id: {event.id}\n"
                f"event: {CLOUDEVENT_TYPE}\n"
                f"data: {_canonical_json(event.to_dict())}\n\n"
            )
            await response.write(frame.encode("utf-8"))

        await response.write_eof()
        self.otel.emit(
            "r37.schedule.sse",
            trace_id=correlation_id,
            attributes={"tenant_id": tenant_id, "schedule_id": schedule_id, "stages": len(stages)},
        )
        return response

    async def handle_health(self, request: web.Request) -> web.Response:
        return web.json_response(
            {
                "status": "ok",
                "owner": OWNER_ID,
                "domain": DOMAIN_ID,
                "contract": CONTRACT_ID,
                "circuit_breaker_state": self.upstream_client.circuit_breaker.state.value,
                "active_kids": self.jwt_engine.key_ring.list_active_kids(),
                "revoked_jti_count": self.jwt_engine.revocation_list.count(),
                "otel_buffered_spans": len(self.otel),
                "feature_flags": self.feature_flags.to_dict(),
            }
        )


# Typed aiohttp Application key (NEVER use string keys!)
ADAPTER_APP_KEY: web.AppKey[R37EmbeddedAnalyticsAdapter] = web.AppKey(
    "r37_embedded_analytics_adapter",
    R37EmbeddedAnalyticsAdapter,
)


def register_routes(app: web.Application, adapter: R37EmbeddedAnalyticsAdapter) -> None:
    """Register R13-F23 REST, JWT, widget snapshot, SSE, and health routes."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(BASE_ENDPOINT, adapter.handle_create_schedule)
    app.router.add_get(BASE_ENDPOINT, adapter.handle_list_schedules)
    app.router.add_get(f"{BASE_ENDPOINT}/health", adapter.handle_health)
    app.router.add_get(f"{BASE_ENDPOINT}/widgets/snapshot", adapter.handle_widget_snapshot)
    app.router.add_post(f"{BASE_ENDPOINT}/embed-token", adapter.handle_mint_embed_token)
    app.router.add_post(f"{BASE_ENDPOINT}/embed-token/verify", adapter.handle_verify_embed_token)
    app.router.add_post(f"{BASE_ENDPOINT}/embed-token/revoke", adapter.handle_revoke_embed_token)
    app.router.add_get(f"{BASE_ENDPOINT}/{{schedule_id}}", adapter.handle_get_schedule)
    app.router.add_delete(f"{BASE_ENDPOINT}/{{schedule_id}}", adapter.handle_delete_schedule)
    app.router.add_get(f"{BASE_ENDPOINT}/{{schedule_id}}/events", adapter.handle_sse_events)


async def _on_cleanup(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        await adapter.close()


def create_app(adapter: R37EmbeddedAnalyticsAdapter | None = None) -> web.Application:
    """Create a standalone aiohttp web.Application wired with R13-F23 routes."""
    app = web.Application()
    resolved_adapter = adapter or R37EmbeddedAnalyticsAdapter()
    register_routes(app, resolved_adapter)
    app.on_cleanup.append(_on_cleanup)
    return app
