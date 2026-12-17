"""R13-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode Thin Adapter (OWN-19).

Implements:
- Zero-Knowledge E2EE Vault Envelope Validator (client-side E2EE enforcement,
  rejecting plaintext/key material, verifying AAD binding & envelope integrity).
- Zanzibar Relationship Graph Evaluator (transitive tuples, userset rewrites,
  parent folder inheritance, cycle-safe BFS, 60s ZedToken-keyed LRU cache <6ms P99).
- SQLite audit ledger (`supervideodownloader_security_audit_ledger_f18`) with
  strict tenant isolation, idempotency deduplication (201/200/409), and cross-tenant
  IDOR protection (404).
- SSRF protection on upstream R08 KMS/vault URLs, circuit breaker (5 fails / 30s),
  3 jittered retries on 429/5xx, deterministic local cached-ReBAC read fallback
  (<500ms), and fail-closed writes (`OWN19_PROVIDER_UNAVAILABLE`).
- Non-blocking 1000-event OTel ring buffer with zero ciphertext/key leakage and
  static feature flags.
- aiohttp REST + SSE CloudEvent streaming (`com.aether.r13.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import ipaddress
import json
import random
import re
import sqlite3
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

# ---------------------------------------------------------------------------
# Feature & Contract Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F18"
OWNER_ID = "R08"
CONTRACT_ID = "OWN-19"
GRPC_CONTRACT = "contracts.auth.rebac.grpc.v1"
CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
ENDPOINT_BASE_PATH = "/api/v2/supervideodownloader/r08-zero-knowledge-e2ee-sensitive-vault-mode"
AUDIT_LEDGER_TABLE = "supervideodownloader_security_audit_ledger_f18"
PROVIDER_UNAVAILABLE_CODE = "OWN19_PROVIDER_UNAVAILABLE"

ALLOWED_WRAP_ALGORITHMS: frozenset[str] = frozenset(
    {
        "X25519-XChaCha20-Poly1305",
        "AES-256-GCM-HKDF",
    }
)

NONCE_LENGTH_BY_ALGORITHM: Mapping[str, int] = {
    "X25519-XChaCha20-Poly1305": 24,
    "AES-256-GCM-HKDF": 12,
}

AUTH_TAG_LENGTH_BYTES = 16
MIN_CIPHERTEXT_LENGTH_BYTES = 16
MAX_CIPHERTEXT_LENGTH_BYTES = 16 * 1024 * 1024  # 16 MiB

REBAC_CACHE_TTL_SECONDS = 60.0
REBAC_CACHE_MAX_ENTRIES = 4096
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
MAX_RETRY_ATTEMPTS = 3
OTEL_RING_BUFFER_CAPACITY = 1000

ENVELOPE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "ciphertext_b64",
        "nonce_b64",
        "aad_sha256",
        "key_id",
        "wrap_algorithm",
        "tag_b64",
    }
)

FORBIDDEN_PLAINTEXT_FIELDS: frozenset[str] = frozenset(
    {
        "plaintext",
        "plain_text",
        "cleartext",
        "clear_text",
        "unencrypted",
        "raw_payload",
        "secret",
        "raw_secret",
        "secret_value",
        "secret_key",
        "password",
        "passphrase",
        "private_key",
        "decryption_key",
        "encryption_key",
        "master_key",
        "symmetric_key",
        "raw_key",
        "key_material",
        "dek",
        "kek",
        "mnemonic",
        "seed_phrase",
        "pem",
    }
)

SENSITIVE_OTEL_KEY_FRAGMENTS: tuple[str, ...] = (
    "ciphertext",
    "nonce",
    "tag_b64",
    "secret",
    "password",
    "passphrase",
    "plaintext",
    "cleartext",
    "private_key",
    "decryption_key",
    "encryption_key",
    "key_material",
    "raw_key",
    "dek",
    "kek",
    "pem",
)

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{4,128}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_OBJECT_OR_SUBJECT_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}:[A-Za-z0-9._:/-]{1,128}$")
_RELATION_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|SYMMETRIC)\s+"),
    re.compile(r"\bssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/=]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)

DEFAULT_RELATION_REWRITES: Mapping[str, tuple[str, ...]] = {
    "read": ("read", "viewer", "editor", "owner", "admin"),
    "viewer": ("viewer", "editor", "owner", "admin"),
    "write": ("write", "editor", "owner", "admin"),
    "editor": ("editor", "owner", "admin"),
    "owner": ("owner", "admin"),
    "admin": ("admin",),
    "member": ("member", "admin"),
}

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VaultAdapterError(Exception):
    """Base exception for R08 zero-knowledge vault adapter errors."""


class ZeroKnowledgeViolationError(VaultAdapterError):
    """Raised when a request violates strict client-side E2EE zero-knowledge rules."""


class SSRFValidationError(VaultAdapterError):
    """Raised when an upstream R08 KMS/vault URL fails SSRF validation."""


class TenantIsolationError(VaultAdapterError):
    """Raised when tenant header or tenant scope validation fails."""


class IdempotencyConflictError(VaultAdapterError):
    """Raised when an Idempotency-Key is reused with a different payload."""


class RebacPermissionDeniedError(VaultAdapterError):
    """Raised when a Zanzibar ReBAC check denies the requested operation."""


class UpstreamProviderError(VaultAdapterError):
    """Raised when the upstream R08 KMS/vault or ReBAC provider fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 503,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


# ---------------------------------------------------------------------------
# Data Models (Frozen Dataclasses with slots=True)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class R08VaultFeatureFlags:
    """Static feature flags for R13-F18 R08 Zero-Knowledge E2EE Sensitive Vault Mode."""

    strict_zero_knowledge_mode: bool = True
    rebac_lru_cache_enabled: bool = True
    local_rebac_read_fallback_enabled: bool = True
    fail_closed_writes: bool = True
    sse_streaming_enabled: bool = True
    otel_tracing_enabled: bool = True

    def to_dict(self) -> dict[str, bool]:
        return {
            "strict_zero_knowledge_mode": self.strict_zero_knowledge_mode,
            "rebac_lru_cache_enabled": self.rebac_lru_cache_enabled,
            "local_rebac_read_fallback_enabled": self.local_rebac_read_fallback_enabled,
            "fail_closed_writes": self.fail_closed_writes,
            "sse_streaming_enabled": self.sse_streaming_enabled,
            "otel_tracing_enabled": self.otel_tracing_enabled,
        }


@dataclass(frozen=True, slots=True)
class R08VaultConfig:
    """Configuration for the R08 Zero-Knowledge E2EE Sensitive Vault Mode adapter."""

    db_path: str | Path = ":memory:"
    upstream_url: str | None = None
    feature_flags: R08VaultFeatureFlags = field(default_factory=R08VaultFeatureFlags)
    rebac_cache_ttl_seconds: float = REBAC_CACHE_TTL_SECONDS
    rebac_cache_max_entries: int = REBAC_CACHE_MAX_ENTRIES
    circuit_failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD
    circuit_recovery_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS
    max_retries: int = MAX_RETRY_ATTEMPTS
    base_retry_delay_seconds: float = 0.02
    max_retry_delay_seconds: float = 0.08
    request_timeout_seconds: float = 0.20


@dataclass(frozen=True, slots=True)
class EncryptedVaultEnvelope:
    """Validated opaque client-encrypted E2EE vault envelope (never contains plaintext)."""

    ciphertext_b64: str
    nonce_b64: str
    aad_sha256: str
    key_id: str
    wrap_algorithm: str
    tag_b64: str
    envelope_integrity_sha256: str

    def to_storage_dict(self) -> dict[str, str]:
        return {
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "aad_sha256": self.aad_sha256,
            "key_id": self.key_id,
            "wrap_algorithm": self.wrap_algorithm,
            "tag_b64": self.tag_b64,
            "envelope_integrity_sha256": self.envelope_integrity_sha256,
        }


@dataclass(frozen=True, slots=True)
class RelationTuple:
    """Zanzibar relationship tuple: `object_type:object_id#relation@subject_type:subject_id[#subject_relation]`."""

    tenant_id: str
    object_type: str
    object_id: str
    relation: str
    subject_type: str
    subject_id: str
    subject_relation: str | None = None

    @property
    def object_ref(self) -> str:
        return f"{self.object_type}:{self.object_id}"

    @property
    def subject_ref(self) -> str:
        if self.subject_relation:
            return f"{self.subject_type}:{self.subject_id}#{self.subject_relation}"
        return f"{self.subject_type}:{self.subject_id}"

    def to_canonical_string(self) -> str:
        return f"{self.object_ref}#{self.relation}@{self.subject_ref}"


@dataclass(frozen=True, slots=True)
class RebacDecision:
    """Result of a Zanzibar ReBAC decision evaluation."""

    allowed: bool
    tenant_id: str
    object_ref: str
    relation: str
    subject_ref: str
    zed_token: str
    cache_hit: bool
    decision_latency_ms: float
    degraded_fallback_used: bool = False
    resolution_path: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": "ALLOW" if self.allowed else "DENY",
            "tenant_id": self.tenant_id,
            "object_ref": self.object_ref,
            "relation": self.relation,
            "subject_ref": self.subject_ref,
            "zed_token": self.zed_token,
            "cache_hit": self.cache_hit,
            "decision_latency_ms": round(self.decision_latency_ms, 4),
            "degraded_fallback_used": self.degraded_fallback_used,
            "resolution_path": list(self.resolution_path),
        }


@dataclass(frozen=True, slots=True)
class AuditLedgerRecord:
    """Row representation for SQLite table `supervideodownloader_security_audit_ledger_f18`."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Standardized [SES-2] error envelope for OWN-19 provider and adapter errors."""

    code: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "retryable": self.retryable,
            "degraded_fallback_used": self.degraded_fallback_used,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class OtelSpan:
    """Immutable OpenTelemetry span stored in the non-blocking ring buffer."""

    trace_id: str
    span_id: str
    name: str
    status: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    attributes: Mapping[str, str | int | float | bool]


# ---------------------------------------------------------------------------
# SSRF Protection ([SES-1])
# ---------------------------------------------------------------------------


def _is_non_public_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        return (
            mapped.is_private
            or mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_reserved
            or mapped.is_unspecified
        )
    return False


def validate_upstream_url(url: str) -> str:
    """Validate an upstream R08 KMS/vault URL against SSRF rules.

    Enforces HTTPS, rejects embedded credentials, blocks localhost/internal/metadata
    domains, and blocks private, loopback, link-local, multicast, reserved, and
    unspecified IPv4/IPv6 addresses (including IPv4-mapped IPv6 literals).
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Upstream R08 URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlsplit(cleaned)

    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Upstream R08 URL must use https scheme; got '{parsed.scheme or 'missing'}'."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Upstream R08 URL must not contain embedded credentials.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Upstream R08 URL is missing a valid hostname.")

    if hostname in _BLOCKED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
    ):
        raise SSRFValidationError(f"Upstream R08 hostname '{hostname}' is blocked by SSRF policy.")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None and _is_non_public_ip(ip_obj):
        raise SSRFValidationError(f"Upstream R08 IP address '{hostname}' is blocked by SSRF policy.")

    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise SSRFValidationError("Upstream R08 URL port is out of valid range.")

    return cleaned


# ---------------------------------------------------------------------------
# Zero-Knowledge E2EE Vault Envelope Validator
# ---------------------------------------------------------------------------


def compute_aad_binding_sha256(
    tenant_id: str,
    object_id: str,
    key_id: str,
    wrap_algorithm: str,
) -> str:
    """Compute canonical SHA-256 AAD binding digest without any plaintext or key bytes."""
    canonical = f"{tenant_id}|{object_id}|{key_id}|{wrap_algorithm}".encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _decode_strict_base64(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ZeroKnowledgeViolationError(f"Envelope field '{field_name}' must be a non-empty base64 string.")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ZeroKnowledgeViolationError(
            f"Envelope field '{field_name}' is not valid strict base64."
        ) from exc


class ZeroKnowledgeEnvelopeValidator:
    """Validates opaque client-encrypted E2EE vault envelopes without ever touching plaintext or keys."""

    def scan_for_plaintext_or_key_material(self, payload: Any, path: str = "$") -> None:
        """Recursively reject any forbidden plaintext or raw key material in a payload."""
        if isinstance(payload, Mapping):
            for raw_key, value in payload.items():
                key_str = str(raw_key)
                normalized = key_str.strip().lower()
                if normalized in FORBIDDEN_PLAINTEXT_FIELDS:
                    raise ZeroKnowledgeViolationError(
                        f"Forbidden plaintext or key material field '{key_str}' detected at {path}."
                    )
                self.scan_for_plaintext_or_key_material(value, f"{path}.{key_str}")
        elif isinstance(payload, (list, tuple)):
            for idx, item in enumerate(payload):
                self.scan_for_plaintext_or_key_material(item, f"{path}[{idx}]")
        elif isinstance(payload, str):
            for pattern in _SECRET_VALUE_PATTERNS:
                if pattern.search(payload):
                    raise ZeroKnowledgeViolationError(
                        f"Raw key or secret material pattern detected in value at {path}."
                    )

    def validate_envelope(
        self,
        raw_envelope: Mapping[str, Any],
        *,
        tenant_id: str,
        object_id: str,
    ) -> EncryptedVaultEnvelope:
        """Validate envelope structure, cryptographic framing, and AAD binding."""
        if not isinstance(raw_envelope, Mapping):
            raise ZeroKnowledgeViolationError("Envelope must be a JSON object.")

        self.scan_for_plaintext_or_key_material(raw_envelope, path="$.envelope")

        keys = set(raw_envelope.keys())
        missing = ENVELOPE_ALLOWED_FIELDS - keys
        if missing:
            raise ZeroKnowledgeViolationError(
                f"Envelope is missing required fields: {', '.join(sorted(missing))}."
            )
        extra = keys - ENVELOPE_ALLOWED_FIELDS
        if extra:
            raise ZeroKnowledgeViolationError(
                f"Envelope contains unexpected fields rejected by zero-knowledge policy: {', '.join(sorted(extra))}."
            )

        wrap_algorithm = raw_envelope["wrap_algorithm"]
        if not isinstance(wrap_algorithm, str) or wrap_algorithm not in ALLOWED_WRAP_ALGORITHMS:
            raise ZeroKnowledgeViolationError(
                f"Unsupported wrap_algorithm '{wrap_algorithm}'. Allowed: {sorted(ALLOWED_WRAP_ALGORITHMS)}."
            )

        key_id = raw_envelope["key_id"]
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
            raise ZeroKnowledgeViolationError(
                "Envelope 'key_id' must be an opaque client key identifier (4-128 safe characters)."
            )

        ciphertext_b64 = raw_envelope["ciphertext_b64"]
        ciphertext_bytes = _decode_strict_base64(ciphertext_b64, "ciphertext_b64")
        if not (MIN_CIPHERTEXT_LENGTH_BYTES <= len(ciphertext_bytes) <= MAX_CIPHERTEXT_LENGTH_BYTES):
            raise ZeroKnowledgeViolationError(
                f"Decoded ciphertext length must be between {MIN_CIPHERTEXT_LENGTH_BYTES} "
                f"and {MAX_CIPHERTEXT_LENGTH_BYTES} bytes."
            )

        nonce_b64 = raw_envelope["nonce_b64"]
        nonce_bytes = _decode_strict_base64(nonce_b64, "nonce_b64")
        expected_nonce_len = NONCE_LENGTH_BY_ALGORITHM[wrap_algorithm]
        if len(nonce_bytes) != expected_nonce_len:
            raise ZeroKnowledgeViolationError(
                f"Decoded nonce length for {wrap_algorithm} must be {expected_nonce_len} bytes; "
                f"got {len(nonce_bytes)}."
            )

        tag_b64 = raw_envelope["tag_b64"]
        tag_bytes = _decode_strict_base64(tag_b64, "tag_b64")
        if len(tag_bytes) != AUTH_TAG_LENGTH_BYTES:
            raise ZeroKnowledgeViolationError(
                f"Decoded authentication tag length must be {AUTH_TAG_LENGTH_BYTES} bytes; "
                f"got {len(tag_bytes)}."
            )

        raw_aad = raw_envelope["aad_sha256"]
        if not isinstance(raw_aad, str):
            raise ZeroKnowledgeViolationError("Envelope 'aad_sha256' must be a 64-character hex string.")
        normalized_aad = parseChecksum(raw_aad)
        if not _SHA256_HEX_RE.match(normalized_aad):
            raise ZeroKnowledgeViolationError("Envelope 'aad_sha256' must be a valid SHA-256 hex digest.")

        expected_aad = compute_aad_binding_sha256(tenant_id, object_id, key_id, wrap_algorithm)
        if matchChecksum({"sha256": expected_aad}, normalized_aad) is None:
            raise ZeroKnowledgeViolationError(
                "Envelope AAD binding verification failed: aad_sha256 does not match canonical context."
            )

        integrity_material = "|".join(
            (
                wrap_algorithm,
                key_id,
                nonce_b64,
                ciphertext_b64,
                tag_b64,
                normalized_aad,
            )
        ).encode("utf-8")
        envelope_integrity_sha256 = hashlib.sha256(integrity_material).hexdigest()

        return EncryptedVaultEnvelope(
            ciphertext_b64=ciphertext_b64,
            nonce_b64=nonce_b64,
            aad_sha256=normalized_aad,
            key_id=key_id,
            wrap_algorithm=wrap_algorithm,
            tag_b64=tag_b64,
            envelope_integrity_sha256=envelope_integrity_sha256,
        )


# ---------------------------------------------------------------------------
# Zanzibar Relationship Graph Evaluator & 60s ZedToken-Keyed LRU Cache
# ---------------------------------------------------------------------------


def parse_relation_tuple(tenant_id: str, tuple_str: str) -> RelationTuple:
    """Parse canonical Zanzibar tuple `object_type:object_id#relation@subject_type:subject_id[#subject_rel]`."""
    if not isinstance(tuple_str, str) or "#" not in tuple_str or "@" not in tuple_str:
        raise VaultAdapterError(f"Invalid Zanzibar relation tuple format: '{tuple_str}'.")

    obj_part, rest = tuple_str.split("#", 1)
    if "@" not in rest:
        raise VaultAdapterError(f"Invalid Zanzibar relation tuple format: '{tuple_str}'.")
    relation, subject_part = rest.split("@", 1)

    if not _OBJECT_OR_SUBJECT_RE.match(obj_part):
        raise VaultAdapterError(f"Invalid Zanzibar object reference: '{obj_part}'.")
    if not _RELATION_RE.match(relation):
        raise VaultAdapterError(f"Invalid Zanzibar relation name: '{relation}'.")

    subject_relation: str | None = None
    if "#" in subject_part:
        subject_obj, subject_relation = subject_part.split("#", 1)
        if not _RELATION_RE.match(subject_relation):
            raise VaultAdapterError(f"Invalid Zanzibar subject relation: '{subject_relation}'.")
    else:
        subject_obj = subject_part

    if not _OBJECT_OR_SUBJECT_RE.match(subject_obj):
        raise VaultAdapterError(f"Invalid Zanzibar subject reference: '{subject_obj}'.")

    obj_type, obj_id = obj_part.split(":", 1)
    subj_type, subj_id = subject_obj.split(":", 1)

    return RelationTuple(
        tenant_id=tenant_id,
        object_type=obj_type,
        object_id=obj_id,
        relation=relation,
        subject_type=subj_type,
        subject_id=subj_id,
        subject_relation=subject_relation,
    )


class ZanzibarRebacEvaluator:
    """Cycle-safe Zanzibar relationship graph evaluator with 60s ZedToken-keyed LRU cache."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = REBAC_CACHE_TTL_SECONDS,
        cache_max_entries: int = REBAC_CACHE_MAX_ENTRIES,
        relation_rewrites: Mapping[str, tuple[str, ...]] = DEFAULT_RELATION_REWRITES,
        parent_relations: tuple[str, ...] = ("parent",),
        cache_enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        max_traversal_steps: int = 512,
    ) -> None:
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache_max_entries = cache_max_entries
        self._relation_rewrites = dict(relation_rewrites)
        self._parent_relations = parent_relations
        self._cache_enabled = cache_enabled
        self._clock = clock
        self._max_traversal_steps = max_traversal_steps

        # tenant_id -> (object_ref, relation) -> set[RelationTuple]
        self._tuples: dict[str, dict[tuple[str, str], set[RelationTuple]]] = {}
        self._tenant_revisions: dict[str, int] = {}
        # (tenant_id, zed_token, object_ref, relation, subject_ref) -> (expires_at, allowed, path)
        self._cache: OrderedDict[
            tuple[str, str, str, str, str],
            tuple[float, bool, tuple[str, ...]],
        ] = OrderedDict()

    def current_zed_token(self, tenant_id: str) -> str:
        rev = self._tenant_revisions.get(tenant_id, 0)
        digest = hashlib.sha256(f"{tenant_id}:{rev}".encode("utf-8")).hexdigest()[:12]
        return f"zt-{rev:010d}-{digest}"

    def add_tuple(self, relation_tuple: RelationTuple) -> str:
        tenant_bucket = self._tuples.setdefault(relation_tuple.tenant_id, {})
        key = (relation_tuple.object_ref, relation_tuple.relation)
        tenant_bucket.setdefault(key, set()).add(relation_tuple)
        self._tenant_revisions[relation_tuple.tenant_id] = (
            self._tenant_revisions.get(relation_tuple.tenant_id, 0) + 1
        )
        return self.current_zed_token(relation_tuple.tenant_id)

    def remove_tuple(self, relation_tuple: RelationTuple) -> str:
        tenant_bucket = self._tuples.get(relation_tuple.tenant_id)
        if tenant_bucket is not None:
            key = (relation_tuple.object_ref, relation_tuple.relation)
            entries = tenant_bucket.get(key)
            if entries is not None:
                entries.discard(relation_tuple)
                if not entries:
                    del tenant_bucket[key]
        self._tenant_revisions[relation_tuple.tenant_id] = (
            self._tenant_revisions.get(relation_tuple.tenant_id, 0) + 1
        )
        return self.current_zed_token(relation_tuple.tenant_id)

    def cache_size(self) -> int:
        return len(self._cache)

    def check(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        zed_token: str | None = None,
        degraded_fallback_used: bool = False,
    ) -> RebacDecision:
        start_ns = time.perf_counter_ns()
        effective_token = zed_token or self.current_zed_token(tenant_id)
        cache_key = (tenant_id, effective_token, object_ref, relation, subject_ref)
        now = self._clock()

        if self._cache_enabled:
            cached = self._cache.get(cache_key)
            if cached is not None:
                expires_at, allowed, path = cached
                if now <= expires_at:
                    self._cache.move_to_end(cache_key)
                    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    return RebacDecision(
                        allowed=allowed,
                        tenant_id=tenant_id,
                        object_ref=object_ref,
                        relation=relation,
                        subject_ref=subject_ref,
                        zed_token=effective_token,
                        cache_hit=True,
                        decision_latency_ms=elapsed_ms,
                        degraded_fallback_used=degraded_fallback_used,
                        resolution_path=path,
                    )
                del self._cache[cache_key]

        allowed, path = self._evaluate_bfs(
            tenant_id=tenant_id,
            object_ref=object_ref,
            relation=relation,
            subject_ref=subject_ref,
        )

        if self._cache_enabled:
            self._cache[cache_key] = (now + self._cache_ttl_seconds, allowed, path)
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._cache_max_entries:
                self._cache.popitem(last=False)

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return RebacDecision(
            allowed=allowed,
            tenant_id=tenant_id,
            object_ref=object_ref,
            relation=relation,
            subject_ref=subject_ref,
            zed_token=effective_token,
            cache_hit=False,
            decision_latency_ms=elapsed_ms,
            degraded_fallback_used=degraded_fallback_used,
            resolution_path=path,
        )

    def _evaluate_bfs(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
    ) -> tuple[bool, tuple[str, ...]]:
        tenant_bucket = self._tuples.get(tenant_id)
        if not tenant_bucket:
            return False, ()

        queue: deque[tuple[str, str, tuple[str, ...]]] = deque(
            [(object_ref, relation, (f"{object_ref}#{relation}",))]
        )
        visited: set[tuple[str, str]] = {(object_ref, relation)}
        steps = 0

        while queue and steps < self._max_traversal_steps:
            steps += 1
            curr_obj, curr_rel, path = queue.popleft()
            expanded_relations = self._relation_rewrites.get(curr_rel, (curr_rel,))

            for candidate_rel in expanded_relations:
                for rel_tuple in tenant_bucket.get((curr_obj, candidate_rel), ()):
                    if rel_tuple.subject_relation is None:
                        if rel_tuple.subject_ref == subject_ref:
                            return True, (*path, rel_tuple.to_canonical_string())
                    else:
                        next_obj = f"{rel_tuple.subject_type}:{rel_tuple.subject_id}"
                        next_rel = rel_tuple.subject_relation
                        state = (next_obj, next_rel)
                        if state not in visited:
                            visited.add(state)
                            queue.append((next_obj, next_rel, (*path, rel_tuple.to_canonical_string())))

            for parent_rel in self._parent_relations:
                for parent_tuple in tenant_bucket.get((curr_obj, parent_rel), ()):
                    if parent_tuple.subject_relation is not None:
                        continue
                    parent_obj = f"{parent_tuple.subject_type}:{parent_tuple.subject_id}"
                    state = (parent_obj, curr_rel)
                    if state not in visited:
                        visited.add(state)
                        queue.append((parent_obj, curr_rel, (*path, parent_tuple.to_canonical_string())))

        return False, ()


# ---------------------------------------------------------------------------
# SQLite Audit Ledger (`supervideodownloader_security_audit_ledger_f18`)
# ---------------------------------------------------------------------------


def compute_audit_checksum(
    *,
    record_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    """Compute deterministic SHA-256 audit checksum for a ledger entry."""
    canonical = f"{record_id}|{tenant_id}|{idempotency_key}|{status}|{payload_json}".encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class SqliteSecurityAuditLedger:
    """SQLite persistence for `supervideodownloader_security_audit_ledger_f18`."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self.initialize()

    def initialize(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {AUDIT_LEDGER_TABLE} (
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
            CREATE INDEX IF NOT EXISTS idx_{AUDIT_LEDGER_TABLE}_tenant_id
            ON {AUDIT_LEDGER_TABLE} (tenant_id, id)
            """
        )
        self._conn.commit()

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> AuditLedgerRecord | None:
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {AUDIT_LEDGER_TABLE}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, record_id: str) -> AuditLedgerRecord | None:
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {AUDIT_LEDGER_TABLE}
            WHERE tenant_id = ? AND id = ?
            """,
            (tenant_id, record_id),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def insert_record(self, record: AuditLedgerRecord) -> None:
        self._conn.execute(
            f"""
            INSERT INTO {AUDIT_LEDGER_TABLE} (
                id, tenant_id, idempotency_key, status, payload_json,
                audit_checksum, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.tenant_id,
                record.idempotency_key,
                record.status,
                record.payload_json,
                record.audit_checksum,
                record.created_at,
                record.updated_at,
            ),
        )
        self._conn.commit()

    def list_recent(self, tenant_id: str, limit: int = 20) -> list[AuditLedgerRecord]:
        cursor = self._conn.execute(
            f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {AUDIT_LEDGER_TABLE}
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (tenant_id, max(1, min(limit, 100))),
        )
        return [self._row_to_record(row) for row in cursor.fetchall()]

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditLedgerRecord:
        return AuditLedgerRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )


# ---------------------------------------------------------------------------
# Circuit Breaker ([SES-2])
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Three-state circuit breaker (5 consecutive failures / 30s recovery window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._failure_count = 0
        self._opened_at: float | None = None
        self._state = "CLOSED"

    @property
    def state(self) -> str:
        if self._state == "OPEN" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._recovery_timeout_seconds:
                return "HALF_OPEN"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        if current == "OPEN":
            return False
        if current == "HALF_OPEN":
            self._state = "HALF_OPEN"
        return True

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None
        self._state = "CLOSED"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "HALF_OPEN" or self._failure_count >= self._failure_threshold:
            self._state = "OPEN"
            self._opened_at = self._clock()


# ---------------------------------------------------------------------------
# Non-Blocking OTel Ring Buffer Emitter ([SES-3], Zero Ciphertext/Key Leakage)
# ---------------------------------------------------------------------------


class OtelRingBufferEmitter:
    """Non-blocking 1000-event OTel span ring buffer with strict ciphertext/key redaction."""

    def __init__(
        self,
        *,
        capacity: int = OTEL_RING_BUFFER_CAPACITY,
        enabled: bool = True,
    ) -> None:
        self._buffer: deque[OtelSpan] = deque(maxlen=capacity)
        self._capacity = capacity
        self._enabled = enabled

    @property
    def capacity(self) -> int:
        return self._capacity

    def __len__(self) -> int:
        return len(self._buffer)

    def emit(
        self,
        *,
        name: str,
        status: str,
        start_time_ns: int,
        end_time_ns: int,
        attributes: Mapping[str, Any] | None = None,
    ) -> OtelSpan | None:
        if not self._enabled:
            return None

        sanitized = self._sanitize_attributes(attributes or {})
        span = OtelSpan(
            trace_id=uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            status=status,
            start_time_ns=start_time_ns,
            end_time_ns=end_time_ns,
            duration_ms=max(0.0, (end_time_ns - start_time_ns) / 1_000_000.0),
            attributes=sanitized,
        )
        self._buffer.append(span)
        return span

    def snapshot(self) -> tuple[OtelSpan, ...]:
        return tuple(self._buffer)

    @staticmethod
    def _sanitize_attributes(
        attributes: Mapping[str, Any],
    ) -> dict[str, str | int | float | bool]:
        safe: dict[str, str | int | float | bool] = {}
        for raw_key, value in attributes.items():
            key = str(raw_key)
            key_lower = key.lower()
            if any(fragment in key_lower for fragment in SENSITIVE_OTEL_KEY_FRAGMENTS):
                continue
            if isinstance(value, bool):
                safe[key] = value
            elif isinstance(value, (int, float)):
                safe[key] = value
            elif isinstance(value, str):
                if any(pattern.search(value) for pattern in _SECRET_VALUE_PATTERNS):
                    safe[key] = "[REDACTED]"
                else:
                    safe[key] = value[:256]
        return safe


# ---------------------------------------------------------------------------
# Upstream R08 Provider Client Protocol & HTTP Implementation
# ---------------------------------------------------------------------------


class UpstreamR08Client(Protocol):
    """Protocol for upstream R08 KMS/vault & OWN-19 ReBAC gRPC-gateway calls."""

    async def commit_vault_envelope(
        self,
        *,
        tenant_id: str,
        record_id: str,
        object_id: str,
        envelope: EncryptedVaultEnvelope,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def check_rebac(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        zed_token: str | None,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def write_tuple(
        self,
        *,
        tenant_id: str,
        relation_tuple: RelationTuple,
        action: str,
        correlation_id: str,
    ) -> dict[str, Any]: ...

    async def close(self) -> None: ...


class HttpUpstreamR08Client:
    """Production aiohttp client for upstream R08 KMS/vault with strict SSRF enforcement."""

    def __init__(
        self,
        upstream_url: str,
        *,
        timeout_seconds: float = 0.20,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._base_url = validate_upstream_url(upstream_url).rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self._session = session
        self._owns_session = session is None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self._timeout)
            self._owns_session = True
        return self._session

    async def _post_json(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        tenant_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        target_url = validate_upstream_url(f"{self._base_url}{path}")
        session = await self._get_session()
        headers = {
            "Content-Type": "application/json",
            "X-Tenant-Id": tenant_id,
            "X-Correlation-Id": correlation_id,
            "X-Contract-Id": CONTRACT_ID,
        }
        try:
            async with session.post(target_url, json=payload, headers=headers) as resp:
                if resp.status == 429 or resp.status >= 500:
                    raise UpstreamProviderError(
                        f"Upstream R08 returned HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=True,
                    )
                if resp.status >= 400:
                    raise UpstreamProviderError(
                        f"Upstream R08 rejected request with HTTP {resp.status}",
                        status_code=resp.status,
                        retryable=False,
                    )
                data = await resp.json()
                return dict(data) if isinstance(data, Mapping) else {}
        except UpstreamProviderError:
            raise
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise UpstreamProviderError(
                f"Upstream R08 transport failure: {exc}",
                status_code=503,
                retryable=True,
            ) from exc

    async def commit_vault_envelope(
        self,
        *,
        tenant_id: str,
        record_id: str,
        object_id: str,
        envelope: EncryptedVaultEnvelope,
        correlation_id: str,
    ) -> dict[str, Any]:
        return await self._post_json(
            "/v1/vault/envelopes",
            {
                "record_id": record_id,
                "object_id": object_id,
                "envelope": envelope.to_storage_dict(),
            },
            tenant_id=tenant_id,
            correlation_id=correlation_id,
        )

    async def check_rebac(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        zed_token: str | None,
        correlation_id: str,
    ) -> dict[str, Any]:
        return await self._post_json(
            "/v1/rebac/check",
            {
                "object_ref": object_ref,
                "relation": relation,
                "subject_ref": subject_ref,
                "zed_token": zed_token,
            },
            tenant_id=tenant_id,
            correlation_id=correlation_id,
        )

    async def write_tuple(
        self,
        *,
        tenant_id: str,
        relation_tuple: RelationTuple,
        action: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        return await self._post_json(
            "/v1/rebac/tuples",
            {
                "action": action,
                "tuple": relation_tuple.to_canonical_string(),
            },
            tenant_id=tenant_id,
            correlation_id=correlation_id,
        )

    async def close(self) -> None:
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloudevent(
    *,
    tenant_id: str,
    correlation_id: str,
    subject: str,
    operation: str,
    status: str,
    audit_checksum: str,
    degraded_fallback_used: bool = False,
    record_id: str | None = None,
    idempotency_key: str | None = None,
    wrap_algorithm: str | None = None,
    aad_sha256: str | None = None,
    envelope_integrity_sha256: str | None = None,
    zed_token: str | None = None,
    rebac_decision: str | None = None,
    cache_hit: bool = False,
    decision_latency_ms: float = 0.0,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Construct an OWN-19 CloudEvent v1 payload (zero plaintext/ciphertext/key material)."""
    return {
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": f"evt-{uuid.uuid4().hex}",
        "source": ENDPOINT_BASE_PATH,
        "type": CLOUDEVENT_TYPE,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "subject": subject,
        "tenant_id": tenant_id,
        "correlation_id": correlation_id,
        "data": {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract_id": CONTRACT_ID,
            "grpc_contract": GRPC_CONTRACT,
            "operation": operation,
            "record_id": record_id,
            "idempotency_key": idempotency_key,
            "status": status,
            "wrap_algorithm": wrap_algorithm,
            "aad_sha256": aad_sha256,
            "envelope_integrity_sha256": envelope_integrity_sha256,
            "zed_token": zed_token,
            "rebac_decision": rebac_decision,
            "cache_hit": cache_hit,
            "decision_latency_ms": round(max(0.0, decision_latency_ms), 4),
            "audit_checksum": audit_checksum,
            "degraded_fallback_used": degraded_fallback_used,
            "error_code": error_code,
        },
    }


# ---------------------------------------------------------------------------
# Core Adapter Orchestrator
# ---------------------------------------------------------------------------


def validate_tenant_id(tenant_id: str | None) -> str:
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id.strip()):
        raise TenantIsolationError(
            "Header 'X-Tenant-Id' is required and must match ^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$."
        )
    return tenant_id.strip()


class R08ZeroKnowledgeVaultAdapter:
    """Thin adapter for R13-F18 R08 Zero-Knowledge E2EE Sensitive Vault Mode."""

    def __init__(
        self,
        config: R08VaultConfig | None = None,
        *,
        ledger: SqliteSecurityAuditLedger | None = None,
        validator: ZeroKnowledgeEnvelopeValidator | None = None,
        rebac: ZanzibarRebacEvaluator | None = None,
        upstream_client: UpstreamR08Client | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        otel_emitter: OtelRingBufferEmitter | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.config = config or R08VaultConfig()
        self.flags = self.config.feature_flags
        self.ledger = ledger or SqliteSecurityAuditLedger(self.config.db_path)
        self.validator = validator or ZeroKnowledgeEnvelopeValidator()
        self.rebac = rebac or ZanzibarRebacEvaluator(
            cache_ttl_seconds=self.config.rebac_cache_ttl_seconds,
            cache_max_entries=self.config.rebac_cache_max_entries,
            cache_enabled=self.flags.rebac_lru_cache_enabled,
        )
        if upstream_client is not None:
            self.upstream_client: UpstreamR08Client | None = upstream_client
        elif self.config.upstream_url is not None:
            self.upstream_client = HttpUpstreamR08Client(
                self.config.upstream_url,
                timeout_seconds=self.config.request_timeout_seconds,
            )
        else:
            self.upstream_client = None

        self.circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=self.config.circuit_failure_threshold,
            recovery_timeout_seconds=self.config.circuit_recovery_seconds,
        )
        self.otel = otel_emitter or OtelRingBufferEmitter(
            capacity=OTEL_RING_BUFFER_CAPACITY,
            enabled=self.flags.otel_tracing_enabled,
        )
        self._sleep_fn = sleep_fn
        self._jitter_fn = jitter_fn
        self._recent_events: dict[str, deque[dict[str, Any]]] = {}

    async def close(self) -> None:
        self.ledger.close()
        if self.upstream_client is not None:
            await self.upstream_client.close()

    def _record_event(self, tenant_id: str, event: dict[str, Any]) -> None:
        bucket = self._recent_events.setdefault(tenant_id, deque(maxlen=100))
        bucket.append(event)

    def recent_events(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        bucket = self._recent_events.get(tenant_id)
        if not bucket:
            return []
        return list(bucket)[-max(1, min(limit, 100)) :]

    async def _call_upstream_with_resilience(
        self,
        operation_fn: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        if not self.circuit_breaker.allow_request():
            raise UpstreamProviderError(
                "Circuit breaker is OPEN for upstream R08 provider.",
                status_code=503,
                retryable=True,
            )

        last_exc: UpstreamProviderError | None = None
        total_attempts = 1 + max(0, self.config.max_retries)

        for attempt in range(total_attempts):
            try:
                result = await operation_fn()
                self.circuit_breaker.record_success()
                return result
            except UpstreamProviderError as exc:
                last_exc = exc
                if not exc.retryable:
                    raise
                self.circuit_breaker.record_failure()
                if attempt + 1 < total_attempts and self.circuit_breaker.allow_request():
                    base_delay = min(
                        self.config.max_retry_delay_seconds,
                        self.config.base_retry_delay_seconds * (2**attempt),
                    )
                    jittered = self._jitter_fn(base_delay * 0.5, base_delay * 1.25)
                    await self._sleep_fn(max(0.0, jittered))
                else:
                    break

        assert last_exc is not None
        raise last_exc

    async def store_vault_envelope(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        body: Mapping[str, Any],
        correlation_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Store an opaque client-encrypted E2EE vault envelope (fail-closed on upstream outage)."""
        start_ns = time.perf_counter_ns()
        tenant = validate_tenant_id(tenant_id)
        idem_key = idempotency_key.strip()
        if not idem_key or len(idem_key) > 128:
            raise VaultAdapterError("Header 'Idempotency-Key' is required (1-128 chars).")

        # Enforce zero-knowledge scan across the ENTIRE request body first.
        self.validator.scan_for_plaintext_or_key_material(body, path="$")

        object_id = str(body.get("object_id", "")).strip()
        if not object_id or len(object_id) > 128:
            raise ZeroKnowledgeViolationError("Field 'object_id' is required (1-128 chars).")

        raw_envelope = body.get("envelope")
        if not isinstance(raw_envelope, Mapping):
            raise ZeroKnowledgeViolationError("Field 'envelope' must be a JSON object.")

        envelope = self.validator.validate_envelope(
            raw_envelope,
            tenant_id=tenant,
            object_id=object_id,
        )

        subject_ref = body.get("subject_ref")
        if subject_ref is not None:
            if not isinstance(subject_ref, str) or not _OBJECT_OR_SUBJECT_RE.match(subject_ref):
                raise VaultAdapterError("Field 'subject_ref' must match type:id format.")
            object_ref = object_id if ":" in object_id else f"vault:{object_id}"
            decision = self.rebac.check(
                tenant_id=tenant,
                object_ref=object_ref,
                relation="write",
                subject_ref=subject_ref,
            )
            if not decision.allowed:
                self.otel.emit(
                    name="r08.vault.store",
                    status="PERMISSION_DENIED",
                    start_time_ns=start_ns,
                    end_time_ns=time.perf_counter_ns(),
                    attributes={
                        "tenant_id": tenant,
                        "correlation_id": correlation_id,
                        "object_ref": object_ref,
                        "decision": "DENY",
                    },
                )
                raise RebacPermissionDeniedError(
                    f"Subject '{subject_ref}' is not authorized for write on '{object_ref}'."
                )

        canonical_payload = json.dumps(
            {
                "object_id": object_id,
                "envelope": envelope.to_storage_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        payload_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

        existing = self.ledger.get_by_idempotency_key(tenant, idem_key)
        if existing is not None:
            existing_hash = hashlib.sha256(existing.payload_json.encode("utf-8")).hexdigest()
            if existing_hash != payload_hash:
                self.otel.emit(
                    name="r08.vault.store",
                    status="CONFLICT",
                    start_time_ns=start_ns,
                    end_time_ns=time.perf_counter_ns(),
                    attributes={
                        "tenant_id": tenant,
                        "correlation_id": correlation_id,
                        "idempotency_conflict": True,
                    },
                )
                raise IdempotencyConflictError(
                    f"Idempotency-Key '{idem_key}' already exists with a different payload."
                )

            replay_event = build_cloudevent(
                tenant_id=tenant,
                correlation_id=correlation_id,
                subject=f"vault/{object_id}",
                operation="vault.store",
                status=existing.status,
                record_id=existing.id,
                idempotency_key=idem_key,
                wrap_algorithm=envelope.wrap_algorithm,
                aad_sha256=envelope.aad_sha256,
                envelope_integrity_sha256=envelope.envelope_integrity_sha256,
                zed_token=self.rebac.current_zed_token(tenant),
                audit_checksum=existing.audit_checksum,
                degraded_fallback_used=False,
            )
            self.otel.emit(
                name="r08.vault.store",
                status="OK",
                start_time_ns=start_ns,
                end_time_ns=time.perf_counter_ns(),
                attributes={
                    "tenant_id": tenant,
                    "correlation_id": correlation_id,
                    "idempotent_replay": True,
                    "wrap_algorithm": envelope.wrap_algorithm,
                },
            )
            return 200, {
                "record_id": existing.id,
                "tenant_id": existing.tenant_id,
                "idempotency_key": existing.idempotency_key,
                "status": existing.status,
                "idempotent_replay": True,
                "audit_checksum": existing.audit_checksum,
                "envelope_integrity_sha256": envelope.envelope_integrity_sha256,
                "cloudevent": replay_event,
            }

        record_id = f"vk-{uuid.uuid4().hex[:20]}"

        # Fail-closed write against upstream R08 KMS/vault when configured
        if self.upstream_client is not None:
            upstream = self.upstream_client
            try:
                await self._call_upstream_with_resilience(
                    lambda: upstream.commit_vault_envelope(
                        tenant_id=tenant,
                        record_id=record_id,
                        object_id=object_id,
                        envelope=envelope,
                        correlation_id=correlation_id,
                    )
                )
            except UpstreamProviderError as exc:
                fail_checksum = compute_audit_checksum(
                    record_id=record_id,
                    tenant_id=tenant,
                    idempotency_key=idem_key,
                    status="FAILED_CLOSED",
                    payload_json=canonical_payload,
                )
                fail_event = build_cloudevent(
                    tenant_id=tenant,
                    correlation_id=correlation_id,
                    subject=f"vault/{object_id}",
                    operation="vault.error",
                    status="FAILED_CLOSED",
                    record_id=record_id,
                    idempotency_key=idem_key,
                    wrap_algorithm=envelope.wrap_algorithm,
                    aad_sha256=envelope.aad_sha256,
                    envelope_integrity_sha256=envelope.envelope_integrity_sha256,
                    audit_checksum=fail_checksum,
                    degraded_fallback_used=False,
                    error_code=PROVIDER_UNAVAILABLE_CODE,
                )
                self._record_event(tenant, fail_event)
                self.otel.emit(
                    name="r08.vault.store",
                    status="ERROR",
                    start_time_ns=start_ns,
                    end_time_ns=time.perf_counter_ns(),
                    attributes={
                        "tenant_id": tenant,
                        "correlation_id": correlation_id,
                        "error_code": PROVIDER_UNAVAILABLE_CODE,
                        "fail_closed": True,
                    },
                )
                err_envelope = StructuredErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=False,
                    correlation_id=correlation_id,
                    details={
                        "reason": str(exc),
                        "circuit_state": self.circuit_breaker.state,
                        "fail_closed": True,
                    },
                )
                return 503, err_envelope.to_dict()

        now_iso = datetime.now(UTC).isoformat()
        audit_checksum = compute_audit_checksum(
            record_id=record_id,
            tenant_id=tenant,
            idempotency_key=idem_key,
            status="STORED",
            payload_json=canonical_payload,
        )
        record = AuditLedgerRecord(
            id=record_id,
            tenant_id=tenant,
            idempotency_key=idem_key,
            status="STORED",
            payload_json=canonical_payload,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self.ledger.insert_record(record)

        cloudevent = build_cloudevent(
            tenant_id=tenant,
            correlation_id=correlation_id,
            subject=f"vault/{object_id}",
            operation="vault.store",
            status="STORED",
            record_id=record_id,
            idempotency_key=idem_key,
            wrap_algorithm=envelope.wrap_algorithm,
            aad_sha256=envelope.aad_sha256,
            envelope_integrity_sha256=envelope.envelope_integrity_sha256,
            zed_token=self.rebac.current_zed_token(tenant),
            audit_checksum=audit_checksum,
            degraded_fallback_used=False,
        )
        self._record_event(tenant, cloudevent)
        self.otel.emit(
            name="r08.vault.store",
            status="OK",
            start_time_ns=start_ns,
            end_time_ns=time.perf_counter_ns(),
            attributes={
                "tenant_id": tenant,
                "correlation_id": correlation_id,
                "record_id": record_id,
                "wrap_algorithm": envelope.wrap_algorithm,
                "aad_sha256": envelope.aad_sha256,
            },
        )

        return 201, {
            "record_id": record_id,
            "tenant_id": tenant,
            "idempotency_key": idem_key,
            "status": "STORED",
            "idempotent_replay": False,
            "audit_checksum": audit_checksum,
            "envelope_integrity_sha256": envelope.envelope_integrity_sha256,
            "created_at": now_iso,
            "cloudevent": cloudevent,
        }

    async def retrieve_vault_envelope(
        self,
        *,
        tenant_id: str,
        record_id: str,
        subject_ref: str | None,
        correlation_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Retrieve an opaque client-encrypted envelope with strict tenant isolation (404 on cross-tenant IDOR)."""
        start_ns = time.perf_counter_ns()
        tenant = validate_tenant_id(tenant_id)
        record = self.ledger.get_by_id(tenant, record_id)
        if record is None:
            self.otel.emit(
                name="r08.vault.retrieve",
                status="NOT_FOUND",
                start_time_ns=start_ns,
                end_time_ns=time.perf_counter_ns(),
                attributes={
                    "tenant_id": tenant,
                    "correlation_id": correlation_id,
                    "record_id": record_id,
                },
            )
            return 404, {
                "code": "VAULT_RECORD_NOT_FOUND",
                "retryable": False,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {"record_id": record_id},
            }

        stored = json.loads(record.payload_json)
        object_id = str(stored["object_id"])
        envelope_dict = dict(stored["envelope"])

        degraded_fallback = False
        decision_dict: dict[str, Any] | None = None

        if subject_ref is not None:
            object_ref = object_id if ":" in object_id else f"vault:{object_id}"
            rebac_status, rebac_payload = await self.evaluate_rebac(
                tenant_id=tenant,
                object_ref=object_ref,
                relation="read",
                subject_ref=subject_ref,
                zed_token=None,
                correlation_id=correlation_id,
            )
            if rebac_status != 200:
                return rebac_status, rebac_payload
            decision_dict = rebac_payload
            degraded_fallback = bool(rebac_payload.get("degraded_fallback_used", False))
            if not rebac_payload.get("allowed", False):
                raise RebacPermissionDeniedError(
                    f"Subject '{subject_ref}' is not authorized to read '{object_ref}'."
                )

        cloudevent = build_cloudevent(
            tenant_id=tenant,
            correlation_id=correlation_id,
            subject=f"vault/{object_id}",
            operation="vault.retrieve",
            status="RETRIEVED",
            record_id=record.id,
            idempotency_key=record.idempotency_key,
            wrap_algorithm=envelope_dict.get("wrap_algorithm"),
            aad_sha256=envelope_dict.get("aad_sha256"),
            envelope_integrity_sha256=envelope_dict.get("envelope_integrity_sha256"),
            zed_token=self.rebac.current_zed_token(tenant),
            rebac_decision="ALLOW" if decision_dict is not None else None,
            audit_checksum=record.audit_checksum,
            degraded_fallback_used=degraded_fallback,
        )
        self._record_event(tenant, cloudevent)
        self.otel.emit(
            name="r08.vault.retrieve",
            status="OK",
            start_time_ns=start_ns,
            end_time_ns=time.perf_counter_ns(),
            attributes={
                "tenant_id": tenant,
                "correlation_id": correlation_id,
                "record_id": record.id,
                "degraded_fallback_used": degraded_fallback,
            },
        )

        return 200, {
            "record_id": record.id,
            "tenant_id": record.tenant_id,
            "object_id": object_id,
            "status": record.status,
            "envelope": envelope_dict,
            "audit_checksum": record.audit_checksum,
            "degraded_fallback_used": degraded_fallback,
            "rebac": decision_dict,
            "cloudevent": cloudevent,
        }

    async def evaluate_rebac(
        self,
        *,
        tenant_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        zed_token: str | None,
        correlation_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Evaluate Zanzibar ReBAC decision with 60s ZedToken LRU cache and <500ms local fallback."""
        start_ns = time.perf_counter_ns()
        tenant = validate_tenant_id(tenant_id)

        if not _OBJECT_OR_SUBJECT_RE.match(object_ref):
            raise VaultAdapterError(f"Invalid object_ref: '{object_ref}'.")
        if not _RELATION_RE.match(relation):
            raise VaultAdapterError(f"Invalid relation: '{relation}'.")
        if not _OBJECT_OR_SUBJECT_RE.match(subject_ref):
            raise VaultAdapterError(f"Invalid subject_ref: '{subject_ref}'.")

        degraded_fallback = False
        upstream_error_reason: str | None = None

        if self.upstream_client is not None:
            upstream = self.upstream_client
            try:
                upstream_resp = await self._call_upstream_with_resilience(
                    lambda: upstream.check_rebac(
                        tenant_id=tenant,
                        object_ref=object_ref,
                        relation=relation,
                        subject_ref=subject_ref,
                        zed_token=zed_token,
                        correlation_id=correlation_id,
                    )
                )
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                allowed = bool(upstream_resp.get("allowed", False))
                effective_token = str(
                    upstream_resp.get("zed_token") or zed_token or self.rebac.current_zed_token(tenant)
                )
                decision = RebacDecision(
                    allowed=allowed,
                    tenant_id=tenant,
                    object_ref=object_ref,
                    relation=relation,
                    subject_ref=subject_ref,
                    zed_token=effective_token,
                    cache_hit=bool(upstream_resp.get("cache_hit", False)),
                    decision_latency_ms=elapsed_ms,
                    degraded_fallback_used=False,
                    resolution_path=("upstream:r08",),
                )
            except UpstreamProviderError as exc:
                upstream_error_reason = str(exc)
                if not self.flags.local_rebac_read_fallback_enabled:
                    err = StructuredErrorEnvelope(
                        code=PROVIDER_UNAVAILABLE_CODE,
                        retryable=exc.retryable,
                        degraded_fallback_used=False,
                        correlation_id=correlation_id,
                        details={
                            "reason": upstream_error_reason,
                            "circuit_state": self.circuit_breaker.state,
                        },
                    )
                    return 503, err.to_dict()
                degraded_fallback = True
                decision = self.rebac.check(
                    tenant_id=tenant,
                    object_ref=object_ref,
                    relation=relation,
                    subject_ref=subject_ref,
                    zed_token=zed_token,
                    degraded_fallback_used=True,
                )
        else:
            decision = self.rebac.check(
                tenant_id=tenant,
                object_ref=object_ref,
                relation=relation,
                subject_ref=subject_ref,
                zed_token=zed_token,
                degraded_fallback_used=False,
            )

        decision_str = "ALLOW" if decision.allowed else "DENY"
        if degraded_fallback:
            event_status = "DEGRADED_ALLOWED" if decision.allowed else "DEGRADED_DENIED"
        else:
            event_status = "ALLOWED" if decision.allowed else "DENIED"

        audit_checksum = hashlib.sha256(
            f"{tenant}|{object_ref}|{relation}|{subject_ref}|{decision.zed_token}|{decision_str}".encode(
                "utf-8"
            )
        ).hexdigest()

        cloudevent = build_cloudevent(
            tenant_id=tenant,
            correlation_id=correlation_id,
            subject=object_ref,
            operation="rebac.check",
            status=event_status,
            zed_token=decision.zed_token,
            rebac_decision=decision_str,
            cache_hit=decision.cache_hit,
            decision_latency_ms=decision.decision_latency_ms,
            audit_checksum=audit_checksum,
            degraded_fallback_used=degraded_fallback,
            error_code=PROVIDER_UNAVAILABLE_CODE if degraded_fallback else None,
        )
        self._record_event(tenant, cloudevent)
        self.otel.emit(
            name="r08.rebac.check",
            status="DEGRADED" if degraded_fallback else "OK",
            start_time_ns=start_ns,
            end_time_ns=time.perf_counter_ns(),
            attributes={
                "tenant_id": tenant,
                "correlation_id": correlation_id,
                "object_ref": object_ref,
                "relation": relation,
                "decision": decision_str,
                "cache_hit": decision.cache_hit,
                "degraded_fallback_used": degraded_fallback,
            },
        )

        response = decision.to_dict()
        response["correlation_id"] = correlation_id
        response["cloudevent"] = cloudevent
        if degraded_fallback:
            response["fallback_envelope"] = StructuredErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=True,
                correlation_id=correlation_id,
                details={
                    "reason": upstream_error_reason or "upstream unavailable",
                    "circuit_state": self.circuit_breaker.state,
                    "fallback_source": "local_cached_rebac_graph",
                },
            ).to_dict()
        return 200, response

    async def write_rebac_tuple(
        self,
        *,
        tenant_id: str,
        tuple_str: str,
        action: str,
        correlation_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Add or delete a Zanzibar relationship tuple (fail-closed on upstream outage)."""
        start_ns = time.perf_counter_ns()
        tenant = validate_tenant_id(tenant_id)
        normalized_action = action.strip().lower()
        if normalized_action not in {"write", "delete"}:
            raise VaultAdapterError("Field 'action' must be 'write' or 'delete'.")

        rel_tuple = parse_relation_tuple(tenant, tuple_str)

        if self.upstream_client is not None:
            upstream = self.upstream_client
            try:
                await self._call_upstream_with_resilience(
                    lambda: upstream.write_tuple(
                        tenant_id=tenant,
                        relation_tuple=rel_tuple,
                        action=normalized_action,
                        correlation_id=correlation_id,
                    )
                )
            except UpstreamProviderError as exc:
                err = StructuredErrorEnvelope(
                    code=PROVIDER_UNAVAILABLE_CODE,
                    retryable=exc.retryable,
                    degraded_fallback_used=False,
                    correlation_id=correlation_id,
                    details={
                        "reason": str(exc),
                        "circuit_state": self.circuit_breaker.state,
                        "fail_closed": True,
                    },
                )
                return 503, err.to_dict()

        if normalized_action == "write":
            zed_token = self.rebac.add_tuple(rel_tuple)
        else:
            zed_token = self.rebac.remove_tuple(rel_tuple)

        audit_checksum = hashlib.sha256(
            f"{tenant}|{normalized_action}|{rel_tuple.to_canonical_string()}|{zed_token}".encode("utf-8")
        ).hexdigest()
        cloudevent = build_cloudevent(
            tenant_id=tenant,
            correlation_id=correlation_id,
            subject=rel_tuple.object_ref,
            operation="rebac.tuple_write",
            status="STORED",
            zed_token=zed_token,
            audit_checksum=audit_checksum,
            degraded_fallback_used=False,
        )
        self._record_event(tenant, cloudevent)
        self.otel.emit(
            name="r08.rebac.tuple_write",
            status="OK",
            start_time_ns=start_ns,
            end_time_ns=time.perf_counter_ns(),
            attributes={
                "tenant_id": tenant,
                "correlation_id": correlation_id,
                "action": normalized_action,
                "object_ref": rel_tuple.object_ref,
            },
        )
        return 200, {
            "tenant_id": tenant,
            "action": normalized_action,
            "tuple": rel_tuple.to_canonical_string(),
            "zed_token": zed_token,
            "cloudevent": cloudevent,
        }


# ---------------------------------------------------------------------------
# aiohttp Application & Handlers (Strict web.AppKey Usage)
# ---------------------------------------------------------------------------

ADAPTER_APP_KEY: web.AppKey[R08ZeroKnowledgeVaultAdapter] = web.AppKey(
    "r08_zero_knowledge_vault_adapter",
    R08ZeroKnowledgeVaultAdapter,
)


def _correlation_id_from_request(request: web.Request) -> str:
    header = request.headers.get("X-Correlation-Id", "").strip()
    return header if len(header) >= 8 else f"corr-{uuid.uuid4().hex[:16]}"


async def _handle_store_envelope(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _correlation_id_from_request(request)
    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be valid JSON."},
            ).to_dict(),
            status=400,
        )

    if not isinstance(body, Mapping):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be a JSON object."},
            ).to_dict(),
            status=400,
        )

    try:
        status, payload = await adapter.store_vault_envelope(
            tenant_id=request.headers.get("X-Tenant-Id", ""),
            idempotency_key=request.headers.get("Idempotency-Key", ""),
            body=body,
            correlation_id=correlation_id,
        )
        return web.json_response(payload, status=status)
    except TenantIsolationError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="TENANT_ISOLATION_ERROR",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )
    except ZeroKnowledgeViolationError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="ZERO_KNOWLEDGE_VIOLATION",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=422,
        )
    except IdempotencyConflictError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="IDEMPOTENCY_CONFLICT",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=409,
        )
    except RebacPermissionDeniedError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="REBAC_PERMISSION_DENIED",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=403,
        )
    except VaultAdapterError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="VAULT_BAD_REQUEST",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )


async def _handle_retrieve_envelope(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _correlation_id_from_request(request)
    record_id = request.match_info["record_id"]
    subject_ref = request.query.get("subject_ref")
    try:
        status, payload = await adapter.retrieve_vault_envelope(
            tenant_id=request.headers.get("X-Tenant-Id", ""),
            record_id=record_id,
            subject_ref=subject_ref,
            correlation_id=correlation_id,
        )
        return web.json_response(payload, status=status)
    except TenantIsolationError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="TENANT_ISOLATION_ERROR",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )
    except RebacPermissionDeniedError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="REBAC_PERMISSION_DENIED",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=403,
        )
    except VaultAdapterError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="VAULT_BAD_REQUEST",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )


async def _handle_rebac_check(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _correlation_id_from_request(request)
    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be valid JSON."},
            ).to_dict(),
            status=400,
        )

    if not isinstance(body, Mapping):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be a JSON object."},
            ).to_dict(),
            status=400,
        )

    try:
        status, payload = await adapter.evaluate_rebac(
            tenant_id=request.headers.get("X-Tenant-Id", ""),
            object_ref=str(body.get("object_ref", "")),
            relation=str(body.get("relation", "")),
            subject_ref=str(body.get("subject_ref", "")),
            zed_token=body.get("zed_token"),
            correlation_id=correlation_id,
        )
        return web.json_response(payload, status=status)
    except (TenantIsolationError, VaultAdapterError) as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="REBAC_BAD_REQUEST",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )


async def _handle_rebac_tuples(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _correlation_id_from_request(request)
    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be valid JSON."},
            ).to_dict(),
            status=400,
        )

    if not isinstance(body, Mapping):
        return web.json_response(
            StructuredErrorEnvelope(
                code="INVALID_JSON_BODY",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": "Request body must be a JSON object."},
            ).to_dict(),
            status=400,
        )

    try:
        status, payload = await adapter.write_rebac_tuple(
            tenant_id=request.headers.get("X-Tenant-Id", ""),
            tuple_str=str(body.get("tuple", "")),
            action=str(body.get("action", "write")),
            correlation_id=correlation_id,
        )
        return web.json_response(payload, status=status)
    except (TenantIsolationError, VaultAdapterError) as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="REBAC_TUPLE_ERROR",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )


async def _handle_sse_stream(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    correlation_id = _correlation_id_from_request(request)
    try:
        tenant_id = validate_tenant_id(request.headers.get("X-Tenant-Id", ""))
    except TenantIsolationError as exc:
        return web.json_response(
            StructuredErrorEnvelope(
                code="TENANT_ISOLATION_ERROR",
                retryable=False,
                degraded_fallback_used=False,
                correlation_id=correlation_id,
                details={"reason": str(exc)},
            ).to_dict(),
            status=400,
        )

    max_events_raw = request.query.get("max_events", "10")
    try:
        max_events = max(1, min(int(max_events_raw), 100))
    except ValueError:
        max_events = 10

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": correlation_id,
        },
    )
    await response.prepare(request)

    events = adapter.recent_events(tenant_id, limit=max_events)
    if not events:
        heartbeat_checksum = hashlib.sha256(
            f"{tenant_id}|stream|{correlation_id}".encode("utf-8")
        ).hexdigest()
        events = [
            build_cloudevent(
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                subject="vault/stream",
                operation="vault.retrieve",
                status="RETRIEVED",
                zed_token=adapter.rebac.current_zed_token(tenant_id),
                audit_checksum=heartbeat_checksum,
                degraded_fallback_used=False,
            )
        ]

    for event in events[:max_events]:
        frame = (
            f"id: {event['id']}\n"
            f"event: {CLOUDEVENT_TYPE}\n"
            f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
        )
        await response.write(frame.encode("utf-8"))

    await response.write_eof()
    return response


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    return web.json_response(
        {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "contract_id": CONTRACT_ID,
            "grpc_contract": GRPC_CONTRACT,
            "endpoint": ENDPOINT_BASE_PATH,
            "circuit_state": adapter.circuit_breaker.state,
            "rebac_cache_entries": adapter.rebac.cache_size(),
            "otel_buffered_spans": len(adapter.otel),
            "feature_flags": adapter.flags.to_dict(),
        },
        status=200,
    )


async def _cleanup_adapter(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        await adapter.close()


def register_r08_vault_routes(
    app: web.Application,
    adapter: R08ZeroKnowledgeVaultAdapter,
) -> web.Application:
    """Attach the R13-F18 adapter and aiohttp routes to an existing Application."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(ENDPOINT_BASE_PATH, _handle_store_envelope)
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/stream", _handle_sse_stream)
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/health", _handle_health)
    app.router.add_post(f"{ENDPOINT_BASE_PATH}/rebac/check", _handle_rebac_check)
    app.router.add_post(f"{ENDPOINT_BASE_PATH}/rebac/tuples", _handle_rebac_tuples)
    app.router.add_get(f"{ENDPOINT_BASE_PATH}/{{record_id}}", _handle_retrieve_envelope)
    app.on_cleanup.append(_cleanup_adapter)
    return app


def create_r08_vault_app(
    adapter: R08ZeroKnowledgeVaultAdapter | None = None,
    config: R08VaultConfig | None = None,
) -> web.Application:
    """Create a standalone aiohttp Application for R13-F18 R08 Zero-Knowledge Vault Mode."""
    resolved_adapter = adapter or R08ZeroKnowledgeVaultAdapter(config=config)
    app = web.Application()
    return register_r08_vault_routes(app, resolved_adapter)
