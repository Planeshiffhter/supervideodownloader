"""Feature R13-F37: Cross-Org Federated Sharing & Data Marketplace Adapter.

Category: Ecosystem V2 (Core-Unique / internal.core.v1)
Canonical Owner: R13 (Enterprise L1 tier, dependencies: R08, R22)

Provides:
- Feature-negotiated mutual challenge-response capability handshakes (< 50ms SLA)
- Cross-org data marketplace publishing, discovery, and zero-knowledge share grants
- Pure-Python TaskService download-share bridge metadata (no Qt runtime dependency)
- [SES-1] Fail-closed R22 ReBAC enforcement, strict tenant/IDOR isolation, SSRF guard
- [SES-2] Circuit breaker, jittered retry, and < 500ms offline-cached trust fallback
- [SES-3] Signed CloudEvents 1.0 emitter with SHA-256 integrity hash & correlation IDs
- SQLite WAL persistence and tenant-scoped aiohttp REST API routes
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import inspect
import ipaddress
import json
import random
import re
import secrets
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aiohttp import web

# ---------------------------------------------------------------------------
# Feature Metadata & Protocol Constants
# ---------------------------------------------------------------------------

FEATURE_ID = "R13-F37"
FEATURE_NAME = "Cross-Org Federated Sharing & Data Marketplace"
CATEGORY = "Ecosystem V2"
CONTRACT_CLASS = "Core-Unique"
API_NAMESPACE = "internal.core.v1"
CANONICAL_OWNER = "R13"
ENTERPRISE_TIER = "L1"
DEPENDENCIES: tuple[str, ...] = ("R08", "R22")

CLOUDEVENT_SPEC_VERSION = "1.0"
CLOUDEVENT_TYPE = "com.aether.r13.cross_org_federated_sharing_data_marketplace.v1"
CLOUDEVENT_SOURCE = "urn:aether:r13:supervideodownloader:cross-org-federation"
CLOUDEVENT_KINDS: frozenset[str] = frozenset(
    {
        "handshake_completed",
        "listing_published",
        "share_granted",
        "share_revoked",
        "access_verified",
        "fallback_triggered",
    }
)

BASE_ROUTE = "/api/v2/supervideodownloader/cross-org-federated-sharing-data-marketplace"

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2.1", "2.0", "1.0")
SUPPORTED_CIPHERS: tuple[str, ...] = ("AES-256-GCM", "ChaCha20-Poly1305")
SUPPORTED_SCOPES: frozenset[str] = frozenset(
    {
        "dataset:read",
        "dataset:manifest",
        "media:stream",
        "media:download",
        "marketplace:publish",
        "marketplace:subscribe",
    }
)
VALID_PRICING_TIERS: frozenset[str] = frozenset(
    {"free", "quota", "enterprise_l1", "metered"}
)
VALID_VISIBILITIES: frozenset[str] = frozenset(
    {"federated", "org_only", "partner_allowlist"}
)

HANDSHAKE_SLA_MS = 50.0
FALLBACK_SLA_MS = 500.0
CORE_PROVIDER_UNAVAILABLE = "CORE_PROVIDER_UNAVAILABLE"

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SPDX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-+]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_FORBIDDEN_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)
_FORBIDDEN_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)
_ALLOWED_HTTPS_PORTS: frozenset[int] = frozenset({443, 8443})


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class FederationError(Exception):
    """Base structured error for R13-F37 federation operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "FEDERATION_ERROR",
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details: dict[str, Any] = details if details is not None else {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class SSRFValidationError(FederationError):
    """Raised when a peer federation endpoint fails SSRF validation."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SSRF_BLOCKED",
            status_code=400,
            details=details,
        )


class ReBACAuthorizationError(FederationError):
    """Raised when R22 ReBAC policy denies an action (fail-closed)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="REBAC_DENIED",
            status_code=403,
            details=details,
        )


class TenantIsolationError(FederationError):
    """Raised on cross-tenant IDOR or ownership violations."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="TENANT_ISOLATION_VIOLATION",
            status_code=403,
            details=details,
        )


class HandshakeError(FederationError):
    """Raised when capability negotiation or signature verification fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="HANDSHAKE_FAILED",
            status_code=status_code,
            details=details,
        )


class ShareGrantError(FederationError):
    """Raised when marketplace listing or federated share grant operations fail."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="SHARE_GRANT_ERROR",
            status_code=status_code,
            details=details,
        )


class ProviderUnavailableError(FederationError):
    """Raised when an upstream R08/R22 or remote peer provider is unavailable."""

    def __init__(
        self,
        message: str,
        *,
        provider: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = {"provider": provider}
        if details is not None:
            merged.update(details)
        super().__init__(
            message,
            code=CORE_PROVIDER_UNAVAILABLE,
            status_code=503,
            details=merged,
        )


# ---------------------------------------------------------------------------
# Utility & Security Helpers
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value: str) -> datetime:
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _sanitize_text(value: str, *, max_length: int) -> str:
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def _try_parse_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = hostname.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def validate_peer_endpoint(endpoint: str) -> str:
    """Validate a peer federation endpoint against SSRF vectors.

    Requires HTTPS, a public non-local hostname or global IP, no embedded
    credentials, and an allowed HTTPS port (443 or 8443).
    """
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise SSRFValidationError("Peer endpoint must be a non-empty HTTPS URL.")

    cleaned = endpoint.strip()
    if len(cleaned) > 2048 or any(ch.isspace() for ch in cleaned):
        raise SSRFValidationError("Peer endpoint contains invalid whitespace or exceeds length limit.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            "Peer endpoint must use the https scheme.",
            details={"scheme": parsed.scheme},
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Peer endpoint must not include embedded credentials.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Peer endpoint must include a valid hostname.")

    if hostname in _FORBIDDEN_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _FORBIDDEN_HOST_SUFFIXES
    ):
        raise SSRFValidationError(
            "Peer endpoint hostname targets a restricted local or internal domain.",
            details={"hostname": hostname},
        )

    port_error = False
    port_value: int | None = None
    try:
        port_value = parsed.port
    except ValueError:
        port_error = True
    if port_error:
        raise SSRFValidationError("Peer endpoint specifies an invalid port.")

    if port_value is not None and port_value not in _ALLOWED_HTTPS_PORTS:
        raise SSRFValidationError(
            "Peer endpoint port is not permitted for federation traffic.",
            details={"port": port_value},
        )

    ip_obj = _try_parse_ip(hostname)
    if ip_obj is not None:
        target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ip_obj
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            target_ip = ip_obj.ipv4_mapped
        if (
            target_ip.is_private
            or target_ip.is_loopback
            or target_ip.is_link_local
            or target_ip.is_multicast
            or target_ip.is_reserved
            or target_ip.is_unspecified
            or not target_ip.is_global
        ):
            raise SSRFValidationError(
                "Peer endpoint IP address is not globally routable.",
                details={"ip": str(ip_obj)},
            )
    else:
        if "." not in hostname:
            raise SSRFValidationError(
                "Peer endpoint must be a fully qualified domain name.",
                details={"hostname": hostname},
            )
        if re.fullmatch(r"[0-9]+", hostname) or hostname.startswith("0x"):
            raise SSRFValidationError(
                "Peer endpoint uses obfuscated numeric host notation.",
                details={"hostname": hostname},
            )

    return cleaned


def compute_challenge_signature(
    shared_secret: str,
    *,
    link_id: str,
    tenant_id: str,
    peer_org_id: str,
    challenge_nonce: str,
    negotiated_cipher: str = "",
) -> str:
    """Compute a deterministic HMAC-SHA256 challenge signature for mutual handshake."""
    signing_material = (
        f"{link_id}:{tenant_id}:{peer_org_id}:{challenge_nonce}:{negotiated_cipher}"
    ).encode("utf-8")
    return hmac.new(
        shared_secret.encode("utf-8"),
        signing_material,
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# Data Models & TaskService Bridge
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskServiceShareBridge:
    """Models a Super Video Downloader TaskService download-share hook without Qt."""

    task_id: str
    task_name: str
    category: str
    output_filename: str
    file_size_bytes: int
    sha256_checksum: str
    task_status: str = "completed"
    seeding_enabled: bool = False
    completed_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_service": "app.services.task_service.TaskService",
            "task_id": self.task_id,
            "task_name": self.task_name,
            "category": self.category,
            "output_filename": self.output_filename,
            "file_size_bytes": self.file_size_bytes,
            "sha256_checksum": self.sha256_checksum,
            "task_status": self.task_status,
            "seeding_enabled": self.seeding_enabled,
            "completed_at": self.completed_at,
        }

    def to_manifest_entry(self) -> dict[str, Any]:
        return {
            "filename": self.output_filename,
            "size_bytes": self.file_size_bytes,
            "sha256": self.sha256_checksum,
            "category": self.category,
            "task_id": self.task_id,
        }

    @classmethod
    def from_task_snapshot(cls, snapshot: Mapping[str, Any]) -> TaskServiceShareBridge:
        """Construct bridge metadata from a serialized TaskService task dictionary."""
        task_id = _sanitize_text(str(snapshot.get("taskId") or snapshot.get("task_id") or ""), max_length=128)
        task_name = _sanitize_text(str(snapshot.get("name") or snapshot.get("task_name") or ""), max_length=256)
        if not task_id or not task_name:
            raise ShareGrantError("Task snapshot must include task_id and task_name.")
        category = _sanitize_text(str(snapshot.get("category") or "default"), max_length=64)
        output_filename = _sanitize_text(
            Path(str(snapshot.get("outputPath") or snapshot.get("output_filename") or task_name)).name,
            max_length=256,
        )
        file_size = int(snapshot.get("fileSize", snapshot.get("file_size_bytes", 0)))
        if file_size < 0:
            raise ShareGrantError("Task file_size_bytes cannot be negative.")
        checksums = snapshot.get("checksums")
        sha256_value = ""
        if isinstance(checksums, Mapping):
            sha256_value = str(checksums.get("sha256") or checksums.get("SHA256") or "").lower()
        if not sha256_value:
            sha256_value = str(snapshot.get("sha256_checksum") or "").lower()
        if not _SHA256_HEX_RE.match(sha256_value):
            sha256_value = _sha256_hex(f"{task_id}:{output_filename}:{file_size}")
        status_raw = str(snapshot.get("status") or snapshot.get("task_status") or "completed").lower()
        should_seed = bool(snapshot.get("shouldSeed", snapshot.get("seeding_enabled", False)))
        completed_at = int(snapshot.get("completedAt", snapshot.get("completed_at", 0)))
        return cls(
            task_id=task_id,
            task_name=task_name,
            category=category,
            output_filename=output_filename,
            file_size_bytes=file_size,
            sha256_checksum=sha256_value,
            task_status=status_raw,
            seeding_enabled=should_seed,
            completed_at=completed_at,
        )


@dataclass(frozen=True)
class HandshakeChallenge:
    link_id: str
    tenant_id: str
    peer_org_id: str
    peer_endpoint: str
    challenge_nonce: str
    server_signature: str
    offered_capabilities: dict[str, Any]
    expires_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "link_id": self.link_id,
            "tenant_id": self.tenant_id,
            "peer_org_id": self.peer_org_id,
            "peer_endpoint": self.peer_endpoint,
            "challenge_nonce": self.challenge_nonce,
            "server_signature": self.server_signature,
            "offered_capabilities": self.offered_capabilities,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class HandshakeResult:
    link_id: str
    tenant_id: str
    peer_org_id: str
    peer_endpoint: str
    status: str
    trust_fingerprint: str
    negotiated_capabilities: dict[str, Any]
    negotiation_latency_ms: float
    sla_met: bool
    degraded: bool
    expires_at: str
    error_envelope: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "link_id": self.link_id,
            "tenant_id": self.tenant_id,
            "peer_org_id": self.peer_org_id,
            "peer_endpoint": self.peer_endpoint,
            "status": self.status,
            "trust_fingerprint": self.trust_fingerprint,
            "negotiated_capabilities": self.negotiated_capabilities,
            "negotiation_latency_ms": round(self.negotiation_latency_ms, 3),
            "sla_met": self.sla_met,
            "degraded": self.degraded,
            "expires_at": self.expires_at,
        }
        if self.error_envelope is not None:
            payload["error"] = self.error_envelope
        return payload


@dataclass(frozen=True)
class MarketplaceListing:
    listing_id: str
    tenant_id: str
    title: str
    description: str
    license_spdx: str
    content_manifest_sha256: str
    manifest: list[dict[str, Any]]
    pricing_tier: str
    quota_limit: int
    visibility: str
    allowed_peer_orgs: list[str]
    task_bridge: dict[str, Any] | None
    status: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "listing_id": self.listing_id,
            "tenant_id": self.tenant_id,
            "title": self.title,
            "description": self.description,
            "license_spdx": self.license_spdx,
            "content_manifest_sha256": self.content_manifest_sha256,
            "manifest": self.manifest,
            "pricing_tier": self.pricing_tier,
            "quota_limit": self.quota_limit,
            "visibility": self.visibility,
            "allowed_peer_orgs": self.allowed_peer_orgs,
            "task_bridge": self.task_bridge,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class ShareGrant:
    grant_id: str
    tenant_id: str
    listing_id: str
    link_id: str
    grantee_org_id: str
    scopes: list[str]
    access_token: str | None
    token_hash: str
    status: str
    expires_at: str
    revoked_at: str | None
    revocation_reason: str | None
    created_at: str
    updated_at: str

    def to_dict(self, *, include_token: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "grant_id": self.grant_id,
            "tenant_id": self.tenant_id,
            "listing_id": self.listing_id,
            "link_id": self.link_id,
            "grantee_org_id": self.grantee_org_id,
            "scopes": self.scopes,
            "token_hash": self.token_hash,
            "status": self.status,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_token and self.access_token is not None:
            payload["access_token"] = self.access_token
        return payload


@dataclass(frozen=True)
class TokenVerificationResult:
    valid: bool
    reason: str
    grant_id: str | None = None
    listing_id: str | None = None
    tenant_id: str | None = None
    grantee_org_id: str | None = None
    scopes: list[str] = field(default_factory=list)
    expires_at: str | None = None
    degraded: bool = False
    error_envelope: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "valid": self.valid,
            "reason": self.reason,
            "grant_id": self.grant_id,
            "listing_id": self.listing_id,
            "tenant_id": self.tenant_id,
            "grantee_org_id": self.grantee_org_id,
            "scopes": self.scopes,
            "expires_at": self.expires_at,
            "degraded": self.degraded,
        }
        if self.error_envelope is not None:
            payload["error"] = self.error_envelope
        return payload


# ---------------------------------------------------------------------------
# [SES-1] R22 ReBAC Policy Engine (Fail-Closed)
# ---------------------------------------------------------------------------


_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "federation_admin": frozenset(
        {
            "federation:handshake",
            "federation:read",
            "marketplace:publish",
            "marketplace:discover",
            "share:grant",
            "share:revoke",
            "share:verify",
        }
    ),
    "marketplace_publisher": frozenset(
        {
            "federation:read",
            "marketplace:publish",
            "marketplace:discover",
            "share:grant",
            "share:revoke",
            "share:verify",
        }
    ),
    "marketplace_consumer": frozenset(
        {
            "federation:read",
            "marketplace:discover",
            "share:verify",
        }
    ),
}


class ReBACPolicyEngine:
    """Fail-closed Relationship-Based Access Control (R22) policy engine."""

    def __init__(self) -> None:
        self._actor_roles: dict[tuple[str, str], set[str]] = {}
        self._relations: set[tuple[str, str, str, str]] = set()

    def grant_role(self, tenant_id: str, actor_id: str, role: str) -> None:
        if role not in _ROLE_PERMISSIONS:
            raise ReBACAuthorizationError(
                f"Unknown ReBAC role: {role}",
                details={"role": role},
            )
        key = (tenant_id, actor_id)
        if key not in self._actor_roles:
            self._actor_roles[key] = set()
        self._actor_roles[key].add(role)

    def revoke_role(self, tenant_id: str, actor_id: str, role: str) -> None:
        roles = self._actor_roles.get((tenant_id, actor_id))
        if roles is not None:
            roles.discard(role)

    def grant_relation(
        self,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_id: str = "*",
    ) -> None:
        self._relations.add((tenant_id, actor_id, action, resource_id))

    def is_allowed(
        self,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_id: str = "*",
    ) -> bool:
        if not tenant_id or not actor_id:
            return False
        if (tenant_id, actor_id, action, resource_id) in self._relations:
            return True
        if (tenant_id, actor_id, action, "*") in self._relations:
            return True
        roles = self._actor_roles.get((tenant_id, actor_id))
        if roles is not None:
            for role in roles:
                if action in _ROLE_PERMISSIONS.get(role, frozenset()):
                    return True
        return False

    def enforce(
        self,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_id: str = "*",
    ) -> None:
        if not self.is_allowed(tenant_id, actor_id, action, resource_id):
            raise ReBACAuthorizationError(
                f"Actor '{actor_id}' is not authorized for '{action}' in tenant '{tenant_id}'.",
                details={
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "action": action,
                    "resource_id": resource_id,
                },
            )


# ---------------------------------------------------------------------------
# [SES-2] Circuit Breaker, Jittered Retry & Offline Trust Cache
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Three-state circuit breaker protecting upstream R08/R22 & peer calls."""

    def __init__(
        self,
        *,
        name: str,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
    ) -> None:
        self.name = name
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_s = max(0.01, recovery_timeout_s)
        self._state: str = "closed"
        self._failure_count: int = 0
        self._opened_at: float = 0.0
        self._total_trips: int = 0

    @property
    def state(self) -> str:
        if self._state == "open":
            if (time.monotonic() - self._opened_at) >= self.recovery_timeout_s:
                self._state = "half_open"
        return self._state

    @property
    def total_trips(self) -> int:
        return self._total_trips

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = "closed"

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self.failure_threshold:
            if self._state != "open":
                self._total_trips += 1
            self._state = "open"
            self._opened_at = time.monotonic()

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state,
            "failure_count": self._failure_count,
            "failure_threshold": self.failure_threshold,
            "total_trips": self._total_trips,
        }


@dataclass(frozen=True)
class JitteredRetryPolicy:
    """Bounded exponential backoff with full jitter to stay within <500ms SLA."""

    max_attempts: int = 3
    base_delay_ms: float = 5.0
    max_delay_ms: float = 40.0

    def compute_delay_seconds(self, attempt_index: int) -> float:
        exp_ms = min(self.max_delay_ms, self.base_delay_ms * (2**attempt_index))
        jittered_ms = random.uniform(0.0, exp_ms)
        return jittered_ms / 1000.0


@dataclass(frozen=True)
class CachedTrustEntry:
    tenant_id: str
    peer_org_id: str
    trust_fingerprint: str
    negotiated_capabilities: dict[str, Any]
    cached_at: float
    ttl_seconds: float

    def is_valid(self) -> bool:
        return (time.monotonic() - self.cached_at) < self.ttl_seconds


class OfflineTrustCache:
    """In-memory bounded trust & capability cache for <500ms degraded fallback."""

    def __init__(self, *, default_ttl_seconds: float = 300.0) -> None:
        self._default_ttl_seconds = default_ttl_seconds
        self._entries: dict[tuple[str, str], CachedTrustEntry] = {}

    def put(
        self,
        *,
        tenant_id: str,
        peer_org_id: str,
        trust_fingerprint: str,
        negotiated_capabilities: dict[str, Any],
        ttl_seconds: float | None = None,
    ) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds
        self._entries[(tenant_id, peer_org_id)] = CachedTrustEntry(
            tenant_id=tenant_id,
            peer_org_id=peer_org_id,
            trust_fingerprint=trust_fingerprint,
            negotiated_capabilities=dict(negotiated_capabilities),
            cached_at=time.monotonic(),
            ttl_seconds=ttl,
        )

    def get(self, tenant_id: str, peer_org_id: str) -> CachedTrustEntry | None:
        entry = self._entries.get((tenant_id, peer_org_id))
        if entry is None:
            return None
        if not entry.is_valid():
            self._entries.pop((tenant_id, peer_org_id), None)
            return None
        return entry

    def invalidate(self, tenant_id: str, peer_org_id: str) -> None:
        self._entries.pop((tenant_id, peer_org_id), None)

    def size(self) -> int:
        return len(self._entries)


# ---------------------------------------------------------------------------
# [SES-3] Signed CloudEvents 1.0 Emitter
# ---------------------------------------------------------------------------


class CloudEventEmitter:
    """Emits signed CloudEvents 1.0 envelopes with SHA-256 integrity hashes."""

    def __init__(
        self,
        *,
        signing_key: str,
        max_history: int = 500,
    ) -> None:
        if not signing_key:
            raise ValueError("signing_key must be non-empty.")
        self._signing_key = signing_key
        self._max_history = max(1, max_history)
        self._events: list[dict[str, Any]] = []
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []

    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        self._subscribers.append(callback)

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)

    def emit(
        self,
        *,
        event_kind: str,
        tenant_id: str,
        subject: str,
        correlation_id: str,
        peer_org_id: str | None = None,
        link_id: str | None = None,
        listing_id: str | None = None,
        grant_id: str | None = None,
        negotiation_latency_ms: float | None = None,
        degraded_mode: bool = False,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if event_kind not in CLOUDEVENT_KINDS:
            raise ValueError(f"Unsupported CloudEvent kind: {event_kind}")

        event_id = f"evt-{uuid.uuid4().hex}"
        event_time = _iso_utc(_utc_now())
        data_payload: dict[str, Any] = {
            "event_kind": event_kind,
            "feature_id": FEATURE_ID,
            "owner": CANONICAL_OWNER,
            "tenant_id": tenant_id,
            "peer_org_id": peer_org_id,
            "link_id": link_id,
            "listing_id": listing_id,
            "grant_id": grant_id,
            "negotiation_latency_ms": (
                round(negotiation_latency_ms, 3)
                if negotiation_latency_ms is not None
                else None
            ),
            "degraded_mode": degraded_mode,
            "error_code": error_code,
            "details": details if details is not None else {},
        }
        integrity_hash = _sha256_hex(_canonical_json(data_payload))
        signature = self._sign_envelope(
            event_id=event_id,
            source=CLOUDEVENT_SOURCE,
            event_type=CLOUDEVENT_TYPE,
            event_time=event_time,
            correlation_id=correlation_id,
            tenant_id=tenant_id,
            integrity_hash=integrity_hash,
        )
        envelope: dict[str, Any] = {
            "specversion": CLOUDEVENT_SPEC_VERSION,
            "id": event_id,
            "source": CLOUDEVENT_SOURCE,
            "type": CLOUDEVENT_TYPE,
            "subject": subject,
            "time": event_time,
            "datacontenttype": "application/json",
            "correlationid": correlation_id,
            "tenantid": tenant_id,
            "integrityhash": integrity_hash,
            "signature": signature,
            "data": data_payload,
        }
        self._events.append(envelope)
        if len(self._events) > self._max_history:
            self._events = self._events[-self._max_history :]
        for subscriber in self._subscribers:
            subscriber(envelope)
        return envelope

    def verify_event(self, envelope: Mapping[str, Any]) -> bool:
        """Verify both SHA-256 data integrity hash and HMAC-SHA256 signature."""
        data = envelope.get("data")
        if not isinstance(data, Mapping):
            return False
        expected_hash = _sha256_hex(_canonical_json(data))
        provided_hash = str(envelope.get("integrityhash", ""))
        if not hmac.compare_digest(expected_hash, provided_hash):
            return False
        expected_sig = self._sign_envelope(
            event_id=str(envelope.get("id", "")),
            source=str(envelope.get("source", "")),
            event_type=str(envelope.get("type", "")),
            event_time=str(envelope.get("time", "")),
            correlation_id=str(envelope.get("correlationid", "")),
            tenant_id=str(envelope.get("tenantid", "")),
            integrity_hash=provided_hash,
        )
        provided_sig = str(envelope.get("signature", ""))
        return hmac.compare_digest(expected_sig, provided_sig)

    def _sign_envelope(
        self,
        *,
        event_id: str,
        source: str,
        event_type: str,
        event_time: str,
        correlation_id: str,
        tenant_id: str,
        integrity_hash: str,
    ) -> str:
        material = (
            f"{event_id}:{source}:{event_type}:{event_time}:"
            f"{correlation_id}:{tenant_id}:{integrity_hash}"
        ).encode("utf-8")
        return hmac.new(
            self._signing_key.encode("utf-8"),
            material,
            hashlib.sha256,
        ).hexdigest()


# ---------------------------------------------------------------------------
# SQLite Persistence Layer (WAL Mode, Parameterized SQL)
# ---------------------------------------------------------------------------


class FederationSQLiteStore:
    """Tenant-isolated SQLite persistence for R13-F37 federation & marketplace."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path_str = str(db_path)
        self._is_memory = self._db_path_str == ":memory:"
        self._memory_conn: sqlite3.Connection | None = None
        if not self._is_memory:
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        else:
            self._memory_conn = sqlite3.connect(":memory:")
            self._memory_conn.row_factory = sqlite3.Row
        self._init_schema()

    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
            return

        conn = sqlite3.connect(self._db_path_str, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_ecosystem_federation_links_f37 (
                    link_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    peer_org_id TEXT NOT NULL,
                    peer_endpoint TEXT NOT NULL,
                    negotiated_capabilities_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    trust_fingerprint TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f37_links_tenant_peer
                ON supervideodownloader_ecosystem_federation_links_f37 (tenant_id, peer_org_id)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f37_links_tenant_status
                ON supervideodownloader_ecosystem_federation_links_f37 (tenant_id, status)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_ecosystem_marketplace_listings_f37 (
                    listing_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    license_spdx TEXT NOT NULL,
                    content_manifest_sha256 TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    pricing_tier TEXT NOT NULL,
                    quota_limit INTEGER NOT NULL,
                    visibility TEXT NOT NULL,
                    allowed_peer_orgs_json TEXT NOT NULL,
                    task_bridge_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f37_listings_tenant_status
                ON supervideodownloader_ecosystem_marketplace_listings_f37 (tenant_id, status)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_ecosystem_share_grants_f37 (
                    grant_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    listing_id TEXT NOT NULL,
                    link_id TEXT NOT NULL,
                    grantee_org_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    revocation_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f37_grants_tenant_status
                ON supervideodownloader_ecosystem_share_grants_f37 (tenant_id, status)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS supervideodownloader_ecosystem_share_audit_f37 (
                    audit_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def get_journal_mode(self) -> str:
        with self._connection() as conn:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row is not None else "unknown"

    # --- Federation Link Operations ---

    def insert_link(
        self,
        *,
        link_id: str,
        tenant_id: str,
        peer_org_id: str,
        peer_endpoint: str,
        negotiated_capabilities: dict[str, Any],
        status: str,
        trust_fingerprint: str,
        expires_at: str,
        now_iso: str,
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ecosystem_federation_links_f37 (
                    link_id, tenant_id, peer_org_id, peer_endpoint,
                    negotiated_capabilities_json, status, trust_fingerprint,
                    expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    link_id,
                    tenant_id,
                    peer_org_id,
                    peer_endpoint,
                    _canonical_json(negotiated_capabilities),
                    status,
                    trust_fingerprint,
                    expires_at,
                    now_iso,
                    now_iso,
                ),
            )

    def update_link(
        self,
        *,
        link_id: str,
        tenant_id: str,
        negotiated_capabilities: dict[str, Any],
        status: str,
        trust_fingerprint: str,
        expires_at: str,
        updated_at: str,
    ) -> bool:
        with self._connection() as conn:
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_ecosystem_federation_links_f37
                SET negotiated_capabilities_json = ?,
                    status = ?,
                    trust_fingerprint = ?,
                    expires_at = ?,
                    updated_at = ?
                WHERE link_id = ? AND tenant_id = ?
                """,
                (
                    _canonical_json(negotiated_capabilities),
                    status,
                    trust_fingerprint,
                    expires_at,
                    updated_at,
                    link_id,
                    tenant_id,
                ),
            )
            return cursor.rowcount > 0

    def get_link_raw(self, link_id: str) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ecosystem_federation_links_f37
                WHERE link_id = ?
                """,
                (link_id,),
            ).fetchone()
            return self._row_to_link(row) if row is not None else None

    def list_links_for_tenant(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connection() as conn:
            if status is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_ecosystem_federation_links_f37
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_ecosystem_federation_links_f37
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
            return [self._row_to_link(r) for r in rows]

    @staticmethod
    def _row_to_link(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "link_id": row["link_id"],
            "tenant_id": row["tenant_id"],
            "peer_org_id": row["peer_org_id"],
            "peer_endpoint": row["peer_endpoint"],
            "negotiated_capabilities": json.loads(row["negotiated_capabilities_json"]),
            "status": row["status"],
            "trust_fingerprint": row["trust_fingerprint"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- Marketplace Listing Operations ---

    def insert_listing(self, listing: MarketplaceListing) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ecosystem_marketplace_listings_f37 (
                    listing_id, tenant_id, title, description, license_spdx,
                    content_manifest_sha256, manifest_json, pricing_tier, quota_limit,
                    visibility, allowed_peer_orgs_json, task_bridge_json,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    listing.listing_id,
                    listing.tenant_id,
                    listing.title,
                    listing.description,
                    listing.license_spdx,
                    listing.content_manifest_sha256,
                    _canonical_json(listing.manifest),
                    listing.pricing_tier,
                    listing.quota_limit,
                    listing.visibility,
                    _canonical_json(listing.allowed_peer_orgs),
                    _canonical_json(listing.task_bridge),
                    listing.status,
                    listing.created_at,
                    listing.updated_at,
                ),
            )

    def get_listing_raw(self, listing_id: str) -> MarketplaceListing | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ecosystem_marketplace_listings_f37
                WHERE listing_id = ?
                """,
                (listing_id,),
            ).fetchone()
            return self._row_to_listing(row) if row is not None else None

    def list_all_listings(
        self,
        *,
        owner_tenant_id: str | None = None,
        pricing_tier: str | None = None,
        license_spdx: str | None = None,
    ) -> list[MarketplaceListing]:
        clauses: list[str] = []
        params: list[Any] = []
        if owner_tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(owner_tenant_id)
        if pricing_tier is not None:
            clauses.append("pricing_tier = ?")
            params.append(pricing_tier)
        if license_spdx is not None:
            clauses.append("license_spdx = ?")
            params.append(license_spdx)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            "SELECT * FROM supervideodownloader_ecosystem_marketplace_listings_f37 "
            f"{where_sql} ORDER BY created_at DESC"
        )
        with self._connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [self._row_to_listing(r) for r in rows]

    @staticmethod
    def _row_to_listing(row: sqlite3.Row) -> MarketplaceListing:
        return MarketplaceListing(
            listing_id=row["listing_id"],
            tenant_id=row["tenant_id"],
            title=row["title"],
            description=row["description"],
            license_spdx=row["license_spdx"],
            content_manifest_sha256=row["content_manifest_sha256"],
            manifest=json.loads(row["manifest_json"]),
            pricing_tier=row["pricing_tier"],
            quota_limit=int(row["quota_limit"]),
            visibility=row["visibility"],
            allowed_peer_orgs=json.loads(row["allowed_peer_orgs_json"]),
            task_bridge=json.loads(row["task_bridge_json"]),
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # --- Share Grant Operations ---

    def insert_grant(self, grant: ShareGrant) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ecosystem_share_grants_f37 (
                    grant_id, tenant_id, listing_id, link_id, grantee_org_id,
                    scopes_json, token_hash, status, expires_at,
                    revoked_at, revocation_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant.grant_id,
                    grant.tenant_id,
                    grant.listing_id,
                    grant.link_id,
                    grant.grantee_org_id,
                    _canonical_json(grant.scopes),
                    grant.token_hash,
                    grant.status,
                    grant.expires_at,
                    grant.revoked_at,
                    grant.revocation_reason,
                    grant.created_at,
                    grant.updated_at,
                ),
            )

    def get_grant_raw(self, grant_id: str) -> ShareGrant | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ecosystem_share_grants_f37
                WHERE grant_id = ?
                """,
                (grant_id,),
            ).fetchone()
            return self._row_to_grant(row) if row is not None else None

    def get_grant_by_token_hash(self, token_hash: str) -> ShareGrant | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ecosystem_share_grants_f37
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            return self._row_to_grant(row) if row is not None else None

    def revoke_grant(
        self,
        *,
        grant_id: str,
        tenant_id: str,
        reason: str,
        revoked_at: str,
    ) -> bool:
        with self._connection() as conn:
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_ecosystem_share_grants_f37
                SET status = 'revoked',
                    revoked_at = ?,
                    revocation_reason = ?,
                    updated_at = ?
                WHERE grant_id = ? AND tenant_id = ?
                """,
                (revoked_at, reason, revoked_at, grant_id, tenant_id),
            )
            return cursor.rowcount > 0

    @staticmethod
    def _row_to_grant(row: sqlite3.Row) -> ShareGrant:
        return ShareGrant(
            grant_id=row["grant_id"],
            tenant_id=row["tenant_id"],
            listing_id=row["listing_id"],
            link_id=row["link_id"],
            grantee_org_id=row["grantee_org_id"],
            scopes=json.loads(row["scopes_json"]),
            access_token=None,
            token_hash=row["token_hash"],
            status=row["status"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
            revocation_reason=row["revocation_reason"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # --- Audit Trail & Counts ---

    def insert_audit(
        self,
        *,
        tenant_id: str,
        action: str,
        actor_id: str,
        resource_id: str,
        outcome: str,
        correlation_id: str,
        metadata: dict[str, Any],
    ) -> str:
        audit_id = f"aud-{uuid.uuid4().hex}"
        now_iso = _iso_utc(_utc_now())
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ecosystem_share_audit_f37 (
                    audit_id, tenant_id, action, actor_id, resource_id,
                    outcome, correlation_id, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    tenant_id,
                    action,
                    actor_id,
                    resource_id,
                    outcome,
                    correlation_id,
                    _canonical_json(metadata),
                    now_iso,
                ),
            )
        return audit_id

    def list_audit_for_tenant(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_ecosystem_share_audit_f37
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "audit_id": r["audit_id"],
                    "tenant_id": r["tenant_id"],
                    "action": r["action"],
                    "actor_id": r["actor_id"],
                    "resource_id": r["resource_id"],
                    "outcome": r["outcome"],
                    "correlation_id": r["correlation_id"],
                    "metadata": json.loads(r["metadata_json"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def count_records(self) -> dict[str, int]:
        with self._connection() as conn:
            links = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_ecosystem_federation_links_f37"
            ).fetchone()[0]
            listings = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_ecosystem_marketplace_listings_f37"
            ).fetchone()[0]
            grants = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_ecosystem_share_grants_f37"
            ).fetchone()[0]
            audits = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_ecosystem_share_audit_f37"
            ).fetchone()[0]
            return {
                "federation_links": int(links),
                "marketplace_listings": int(listings),
                "share_grants": int(grants),
                "audit_entries": int(audits),
            }


# ---------------------------------------------------------------------------
# Main R13-F37 Federation & Data Marketplace Adapter
# ---------------------------------------------------------------------------


UpstreamHook = Callable[[dict[str, Any]], bool | Awaitable[bool]]


class CrossOrgFederatedSharingDataMarketplaceAdapter:
    """Core adapter implementing Feature R13-F37."""

    def __init__(
        self,
        *,
        db_path: str | Path = ":memory:",
        signing_key: str | None = None,
        policy_engine: ReBACPolicyEngine | None = None,
        event_emitter: CloudEventEmitter | None = None,
        trust_cache: OfflineTrustCache | None = None,
        retry_policy: JitteredRetryPolicy | None = None,
        r08_vault_verifier: UpstreamHook | None = None,
        r22_policy_verifier: UpstreamHook | None = None,
        peer_verifier: UpstreamHook | None = None,
        circuit_failure_threshold: int = 3,
        circuit_recovery_timeout_s: float = 30.0,
    ) -> None:
        self._signing_key = signing_key if signing_key is not None else secrets.token_hex(32)
        self._store = FederationSQLiteStore(db_path)
        self._policy = policy_engine if policy_engine is not None else ReBACPolicyEngine()
        self._emitter = (
            event_emitter
            if event_emitter is not None
            else CloudEventEmitter(signing_key=self._signing_key)
        )
        self._trust_cache = trust_cache if trust_cache is not None else OfflineTrustCache()
        self._retry_policy = (
            retry_policy if retry_policy is not None else JitteredRetryPolicy()
        )
        self._r08_vault_verifier = r08_vault_verifier
        self._r22_policy_verifier = r22_policy_verifier
        self._peer_verifier = peer_verifier

        self._breakers: dict[str, CircuitBreaker] = {
            "R08": CircuitBreaker(
                name="R08",
                failure_threshold=circuit_failure_threshold,
                recovery_timeout_s=circuit_recovery_timeout_s,
            ),
            "R22": CircuitBreaker(
                name="R22",
                failure_threshold=circuit_failure_threshold,
                recovery_timeout_s=circuit_recovery_timeout_s,
            ),
            "PEER": CircuitBreaker(
                name="PEER",
                failure_threshold=circuit_failure_threshold,
                recovery_timeout_s=circuit_recovery_timeout_s,
            ),
        }

        self._pending_challenges: dict[str, dict[str, Any]] = {}
        self._revoked_token_hashes: set[str] = set()
        self._handshake_latencies_ms: list[float] = []
        self._fallback_latencies_ms: list[float] = []
        self._fallback_count: int = 0

    @property
    def policy_engine(self) -> ReBACPolicyEngine:
        return self._policy

    @property
    def event_emitter(self) -> CloudEventEmitter:
        return self._emitter

    @property
    def trust_cache(self) -> OfflineTrustCache:
        return self._trust_cache

    @property
    def store(self) -> FederationSQLiteStore:
        return self._store

    def close(self) -> None:
        self._store.close()

    # --- Internal Upstream Resilience Wrapper ([SES-2]) ---

    async def _invoke_upstream(
        self,
        provider: str,
        hook: UpstreamHook | None,
        context_payload: dict[str, Any],
    ) -> tuple[bool, str | None]:
        """Execute an optional upstream provider check with circuit breaker + jittered retry.

        Returns (True, None) on success or when no external hook is configured,
        or (False, error_reason) when upstream fails or circuit is open.
        """
        if hook is None:
            return True, None

        breaker = self._breakers[provider]
        if not breaker.allow_request():
            return False, f"{provider} circuit breaker is open"

        last_error = f"{provider} verification returned false"
        for attempt in range(self._retry_policy.max_attempts):
            try:
                outcome = hook(context_payload)
                if inspect.isawaitable(outcome):
                    outcome = await outcome
                if outcome:
                    breaker.record_success()
                    return True, None
                last_error = f"{provider} rejected verification"
                breaker.record_failure()
            except Exception as exc:
                last_error = f"{provider} error: {exc}"
                breaker.record_failure()

            if not breaker.allow_request():
                break
            if attempt + 1 < self._retry_policy.max_attempts:
                await asyncio.sleep(self._retry_policy.compute_delay_seconds(attempt))

        return False, last_error

    # --- 1. Feature-Negotiated Capability Handshake ---

    async def initiate_handshake(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        peer_org_id: str,
        peer_endpoint: str,
        offered_versions: Sequence[str] | None = None,
        offered_ciphers: Sequence[str] | None = None,
        requested_scopes: Sequence[str] | None = None,
        rate_limit_rpm: int = 600,
        ttl_seconds: int = 3600,
        correlation_id: str | None = None,
    ) -> HandshakeChallenge:
        """Initiate a mutual challenge-response capability handshake."""
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        self._policy.enforce(tenant_id, actor_id, "federation:handshake", peer_org_id)

        clean_peer_org = _sanitize_text(peer_org_id, max_length=128)
        if not clean_peer_org or clean_peer_org == tenant_id:
            raise HandshakeError("peer_org_id must be a valid distinct partner organization ID.")

        validated_endpoint = validate_peer_endpoint(peer_endpoint)

        versions = (
            [v for v in offered_versions if v in SUPPORTED_PROTOCOL_VERSIONS]
            if offered_versions is not None
            else list(SUPPORTED_PROTOCOL_VERSIONS)
        )
        ciphers = (
            [c for c in offered_ciphers if c in SUPPORTED_CIPHERS]
            if offered_ciphers is not None
            else list(SUPPORTED_CIPHERS)
        )
        scopes = (
            sorted({s for s in requested_scopes if s in SUPPORTED_SCOPES})
            if requested_scopes is not None
            else sorted(SUPPORTED_SCOPES)
        )
        if not versions or not ciphers or not scopes:
            raise HandshakeError(
                "Handshake must offer at least one supported protocol version, cipher, and scope."
            )
        if rate_limit_rpm <= 0 or rate_limit_rpm > 100_000:
            raise HandshakeError("rate_limit_rpm must be between 1 and 100000.")
        if ttl_seconds <= 0 or ttl_seconds > 86_400 * 30:
            raise HandshakeError("ttl_seconds must be between 1 and 2592000.")

        link_id = f"lnk-{uuid.uuid4().hex}"
        challenge_nonce = secrets.token_hex(32)
        server_signature = compute_challenge_signature(
            self._signing_key,
            link_id=link_id,
            tenant_id=tenant_id,
            peer_org_id=clean_peer_org,
            challenge_nonce=challenge_nonce,
        )
        now = _utc_now()
        expires_at = _iso_utc(now + timedelta(seconds=ttl_seconds))
        offered_caps: dict[str, Any] = {
            "protocol_versions": versions,
            "ciphers": ciphers,
            "scopes": scopes,
            "rate_limit_rpm": rate_limit_rpm,
            "r08_vault_compatible": True,
        }

        self._store.insert_link(
            link_id=link_id,
            tenant_id=tenant_id,
            peer_org_id=clean_peer_org,
            peer_endpoint=validated_endpoint,
            negotiated_capabilities=offered_caps,
            status="pending",
            trust_fingerprint="pending",
            expires_at=expires_at,
            now_iso=_iso_utc(now),
        )
        self._pending_challenges[link_id] = {
            "tenant_id": tenant_id,
            "peer_org_id": clean_peer_org,
            "peer_endpoint": validated_endpoint,
            "challenge_nonce": challenge_nonce,
            "offered_capabilities": offered_caps,
            "ttl_seconds": ttl_seconds,
            "created_at": time.monotonic(),
        }
        self._store.insert_audit(
            tenant_id=tenant_id,
            action="federation:handshake_initiate",
            actor_id=actor_id,
            resource_id=link_id,
            outcome="pending",
            correlation_id=corr_id,
            metadata={"peer_org_id": clean_peer_org, "peer_endpoint": validated_endpoint},
        )
        return HandshakeChallenge(
            link_id=link_id,
            tenant_id=tenant_id,
            peer_org_id=clean_peer_org,
            peer_endpoint=validated_endpoint,
            challenge_nonce=challenge_nonce,
            server_signature=server_signature,
            offered_capabilities=offered_caps,
            expires_at=expires_at,
        )

    async def complete_handshake(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        link_id: str,
        peer_org_id: str,
        peer_shared_secret: str,
        peer_signature: str,
        peer_versions: Sequence[str] | None = None,
        peer_ciphers: Sequence[str] | None = None,
        peer_scopes: Sequence[str] | None = None,
        peer_rate_limit_rpm: int = 600,
        correlation_id: str | None = None,
    ) -> HandshakeResult:
        """Complete mutual capability negotiation with <50ms SLA and <500ms fallback."""
        start_ns = time.perf_counter_ns()
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        self._policy.enforce(tenant_id, actor_id, "federation:handshake", link_id)

        link = self._store.get_link_raw(link_id)
        if link is None:
            raise HandshakeError("Federation link not found.", status_code=404)
        if link["tenant_id"] != tenant_id:
            raise TenantIsolationError(
                "Cross-tenant access to federation link is prohibited.",
                details={"link_id": link_id, "tenant_id": tenant_id},
            )
        if link["peer_org_id"] != peer_org_id:
            raise HandshakeError("peer_org_id does not match pending federation link.")

        pending = self._pending_challenges.get(link_id)
        if pending is None or link["status"] != "pending":
            raise HandshakeError("No pending challenge found for this federation link.")

        offered = pending["offered_capabilities"]
        effective_versions = (
            list(peer_versions) if peer_versions is not None else list(SUPPORTED_PROTOCOL_VERSIONS)
        )
        effective_ciphers = (
            list(peer_ciphers) if peer_ciphers is not None else list(SUPPORTED_CIPHERS)
        )
        effective_scopes = (
            list(peer_scopes) if peer_scopes is not None else list(offered["scopes"])
        )

        # Negotiate highest-priority common protocol version, R08 cipher, scopes, and rate limit
        chosen_version = next(
            (v for v in offered["protocol_versions"] if v in effective_versions),
            None,
        )
        chosen_cipher = next(
            (c for c in offered["ciphers"] if c in effective_ciphers),
            None,
        )
        chosen_scopes = sorted(set(offered["scopes"]).intersection(effective_scopes))
        if chosen_version is None or chosen_cipher is None or not chosen_scopes:
            raise HandshakeError(
                "Capability negotiation failed: no compatible version, cipher, or scope intersection."
            )

        expected_peer_sig = compute_challenge_signature(
            peer_shared_secret,
            link_id=link_id,
            tenant_id=tenant_id,
            peer_org_id=peer_org_id,
            challenge_nonce=pending["challenge_nonce"],
            negotiated_cipher=chosen_cipher,
        )
        if not hmac.compare_digest(expected_peer_sig, peer_signature):
            raise HandshakeError(
                "Peer challenge-response signature verification failed.",
                status_code=401,
            )

        negotiated_rpm = min(int(offered["rate_limit_rpm"]), max(1, int(peer_rate_limit_rpm)))
        negotiated_caps: dict[str, Any] = {
            "protocol_version": chosen_version,
            "cipher": chosen_cipher,
            "r08_vault_compatible": chosen_cipher in SUPPORTED_CIPHERS,
            "scopes": chosen_scopes,
            "rate_limit_rpm": negotiated_rpm,
        }
        trust_fingerprint = _sha256_hex(
            f"{tenant_id}:{peer_org_id}:{link['peer_endpoint']}:{chosen_cipher}:{_sha256_hex(peer_shared_secret)}"
        )

        # Verify upstream R08 / R22 / PEER hooks with [SES-2] circuit breaker & fallback
        upstream_ctx = {
            "tenant_id": tenant_id,
            "peer_org_id": peer_org_id,
            "link_id": link_id,
            "cipher": chosen_cipher,
            "scopes": chosen_scopes,
        }
        degraded = False
        error_envelope: dict[str, Any] | None = None
        for provider_name, hook in (
            ("R08", self._r08_vault_verifier),
            ("R22", self._r22_policy_verifier),
            ("PEER", self._peer_verifier),
        ):
            ok, fail_reason = await self._invoke_upstream(provider_name, hook, upstream_ctx)
            if not ok:
                cached = self._trust_cache.get(tenant_id, peer_org_id)
                fallback_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                self._fallback_latencies_ms.append(fallback_ms)
                self._fallback_count += 1
                self._emitter.emit(
                    event_kind="fallback_triggered",
                    tenant_id=tenant_id,
                    subject=f"federation-link/{link_id}",
                    correlation_id=corr_id,
                    peer_org_id=peer_org_id,
                    link_id=link_id,
                    negotiation_latency_ms=fallback_ms,
                    degraded_mode=True,
                    error_code=CORE_PROVIDER_UNAVAILABLE,
                    details={
                        "provider": provider_name,
                        "reason": fail_reason,
                        "cached_trust_available": cached is not None,
                        "fallback_sla_met": fallback_ms < FALLBACK_SLA_MS,
                    },
                )
                if cached is None:
                    raise ProviderUnavailableError(
                        f"Upstream {provider_name} unavailable and no offline cached trust exists.",
                        provider=provider_name,
                        details={"reason": fail_reason, "fallback_latency_ms": round(fallback_ms, 3)},
                    )
                degraded = True
                trust_fingerprint = cached.trust_fingerprint
                negotiated_caps = dict(cached.negotiated_capabilities)
                error_envelope = {
                    "code": CORE_PROVIDER_UNAVAILABLE,
                    "provider": provider_name,
                    "message": f"Degraded offline-cached trust fallback used because {provider_name} is unavailable.",
                    "reason": fail_reason,
                    "fallback_used": True,
                    "fallback_latency_ms": round(fallback_ms, 3),
                }
                break

        now = _utc_now()
        expires_at = _iso_utc(now + timedelta(seconds=int(pending["ttl_seconds"])))
        final_status = "degraded" if degraded else "active"
        self._store.update_link(
            link_id=link_id,
            tenant_id=tenant_id,
            negotiated_capabilities=negotiated_caps,
            status=final_status,
            trust_fingerprint=trust_fingerprint,
            expires_at=expires_at,
            updated_at=_iso_utc(now),
        )
        self._pending_challenges.pop(link_id, None)

        if not degraded:
            self._trust_cache.put(
                tenant_id=tenant_id,
                peer_org_id=peer_org_id,
                trust_fingerprint=trust_fingerprint,
                negotiated_capabilities=negotiated_caps,
            )

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        self._handshake_latencies_ms.append(elapsed_ms)
        sla_threshold = FALLBACK_SLA_MS if degraded else HANDSHAKE_SLA_MS
        sla_met = elapsed_ms < sla_threshold

        self._store.insert_audit(
            tenant_id=tenant_id,
            action="federation:handshake_complete",
            actor_id=actor_id,
            resource_id=link_id,
            outcome=final_status,
            correlation_id=corr_id,
            metadata={
                "peer_org_id": peer_org_id,
                "cipher": negotiated_caps["cipher"],
                "latency_ms": round(elapsed_ms, 3),
                "degraded": degraded,
            },
        )
        self._emitter.emit(
            event_kind="handshake_completed",
            tenant_id=tenant_id,
            subject=f"federation-link/{link_id}",
            correlation_id=corr_id,
            peer_org_id=peer_org_id,
            link_id=link_id,
            negotiation_latency_ms=elapsed_ms,
            degraded_mode=degraded,
            error_code=CORE_PROVIDER_UNAVAILABLE if degraded else None,
            details={
                "protocol_version": negotiated_caps["protocol_version"],
                "cipher": negotiated_caps["cipher"],
                "scopes": negotiated_caps["scopes"],
                "rate_limit_rpm": negotiated_caps["rate_limit_rpm"],
                "sla_met": sla_met,
            },
        )

        return HandshakeResult(
            link_id=link_id,
            tenant_id=tenant_id,
            peer_org_id=peer_org_id,
            peer_endpoint=link["peer_endpoint"],
            status=final_status,
            trust_fingerprint=trust_fingerprint,
            negotiated_capabilities=negotiated_caps,
            negotiation_latency_ms=elapsed_ms,
            sla_met=sla_met,
            degraded=degraded,
            expires_at=expires_at,
            error_envelope=error_envelope,
        )

    def get_link(self, *, tenant_id: str, actor_id: str, link_id: str) -> dict[str, Any]:
        """Retrieve a single federation link with strict tenant/IDOR isolation."""
        self._policy.enforce(tenant_id, actor_id, "federation:read", link_id)
        link = self._store.get_link_raw(link_id)
        if link is None:
            raise FederationError("Federation link not found.", code="NOT_FOUND", status_code=404)
        if link["tenant_id"] != tenant_id:
            raise TenantIsolationError(
                "Cross-tenant access to federation link is prohibited.",
                details={"link_id": link_id, "tenant_id": tenant_id},
            )
        return link

    def list_links(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """List all federation links scoped strictly to the requesting tenant."""
        self._policy.enforce(tenant_id, actor_id, "federation:read")
        return self._store.list_links_for_tenant(tenant_id, status=status)

    # --- 2. Cross-Org Data Marketplace & Zero-Knowledge Share Grants ---

    def publish_listing(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        title: str,
        description: str,
        license_spdx: str,
        manifest: Sequence[Mapping[str, Any]] | None = None,
        content_manifest_sha256: str | None = None,
        pricing_tier: str = "enterprise_l1",
        quota_limit: int = 1000,
        visibility: str = "federated",
        allowed_peer_orgs: Sequence[str] | None = None,
        task_bridge: TaskServiceShareBridge | None = None,
        correlation_id: str | None = None,
    ) -> MarketplaceListing:
        """Publish a sanitized dataset/media bundle listing to the data marketplace."""
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        self._policy.enforce(tenant_id, actor_id, "marketplace:publish")

        clean_title = _sanitize_text(title, max_length=160)
        clean_desc = _sanitize_text(description, max_length=2000)
        clean_license = _sanitize_text(license_spdx, max_length=64)
        if not clean_title:
            raise ShareGrantError("Listing title must be non-empty.")
        if not _SPDX_RE.match(clean_license):
            raise ShareGrantError("license_spdx must be a valid SPDX license identifier.")
        if pricing_tier not in VALID_PRICING_TIERS:
            raise ShareGrantError(f"Unsupported pricing_tier: {pricing_tier}")
        if visibility not in VALID_VISIBILITIES:
            raise ShareGrantError(f"Unsupported visibility: {visibility}")
        if quota_limit < 0:
            raise ShareGrantError("quota_limit cannot be negative.")

        manifest_items: list[dict[str, Any]] = []
        if manifest is not None:
            for item in manifest:
                manifest_items.append(dict(item))
        if task_bridge is not None:
            manifest_items.append(task_bridge.to_manifest_entry())
        if not manifest_items:
            raise ShareGrantError("Listing must include a content manifest or task_bridge entry.")

        computed_sha256 = _sha256_hex(_canonical_json(manifest_items))
        if content_manifest_sha256 is not None:
            provided = content_manifest_sha256.strip().lower()
            if not _SHA256_HEX_RE.match(provided):
                raise ShareGrantError("content_manifest_sha256 must be a 64-char lowercase hex SHA-256.")
            final_sha256 = provided
        else:
            final_sha256 = computed_sha256

        clean_peers = sorted(
            {_sanitize_text(p, max_length=128) for p in allowed_peer_orgs if _sanitize_text(p, max_length=128)}
            if allowed_peer_orgs is not None
            else set()
        )
        now_iso = _iso_utc(_utc_now())
        listing_id = f"lst-{uuid.uuid4().hex}"
        listing = MarketplaceListing(
            listing_id=listing_id,
            tenant_id=tenant_id,
            title=clean_title,
            description=clean_desc,
            license_spdx=clean_license,
            content_manifest_sha256=final_sha256,
            manifest=manifest_items,
            pricing_tier=pricing_tier,
            quota_limit=quota_limit,
            visibility=visibility,
            allowed_peer_orgs=clean_peers,
            task_bridge=task_bridge.to_dict() if task_bridge is not None else None,
            status="active",
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._store.insert_listing(listing)
        self._store.insert_audit(
            tenant_id=tenant_id,
            action="marketplace:publish",
            actor_id=actor_id,
            resource_id=listing_id,
            outcome="active",
            correlation_id=corr_id,
            metadata={"pricing_tier": pricing_tier, "visibility": visibility},
        )
        self._emitter.emit(
            event_kind="listing_published",
            tenant_id=tenant_id,
            subject=f"marketplace-listing/{listing_id}",
            correlation_id=corr_id,
            listing_id=listing_id,
            details={
                "title": clean_title,
                "license_spdx": clean_license,
                "content_manifest_sha256": final_sha256,
                "pricing_tier": pricing_tier,
                "visibility": visibility,
            },
        )
        return listing

    def discover_listings(
        self,
        *,
        requesting_tenant_id: str,
        actor_id: str,
        owner_tenant_id: str | None = None,
        pricing_tier: str | None = None,
        license_spdx: str | None = None,
    ) -> list[MarketplaceListing]:
        """Discover marketplace listings visible to the requesting tenant."""
        self._policy.enforce(requesting_tenant_id, actor_id, "marketplace:discover")
        candidates = self._store.list_all_listings(
            owner_tenant_id=owner_tenant_id,
            pricing_tier=pricing_tier,
            license_spdx=license_spdx,
        )
        visible: list[MarketplaceListing] = []
        for listing in candidates:
            if listing.tenant_id == requesting_tenant_id:
                visible.append(listing)
                continue
            if listing.status != "active":
                continue
            if listing.visibility == "federated":
                visible.append(listing)
            elif (
                listing.visibility == "partner_allowlist"
                and requesting_tenant_id in listing.allowed_peer_orgs
            ):
                visible.append(listing)
        return visible

    def grant_federated_share(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        listing_id: str,
        link_id: str,
        grantee_org_id: str,
        scopes: Sequence[str],
        ttl_seconds: int = 3600,
        correlation_id: str | None = None,
    ) -> ShareGrant:
        """Issue a signed, time-bounded zero-knowledge capability token for a listing."""
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        self._policy.enforce(tenant_id, actor_id, "share:grant", listing_id)

        listing = self._store.get_listing_raw(listing_id)
        if listing is None:
            raise ShareGrantError("Marketplace listing not found.", status_code=404)
        if listing.tenant_id != tenant_id:
            raise TenantIsolationError(
                "Cannot grant share for another tenant's marketplace listing.",
                details={"listing_id": listing_id, "tenant_id": tenant_id},
            )

        link = self._store.get_link_raw(link_id)
        if link is None:
            raise ShareGrantError("Federation link not found.", status_code=404)
        if link["tenant_id"] != tenant_id:
            raise TenantIsolationError(
                "Cannot grant share using another tenant's federation link.",
                details={"link_id": link_id, "tenant_id": tenant_id},
            )
        if link["status"] not in {"active", "degraded"}:
            raise ShareGrantError(f"Federation link is not active (status={link['status']}).")
        if _parse_iso_utc(link["expires_at"]) <= _utc_now():
            raise ShareGrantError("Federation link has expired.")
        if link["peer_org_id"] != grantee_org_id:
            raise ShareGrantError("grantee_org_id does not match the federation link peer_org_id.")

        requested_scopes = sorted(set(scopes))
        negotiated_scopes = set(link["negotiated_capabilities"].get("scopes", []))
        if not requested_scopes or not set(requested_scopes).issubset(negotiated_scopes):
            raise ShareGrantError(
                "Requested share scopes exceed the link's negotiated capabilities.",
                details={
                    "requested": requested_scopes,
                    "negotiated": sorted(negotiated_scopes),
                },
            )
        if ttl_seconds <= 0 or ttl_seconds > 86_400 * 7:
            raise ShareGrantError("ttl_seconds must be between 1 and 604800.")

        now = _utc_now()
        now_iso = _iso_utc(now)
        expires_at = _iso_utc(now + timedelta(seconds=ttl_seconds))
        grant_id = f"grt-{uuid.uuid4().hex}"

        token_claims = {
            "grant_id": grant_id,
            "tenant_id": tenant_id,
            "listing_id": listing_id,
            "link_id": link_id,
            "grantee_org_id": grantee_org_id,
            "scopes": requested_scopes,
            "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
            "nonce": secrets.token_hex(12),
        }
        access_token = self._sign_capability_token(token_claims)
        token_hash = _sha256_hex(access_token)

        grant = ShareGrant(
            grant_id=grant_id,
            tenant_id=tenant_id,
            listing_id=listing_id,
            link_id=link_id,
            grantee_org_id=grantee_org_id,
            scopes=requested_scopes,
            access_token=access_token,
            token_hash=token_hash,
            status="active",
            expires_at=expires_at,
            revoked_at=None,
            revocation_reason=None,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._store.insert_grant(grant)
        self._store.insert_audit(
            tenant_id=tenant_id,
            action="share:grant",
            actor_id=actor_id,
            resource_id=grant_id,
            outcome="active",
            correlation_id=corr_id,
            metadata={
                "listing_id": listing_id,
                "link_id": link_id,
                "grantee_org_id": grantee_org_id,
                "scopes": requested_scopes,
            },
        )
        self._emitter.emit(
            event_kind="share_granted",
            tenant_id=tenant_id,
            subject=f"share-grant/{grant_id}",
            correlation_id=corr_id,
            peer_org_id=grantee_org_id,
            link_id=link_id,
            listing_id=listing_id,
            grant_id=grant_id,
            details={"scopes": requested_scopes, "expires_at": expires_at},
        )
        return grant

    def revoke_federated_share(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        grant_id: str,
        reason: str = "revoked_by_owner",
        correlation_id: str | None = None,
    ) -> ShareGrant:
        """Instantly revoke a federated share grant with strict IDOR protection."""
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        self._policy.enforce(tenant_id, actor_id, "share:revoke", grant_id)

        grant = self._store.get_grant_raw(grant_id)
        if grant is None:
            raise ShareGrantError("Share grant not found.", status_code=404)
        if grant.tenant_id != tenant_id:
            raise TenantIsolationError(
                "Cross-tenant revocation of share grant is prohibited.",
                details={"grant_id": grant_id, "tenant_id": tenant_id},
            )

        clean_reason = _sanitize_text(reason, max_length=256) or "revoked_by_owner"
        revoked_at = _iso_utc(_utc_now())
        self._store.revoke_grant(
            grant_id=grant_id,
            tenant_id=tenant_id,
            reason=clean_reason,
            revoked_at=revoked_at,
        )
        self._revoked_token_hashes.add(grant.token_hash)

        updated = self._store.get_grant_raw(grant_id)
        assert updated is not None

        self._store.insert_audit(
            tenant_id=tenant_id,
            action="share:revoke",
            actor_id=actor_id,
            resource_id=grant_id,
            outcome="revoked",
            correlation_id=corr_id,
            metadata={"reason": clean_reason, "grantee_org_id": grant.grantee_org_id},
        )
        self._emitter.emit(
            event_kind="share_revoked",
            tenant_id=tenant_id,
            subject=f"share-grant/{grant_id}",
            correlation_id=corr_id,
            peer_org_id=grant.grantee_org_id,
            link_id=grant.link_id,
            listing_id=grant.listing_id,
            grant_id=grant_id,
            details={"reason": clean_reason, "revoked_at": revoked_at},
        )
        return updated

    def verify_access_token(
        self,
        *,
        access_token: str,
        requesting_org_id: str,
        required_scope: str,
        correlation_id: str | None = None,
    ) -> TokenVerificationResult:
        """Verify a signed federated capability token, revocation state, and scope."""
        corr_id = correlation_id if correlation_id is not None else f"corr-{uuid.uuid4().hex}"
        claims = self._decode_and_verify_capability_token(access_token)
        if claims is None:
            return TokenVerificationResult(valid=False, reason="invalid_signature_or_format")

        token_hash = _sha256_hex(access_token)
        if token_hash in self._revoked_token_hashes:
            return TokenVerificationResult(
                valid=False,
                reason="token_revoked",
                grant_id=str(claims.get("grant_id")),
                listing_id=str(claims.get("listing_id")),
                tenant_id=str(claims.get("tenant_id")),
                grantee_org_id=str(claims.get("grantee_org_id")),
            )

        grant = self._store.get_grant_by_token_hash(token_hash)
        if grant is None:
            return TokenVerificationResult(valid=False, reason="grant_not_found")
        if grant.status != "active":
            return TokenVerificationResult(
                valid=False,
                reason=f"grant_{grant.status}",
                grant_id=grant.grant_id,
                listing_id=grant.listing_id,
                tenant_id=grant.tenant_id,
                grantee_org_id=grant.grantee_org_id,
            )
        if _parse_iso_utc(grant.expires_at) <= _utc_now():
            return TokenVerificationResult(
                valid=False,
                reason="token_expired",
                grant_id=grant.grant_id,
                listing_id=grant.listing_id,
                tenant_id=grant.tenant_id,
                grantee_org_id=grant.grantee_org_id,
                expires_at=grant.expires_at,
            )
        if grant.grantee_org_id != requesting_org_id:
            return TokenVerificationResult(
                valid=False,
                reason="grantee_org_mismatch",
                grant_id=grant.grant_id,
                listing_id=grant.listing_id,
                tenant_id=grant.tenant_id,
                grantee_org_id=grant.grantee_org_id,
            )
        if required_scope not in grant.scopes:
            return TokenVerificationResult(
                valid=False,
                reason="insufficient_scope",
                grant_id=grant.grant_id,
                listing_id=grant.listing_id,
                tenant_id=grant.tenant_id,
                grantee_org_id=grant.grantee_org_id,
                scopes=grant.scopes,
            )

        self._store.insert_audit(
            tenant_id=grant.tenant_id,
            action="share:verify",
            actor_id=requesting_org_id,
            resource_id=grant.grant_id,
            outcome="verified",
            correlation_id=corr_id,
            metadata={"required_scope": required_scope, "listing_id": grant.listing_id},
        )
        self._emitter.emit(
            event_kind="access_verified",
            tenant_id=grant.tenant_id,
            subject=f"share-grant/{grant.grant_id}",
            correlation_id=corr_id,
            peer_org_id=requesting_org_id,
            link_id=grant.link_id,
            listing_id=grant.listing_id,
            grant_id=grant.grant_id,
            details={"required_scope": required_scope, "valid": True},
        )
        return TokenVerificationResult(
            valid=True,
            reason="verified",
            grant_id=grant.grant_id,
            listing_id=grant.listing_id,
            tenant_id=grant.tenant_id,
            grantee_org_id=grant.grantee_org_id,
            scopes=grant.scopes,
            expires_at=grant.expires_at,
        )

    def _sign_capability_token(self, claims: Mapping[str, Any]) -> str:
        payload_bytes = _canonical_json(claims).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
        sig = hmac.new(
            self._signing_key.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        return f"v1.{encoded}.{sig}"

    def _decode_and_verify_capability_token(self, token: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            return None
        _, encoded, provided_sig = parts
        expected_sig = hmac.new(
            self._signing_key.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        padding = "=" * (-len(encoded) % 4)
        try:
            raw = base64.urlsafe_b64decode(encoded + padding)
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        return parsed if isinstance(parsed, dict) else None

    # --- Health & Metrics ---

    def health_status(self) -> dict[str, Any]:
        breaker_states = {name: cb.snapshot() for name, cb in self._breakers.items()}
        any_open = any(cb.state == "open" for cb in self._breakers.values())
        return {
            "feature_id": FEATURE_ID,
            "feature_name": FEATURE_NAME,
            "category": CATEGORY,
            "contract_class": CONTRACT_CLASS,
            "api_namespace": API_NAMESPACE,
            "canonical_owner": CANONICAL_OWNER,
            "enterprise_tier": ENTERPRISE_TIER,
            "dependencies": list(DEPENDENCIES),
            "status": "degraded" if any_open else "healthy",
            "sqlite_journal_mode": self._store.get_journal_mode(),
            "circuit_breakers": breaker_states,
            "offline_trust_cache_entries": self._trust_cache.size(),
            "timestamp": _iso_utc(_utc_now()),
        }

    def metrics_snapshot(self) -> dict[str, Any]:
        counts = self._store.count_records()
        avg_handshake_ms = (
            sum(self._handshake_latencies_ms) / len(self._handshake_latencies_ms)
            if self._handshake_latencies_ms
            else 0.0
        )
        max_handshake_ms = (
            max(self._handshake_latencies_ms) if self._handshake_latencies_ms else 0.0
        )
        max_fallback_ms = (
            max(self._fallback_latencies_ms) if self._fallback_latencies_ms else 0.0
        )
        return {
            "feature_id": FEATURE_ID,
            "counts": counts,
            "handshake_sla_ms": HANDSHAKE_SLA_MS,
            "fallback_sla_ms": FALLBACK_SLA_MS,
            "handshakes_completed": len(self._handshake_latencies_ms),
            "handshake_avg_latency_ms": round(avg_handshake_ms, 3),
            "handshake_max_latency_ms": round(max_handshake_ms, 3),
            "fallback_triggered_count": self._fallback_count,
            "fallback_max_latency_ms": round(max_fallback_ms, 3),
            "cloudevents_emitted": len(self._emitter.events),
            "circuit_breakers": {name: cb.snapshot() for name, cb in self._breakers.items()},
        }


# ---------------------------------------------------------------------------
# aiohttp Tenant-Scoped REST API
# ---------------------------------------------------------------------------

ADAPTER_KEY: web.AppKey[CrossOrgFederatedSharingDataMarketplaceAdapter] = web.AppKey(
    "r13_f37_federation_adapter",
    CrossOrgFederatedSharingDataMarketplaceAdapter,
)


def _extract_tenant_context(request: web.Request) -> tuple[str, str, str]:
    tenant_id = request.headers.get("X-Tenant-ID", "").strip()
    actor_id = request.headers.get("X-Actor-ID", "").strip()
    correlation_id = request.headers.get("X-Correlation-ID", "").strip() or f"corr-{uuid.uuid4().hex}"
    if not tenant_id:
        raise FederationError(
            "Missing required X-Tenant-ID header.",
            code="MISSING_TENANT_HEADER",
            status_code=400,
        )
    if not actor_id:
        raise FederationError(
            "Missing required X-Actor-ID header.",
            code="MISSING_ACTOR_HEADER",
            status_code=400,
        )
    return tenant_id, actor_id, correlation_id


async def _read_json_body(request: web.Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception as exc:
        raise FederationError(
            f"Invalid JSON request body: {exc}",
            code="INVALID_JSON",
            status_code=400,
        ) from exc
    if not isinstance(payload, dict):
        raise FederationError(
            "Request body must be a JSON object.",
            code="INVALID_JSON",
            status_code=400,
        )
    return payload


def _error_response(exc: FederationError) -> web.Response:
    return web.json_response(exc.to_dict(), status=exc.status_code)


async def _handle_initiate_handshake(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, correlation_id = _extract_tenant_context(request)
        body = await _read_json_body(request)
        challenge = await adapter.initiate_handshake(
            tenant_id=tenant_id,
            actor_id=actor_id,
            peer_org_id=str(body.get("peer_org_id", "")),
            peer_endpoint=str(body.get("peer_endpoint", "")),
            offered_versions=body.get("offered_versions"),
            offered_ciphers=body.get("offered_ciphers"),
            requested_scopes=body.get("requested_scopes"),
            rate_limit_rpm=int(body.get("rate_limit_rpm", 600)),
            ttl_seconds=int(body.get("ttl_seconds", 3600)),
            correlation_id=correlation_id,
        )
        return web.json_response(challenge.to_dict(), status=201)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_complete_handshake(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, correlation_id = _extract_tenant_context(request)
        body = await _read_json_body(request)
        link_id = request.match_info["link_id"]
        result = await adapter.complete_handshake(
            tenant_id=tenant_id,
            actor_id=actor_id,
            link_id=link_id,
            peer_org_id=str(body.get("peer_org_id", "")),
            peer_shared_secret=str(body.get("peer_shared_secret", "")),
            peer_signature=str(body.get("peer_signature", "")),
            peer_versions=body.get("peer_versions"),
            peer_ciphers=body.get("peer_ciphers"),
            peer_scopes=body.get("peer_scopes"),
            peer_rate_limit_rpm=int(body.get("peer_rate_limit_rpm", 600)),
            correlation_id=correlation_id,
        )
        return web.json_response(result.to_dict(), status=200)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_list_links(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, _ = _extract_tenant_context(request)
        status_filter = request.query.get("status")
        links = adapter.list_links(tenant_id=tenant_id, actor_id=actor_id, status=status_filter)
        return web.json_response({"links": links, "count": len(links)}, status=200)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_get_link(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, _ = _extract_tenant_context(request)
        link_id = request.match_info["link_id"]
        link = adapter.get_link(tenant_id=tenant_id, actor_id=actor_id, link_id=link_id)
        return web.json_response(link, status=200)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_publish_listing(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, correlation_id = _extract_tenant_context(request)
        body = await _read_json_body(request)
        bridge_raw = body.get("task_bridge")
        bridge = (
            TaskServiceShareBridge.from_task_snapshot(bridge_raw)
            if isinstance(bridge_raw, Mapping)
            else None
        )
        listing = adapter.publish_listing(
            tenant_id=tenant_id,
            actor_id=actor_id,
            title=str(body.get("title", "")),
            description=str(body.get("description", "")),
            license_spdx=str(body.get("license_spdx", "")),
            manifest=body.get("manifest"),
            content_manifest_sha256=body.get("content_manifest_sha256"),
            pricing_tier=str(body.get("pricing_tier", "enterprise_l1")),
            quota_limit=int(body.get("quota_limit", 1000)),
            visibility=str(body.get("visibility", "federated")),
            allowed_peer_orgs=body.get("allowed_peer_orgs"),
            task_bridge=bridge,
            correlation_id=correlation_id,
        )
        return web.json_response(listing.to_dict(), status=201)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_discover_listings(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, _ = _extract_tenant_context(request)
        listings = adapter.discover_listings(
            requesting_tenant_id=tenant_id,
            actor_id=actor_id,
            owner_tenant_id=request.query.get("owner_tenant_id"),
            pricing_tier=request.query.get("pricing_tier"),
            license_spdx=request.query.get("license_spdx"),
        )
        return web.json_response(
            {"listings": [item.to_dict() for item in listings], "count": len(listings)},
            status=200,
        )
    except FederationError as exc:
        return _error_response(exc)


async def _handle_grant_share(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, correlation_id = _extract_tenant_context(request)
        body = await _read_json_body(request)
        scopes_raw = body.get("scopes")
        scopes = list(scopes_raw) if isinstance(scopes_raw, list) else []
        grant = adapter.grant_federated_share(
            tenant_id=tenant_id,
            actor_id=actor_id,
            listing_id=str(body.get("listing_id", "")),
            link_id=str(body.get("link_id", "")),
            grantee_org_id=str(body.get("grantee_org_id", "")),
            scopes=scopes,
            ttl_seconds=int(body.get("ttl_seconds", 3600)),
            correlation_id=correlation_id,
        )
        return web.json_response(grant.to_dict(include_token=True), status=201)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_revoke_share(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        tenant_id, actor_id, correlation_id = _extract_tenant_context(request)
        body = await _read_json_body(request)
        grant_id = request.match_info["grant_id"]
        grant = adapter.revoke_federated_share(
            tenant_id=tenant_id,
            actor_id=actor_id,
            grant_id=grant_id,
            reason=str(body.get("reason", "revoked_by_owner")),
            correlation_id=correlation_id,
        )
        return web.json_response(grant.to_dict(include_token=False), status=200)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_verify_token(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    try:
        correlation_id = (
            request.headers.get("X-Correlation-ID", "").strip() or f"corr-{uuid.uuid4().hex}"
        )
        body = await _read_json_body(request)
        result = adapter.verify_access_token(
            access_token=str(body.get("access_token", "")),
            requesting_org_id=str(body.get("requesting_org_id", "")),
            required_scope=str(body.get("required_scope", "")),
            correlation_id=correlation_id,
        )
        status_code = 200 if result.valid else 403
        return web.json_response(result.to_dict(), status=status_code)
    except FederationError as exc:
        return _error_response(exc)


async def _handle_health(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    health = adapter.health_status()
    status_code = 200 if health["status"] == "healthy" else 503
    return web.json_response(health, status=status_code)


async def _handle_health_head(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    health = adapter.health_status()
    status_code = 200 if health["status"] == "healthy" else 503
    return web.Response(status=status_code)


async def _handle_metrics(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_KEY]
    return web.json_response(adapter.metrics_snapshot(), status=200)


async def _cleanup_adapter(app: web.Application) -> None:
    adapter = app.get(ADAPTER_KEY)
    if adapter is not None:
        adapter.close()


def register_federation_routes(
    app: web.Application,
    adapter: CrossOrgFederatedSharingDataMarketplaceAdapter,
    *,
    base_route: str = BASE_ROUTE,
) -> web.Application:
    """Attach R13-F37 tenant-scoped routes to an aiohttp web.Application."""
    app[ADAPTER_KEY] = adapter
    app.router.add_post(f"{base_route}/handshakes/initiate", _handle_initiate_handshake)
    app.router.add_post(f"{base_route}/handshakes/{{link_id}}/complete", _handle_complete_handshake)
    app.router.add_get(f"{base_route}/links", _handle_list_links)
    app.router.add_get(f"{base_route}/links/{{link_id}}", _handle_get_link)
    app.router.add_post(f"{base_route}/listings", _handle_publish_listing)
    app.router.add_get(f"{base_route}/listings", _handle_discover_listings)
    app.router.add_post(f"{base_route}/shares/grant", _handle_grant_share)
    app.router.add_post(f"{base_route}/shares/{{grant_id}}/revoke", _handle_revoke_share)
    app.router.add_post(f"{base_route}/shares/verify", _handle_verify_token)
    app.router.add_get(f"{base_route}/health", _handle_health, allow_head=False)
    app.router.add_head(f"{base_route}/health", _handle_health_head)
    app.router.add_get(f"{base_route}/metrics", _handle_metrics)
    app.on_cleanup.append(_cleanup_adapter)
    return app


def create_federation_app(
    adapter: CrossOrgFederatedSharingDataMarketplaceAdapter | None = None,
    *,
    db_path: str | Path = ":memory:",
) -> web.Application:
    """Create a standalone aiohttp Application wired with R13-F37 routes."""
    resolved_adapter = (
        adapter
        if adapter is not None
        else CrossOrgFederatedSharingDataMarketplaceAdapter(db_path=db_path)
    )
    app = web.Application()
    return register_federation_routes(app, resolved_adapter)
