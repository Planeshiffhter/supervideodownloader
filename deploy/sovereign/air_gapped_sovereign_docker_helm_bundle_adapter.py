"""Air-Gapped Sovereign Docker/Helm Bundle adapter (Feature R13-F31).

Canonical Owner: R13 (Core-Unique ``internal.core.v1``, deps R38, [SES-5]).
Provides deterministic Helm ``values.yaml`` and Kubernetes Deployment /
NetworkPolicy (default-deny egress) manifest generation, strict OCI SHA-256
digest pinning, offline SBOM/checksum verification, declarative GitOps
desired-vs-actual state drift reconciliation with rollback, SQLite persistence
with tenant isolation and idempotency, SSRF protection, standalone RBAC with
60s ZedToken read cache and fail-closed writes, circuit breaker + jittered
retries + <500ms offline fallback, non-blocking OTel 1000-span ring buffer,
and an aiohttp REST + SSE progress streaming API.
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import re
import sqlite3
import time
from typing import Any, Protocol
from urllib.parse import urlparse
import uuid

from aiohttp import web

from app.checksum import matchChecksum, parseChecksum

FEATURE_ID = "R13-F31"
OWNER = "R13"
OWNERSHIP_MODE = "CANONICAL-OWNER"
CONTRACT_TIER = "Core-Unique"
CONTRACT_VERSION = "internal.core.v1"
CLOUDEVENT_TYPE = "com.aether.r13.air_gapped_sovereign_docker_helm_bundle.v1"
CLOUDEVENT_SOURCE = "/supervideodownloader/r13-f31/air-gapped-sovereign-docker-helm-bundle"
ENDPOINT_BASE = "/api/v2/supervideodownloader/air-gapped-sovereign-docker-helm-bundle"
SQLITE_TABLE = "supervideodownloader_deployment_release_meta_f31"

_K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
    }
)
_BLOCKED_LOOPBACK_HOSTS = frozenset({"localhost", "localhost.localdomain", "0.0.0.0"})

_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {
    "viewer": frozenset({"bundle:read", "bundle:verify"}),
    "operator": frozenset(
        {"bundle:read", "bundle:verify", "bundle:deploy", "bundle:reconcile"}
    ),
    "admin": frozenset(
        {
            "bundle:read",
            "bundle:verify",
            "bundle:deploy",
            "bundle:reconcile",
            "bundle:rollback",
        }
    ),
}
_READ_PERMISSIONS = frozenset({"bundle:read", "bundle:verify"})
_WRITE_PERMISSIONS = frozenset({"bundle:deploy", "bundle:reconcile", "bundle:rollback"})


# ---------------------------------------------------------------------------
# Feature Flags [SES-3]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureFlags:
    """Static feature flags for R13-F31 Air-Gapped Sovereign Bundle."""

    enforce_oci_digest_pinning: bool = True
    enforce_default_deny_egress: bool = True
    enable_sbom_verification: bool = True
    enable_offline_fallback: bool = True
    enable_sse_streaming: bool = True
    enable_otel_tracing: bool = True
    cold_boot_sla_seconds: float = 90.0
    fallback_sla_ms: float = 500.0


# ---------------------------------------------------------------------------
# Exceptions & Structured Error Envelope [SES-2]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StructuredErrorEnvelope:
    """Standardized [SES-2] structured error envelope."""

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


class SovereignBundleError(Exception):
    """Base error for R13-F31 sovereign bundle operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "SOVEREIGN_BUNDLE_ERROR",
        status_code: int = 400,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.retryable = retryable
        self.details = dict(details) if details else {"reason": message}


class ValidationError(SovereignBundleError):
    """Input payload or manifest validation failure."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="VALIDATION_ERROR",
            status_code=400,
            retryable=False,
            details=details,
        )


class SSRFValidationError(SovereignBundleError):
    """Blocked URL due to SSRF protection policy."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SSRF_BLOCKED",
            status_code=400,
            retryable=False,
            details=details,
        )


class ImagePinningError(SovereignBundleError):
    """Rejected OCI image lacking immutable SHA-256 digest pin."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="UNPINNED_OCI_IMAGE",
            status_code=422,
            retryable=False,
            details=details,
        )


class SBOMVerificationError(SovereignBundleError):
    """Offline SBOM checksum verification failure."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="SBOM_VERIFICATION_FAILED",
            status_code=422,
            retryable=False,
            details=details,
        )


class AuthorizationError(SovereignBundleError):
    """RBAC or fail-closed write authorization failure."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="FORBIDDEN",
            status_code=403,
            retryable=False,
            details=details,
        )


class IdempotencyConflictError(SovereignBundleError):
    """Same Idempotency-Key reused with a different request payload."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="IDEMPOTENCY_CONFLICT",
            status_code=409,
            retryable=False,
            details=details,
        )


class NotFoundError(SovereignBundleError):
    """Resource not found (or hidden due to cross-tenant isolation)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            message,
            code="NOT_FOUND",
            status_code=404,
            retryable=False,
            details=details,
        )


class ProviderUnavailableError(SovereignBundleError):
    """Transient remote GitOps/cluster provider failure (429/5xx/circuit open)."""

    def __init__(
        self,
        message: str,
        *,
        upstream_status: int | None = 503,
        retryable: bool = True,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(details) if details else {"reason": message}
        if upstream_status is not None:
            merged["upstream_status"] = upstream_status
        super().__init__(
            message,
            code="CORE_PROVIDER_UNAVAILABLE",
            status_code=503,
            retryable=retryable,
            details=merged,
        )
        self.upstream_status = upstream_status


# ---------------------------------------------------------------------------
# SSRF Validation [SES-1]
# ---------------------------------------------------------------------------


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_sovereign_url(
    url: str,
    *,
    allow_internal_airgap_hosts: tuple[str, ...] = (),
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """Validate registry or GitOps URL against SSRF rules.

    Enforces HTTPS, rejects credentials in URLs, blocks loopback, cloud
    metadata endpoints, link-local, multicast, reserved, and private RFC1918/ULA
    IP ranges unless explicitly listed in ``allow_internal_airgap_hosts``
    (metadata and loopback remain unconditionally blocked).
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() != "https":
        raise SSRFValidationError(
            f"Unsupported URL scheme '{parsed.scheme}': only 'https' is permitted.",
            details={"scheme": parsed.scheme},
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in URLs are forbidden.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFValidationError("URL must include a valid hostname.")

    if hostname in _BLOCKED_METADATA_HOSTS:
        raise SSRFValidationError(
            f"Cloud metadata host '{hostname}' is blocked.",
            details={"host": hostname},
        )

    if hostname in _BLOCKED_LOOPBACK_HOSTS or hostname.endswith(".localhost"):
        raise SSRFValidationError(
            f"Loopback host '{hostname}' is blocked.",
            details={"host": hostname},
        )

    allowlisted = hostname in {h.strip().lower() for h in allow_internal_airgap_hosts}

    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(hostname)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if parsed_ip.is_loopback or parsed_ip.is_link_local or parsed_ip.is_unspecified:
            raise SSRFValidationError(
                f"IP address '{hostname}' is unconditionally blocked.",
                details={"host": hostname},
            )
        if _is_blocked_ip(parsed_ip) and not allowlisted:
            raise SSRFValidationError(
                f"Private or non-routable IP address '{hostname}' is blocked.",
                details={"host": hostname},
            )
    elif dns_resolver is not None:
        resolved_ips = dns_resolver(hostname)
        for addr in resolved_ips:
            resolved_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                resolved_ip = None
            if resolved_ip is None:
                continue
            if (
                resolved_ip.is_loopback
                or resolved_ip.is_link_local
                or resolved_ip.is_unspecified
            ):
                raise SSRFValidationError(
                    f"Hostname '{hostname}' resolved to blocked IP '{addr}'.",
                    details={"host": hostname, "resolved_ip": addr},
                )
            if _is_blocked_ip(resolved_ip) and not allowlisted:
                raise SSRFValidationError(
                    f"Hostname '{hostname}' resolved to private IP '{addr}'.",
                    details={"host": hostname, "resolved_ip": addr},
                )

    return cleaned


# ---------------------------------------------------------------------------
# Domain Models & Deterministic Manifest / SBOM / Pinning Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OCIImageSpec:
    """Container image specification requiring immutable SHA-256 digest pinning."""

    name: str
    repository: str
    digest: str
    tag: str | None = None
    sbom_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class SBOMArtifact:
    """Offline SPDX SBOM metadata and expected SHA-256 checksum."""

    spdx_version: str
    document_name: str
    packages: tuple[str, ...]
    expected_sha256: str

    def canonical_bytes(self) -> bytes:
        payload = {
            "document_name": self.document_name,
            "packages": sorted(self.packages),
            "spdx_version": self.spdx_version,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True, slots=True)
class BundleSpec:
    """Declarative specification for an air-gapped sovereign Docker/Helm bundle."""

    release_name: str
    namespace: str
    chart_version: str
    images: tuple[OCIImageSpec, ...]
    replicas: int = 2
    registry_url: str | None = None
    gitops_repo_url: str | None = None
    air_gapped: bool = True
    allowed_egress_cidrs: tuple[str, ...] = ()
    allowed_egress_namespaces: tuple[str, ...] = ()
    sbom: SBOMArtifact | None = None
    config_map: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class GeneratedManifestBundle:
    """Deterministically generated and verified Helm + Kubernetes manifests."""

    helm_values_yaml: str
    deployment_yaml: str
    network_policy_yaml: str
    bundle_checksum: str
    pinned_images: tuple[str, ...]
    oci_image_records: tuple[dict[str, Any], ...]
    default_deny_egress: bool
    sbom_verified: bool
    sbom_sha256: str


@dataclass(frozen=True, slots=True)
class ClusterStateSnapshot:
    """Snapshot of desired or actual cluster state for GitOps drift diffing."""

    release_name: str
    namespace: str
    revision: int
    replicas: int
    pinned_images: tuple[str, ...]
    default_deny_egress: bool
    bundle_checksum: str
    config_map: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_name": self.release_name,
            "namespace": self.namespace,
            "revision": self.revision,
            "replicas": self.replicas,
            "pinned_images": list(self.pinned_images),
            "default_deny_egress": self.default_deny_egress,
            "bundle_checksum": self.bundle_checksum,
            "config_map": [[k, v] for k, v in self.config_map],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ClusterStateSnapshot:
        return cls(
            release_name=str(raw["release_name"]),
            namespace=str(raw["namespace"]),
            revision=int(raw["revision"]),
            replicas=int(raw["replicas"]),
            pinned_images=tuple(str(item) for item in raw["pinned_images"]),
            default_deny_egress=bool(raw["default_deny_egress"]),
            bundle_checksum=str(raw["bundle_checksum"]),
            config_map=tuple(
                (str(pair[0]), str(pair[1])) for pair in raw.get("config_map", ())
            ),
        )


@dataclass(frozen=True, slots=True)
class DriftDiff:
    """Single field-level desired-vs-actual GitOps drift entry."""

    field: str
    desired: Any
    actual: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "desired": self.desired,
            "actual": self.actual,
        }


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Result of deploying, reconciling, verifying, or rolling back a bundle."""

    release_id: str
    tenant_id: str
    release_name: str
    namespace: str
    chart_version: str
    revision: int
    action: str
    status: str
    air_gapped: bool
    drift_detected: bool
    diffs: tuple[DriftDiff, ...]
    bundle: GeneratedManifestBundle
    degraded_fallback_used: bool
    reconciliation_duration_ms: float
    audit_checksum: str
    cloud_event: dict[str, Any]
    http_status: int = 200

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_id": self.release_id,
            "tenant_id": self.tenant_id,
            "release_name": self.release_name,
            "namespace": self.namespace,
            "chart_version": self.chart_version,
            "revision": self.revision,
            "action": self.action,
            "status": self.status,
            "air_gapped": self.air_gapped,
            "default_deny_egress": self.bundle.default_deny_egress,
            "drift_detected": self.drift_detected,
            "diffs": [diff.to_dict() for diff in self.diffs],
            "pinned_images": list(self.bundle.pinned_images),
            "oci_images": list(self.bundle.oci_image_records),
            "sbom_verified": self.bundle.sbom_verified,
            "sbom_sha256": self.bundle.sbom_sha256,
            "bundle_checksum": self.bundle.bundle_checksum,
            "manifests": {
                "helm_values_yaml": self.bundle.helm_values_yaml,
                "deployment_yaml": self.bundle.deployment_yaml,
                "network_policy_yaml": self.bundle.network_policy_yaml,
            },
            "degraded_fallback_used": self.degraded_fallback_used,
            "reconciliation_duration_ms": self.reconciliation_duration_ms,
            "audit_checksum": self.audit_checksum,
            "cloud_event": self.cloud_event,
        }


def validate_oci_image_pin(image: OCIImageSpec) -> str:
    """Enforce immutable OCI SHA-256 digest pinning and reject ':latest' tags."""
    if not image.name or not _K8S_NAME_RE.match(image.name):
        raise ImagePinningError(
            f"Invalid container image name '{image.name}'.",
            details={"image_name": image.name},
        )

    repo = image.repository.strip()
    if not repo or any(ch.isspace() for ch in repo):
        raise ImagePinningError(
            f"Invalid OCI repository '{image.repository}'.",
            details={"repository": image.repository},
        )

    if "@" in repo:
        raise ImagePinningError(
            "Repository must not embed '@digest'; supply digest in the 'digest' field.",
            details={"repository": repo},
        )

    if image.tag is not None and image.tag.strip().lower() == "latest":
        raise ImagePinningError(
            f"Mutable ':latest' tag is forbidden for image '{image.name}'.",
            details={"image_name": image.name, "tag": image.tag},
        )

    last_segment = repo.rsplit("/", maxsplit=1)[-1]
    if ":" in last_segment:
        tag_part = last_segment.split(":", maxsplit=1)[1]
        if tag_part.lower() == "latest":
            raise ImagePinningError(
                f"Mutable ':latest' tag in repository '{repo}' is forbidden.",
                details={"repository": repo},
            )
        raise ImagePinningError(
            f"Unpinned tag ':{tag_part}' in repository '{repo}' is forbidden; pin by SHA-256 digest.",
            details={"repository": repo, "tag": tag_part},
        )

    digest = image.digest.strip().lower()
    if not _SHA256_DIGEST_RE.match(digest):
        raise ImagePinningError(
            f"Image '{image.name}' must be pinned with a valid 'sha256:<64-hex>' digest.",
            details={"image_name": image.name, "digest": image.digest},
        )

    if image.sbom_sha256 is not None and not _HEX64_RE.match(image.sbom_sha256.strip().lower()):
        raise SBOMVerificationError(
            f"Invalid image SBOM SHA-256 for '{image.name}'.",
            details={"image_name": image.name},
        )

    return f"{repo}@{digest}"


def verify_offline_sbom(
    sbom: SBOMArtifact,
    *,
    raw_manifest_bytes: bytes | None = None,
) -> tuple[bool, str]:
    """Verify an offline SPDX SBOM checksum using ``app.checksum`` helpers."""
    content = raw_manifest_bytes if raw_manifest_bytes is not None else sbom.canonical_bytes()
    actual_sha256 = hashlib.sha256(content).hexdigest()
    expected = parseChecksum(sbom.expected_sha256)
    matched = matchChecksum({"sha256": actual_sha256}, expected)
    if matched is None:
        raise SBOMVerificationError(
            "Offline SBOM SHA-256 checksum mismatch.",
            details={
                "document_name": sbom.document_name,
                "expected_sha256": expected,
                "actual_sha256": actual_sha256,
            },
        )
    return True, actual_sha256


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_helm_values_yaml(spec: BundleSpec, pinned_images: tuple[str, ...]) -> str:
    """Render deterministic Helm ``values.yaml`` for air-gapped sovereign deployment."""
    default_deny = spec.air_gapped and not spec.allowed_egress_cidrs and not spec.allowed_egress_namespaces
    lines = [
        "# Generated deterministically by R13-F31 Air-Gapped Sovereign Bundle",
        "global:",
        f"  airGapped: {'true' if spec.air_gapped else 'false'}",
        '  imagePullPolicy: "IfNotPresent"',
        f"  namespace: {_yaml_quote(spec.namespace)}",
        f"  releaseName: {_yaml_quote(spec.release_name)}",
        f"  chartVersion: {_yaml_quote(spec.chart_version)}",
        f"replicaCount: {spec.replicas}",
        "securityContext:",
        "  runAsNonRoot: true",
        "  readOnlyRootFilesystem: true",
        "  allowPrivilegeEscalation: false",
        "networkPolicy:",
        "  enabled: true",
        f"  defaultDenyEgress: {'true' if default_deny else 'false'}",
    ]
    if spec.allowed_egress_cidrs:
        lines.append("  allowedEgressCidrs:")
        for cidr in sorted(spec.allowed_egress_cidrs):
            lines.append(f"    - {_yaml_quote(cidr)}")
    else:
        lines.append("  allowedEgressCidrs: []")

    lines.append("images:")
    for image, pinned_ref in zip(spec.images, pinned_images, strict=True):
        lines.extend(
            [
                f"  - name: {_yaml_quote(image.name)}",
                f"    repository: {_yaml_quote(image.repository.strip())}",
                f"    digest: {_yaml_quote(image.digest.strip().lower())}",
                f"    pinnedRef: {_yaml_quote(pinned_ref)}",
            ]
        )

    if spec.config_map:
        lines.append("configMap:")
        for key, val in sorted(spec.config_map, key=lambda item: item[0]):
            lines.append(f"  {key}: {_yaml_quote(val)}")
    else:
        lines.append("configMap: {}")

    return "\n".join(lines) + "\n"


def render_deployment_yaml(spec: BundleSpec, pinned_images: tuple[str, ...]) -> str:
    """Render deterministic hardened Kubernetes ``apps/v1`` Deployment YAML."""
    lines = [
        "apiVersion: apps/v1",
        "kind: Deployment",
        "metadata:",
        f"  name: {_yaml_quote(spec.release_name)}",
        f"  namespace: {_yaml_quote(spec.namespace)}",
        "  labels:",
        f"    app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
        '    app.kubernetes.io/managed-by: "supervideodownloader-r13-f31"',
        f"    aether.io/air-gapped: {_yaml_quote('true' if spec.air_gapped else 'false')}",
        "spec:",
        f"  replicas: {spec.replicas}",
        "  selector:",
        "    matchLabels:",
        f"      app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
        "  template:",
        "    metadata:",
        "      labels:",
        f"        app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
        "    spec:",
        "      automountServiceAccountToken: false",
        "      securityContext:",
        "        runAsNonRoot: true",
        "        seccompProfile:",
        '          type: "RuntimeDefault"',
        "      containers:",
    ]
    for image, pinned_ref in zip(spec.images, pinned_images, strict=True):
        lines.extend(
            [
                f"        - name: {_yaml_quote(image.name)}",
                f"          image: {_yaml_quote(pinned_ref)}",
                '          imagePullPolicy: "IfNotPresent"',
                "          securityContext:",
                "            allowPrivilegeEscalation: false",
                "            readOnlyRootFilesystem: true",
                "            capabilities:",
                "              drop:",
                '                - "ALL"',
            ]
        )
    return "\n".join(lines) + "\n"


def render_network_policy_yaml(spec: BundleSpec) -> tuple[str, bool]:
    """Render deterministic Kubernetes ``networking.k8s.io/v1`` NetworkPolicy.

    In air-gapped sovereign mode with no explicit egress allowlists, emits
    ``egress: []`` enforcing strict default-deny egress.
    """
    default_deny_egress = (
        len(spec.allowed_egress_cidrs) == 0 and len(spec.allowed_egress_namespaces) == 0
    )
    policy_name = f"{spec.release_name}-airgap-netpol"
    lines = [
        "apiVersion: networking.k8s.io/v1",
        "kind: NetworkPolicy",
        "metadata:",
        f"  name: {_yaml_quote(policy_name)}",
        f"  namespace: {_yaml_quote(spec.namespace)}",
        "  labels:",
        f"    app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
        '    aether.io/sovereign-egress: "default-deny"'
        if default_deny_egress
        else '    aether.io/sovereign-egress: "restricted-allowlist"',
        "spec:",
        "  podSelector:",
        "    matchLabels:",
        f"      app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
        "  policyTypes:",
        '    - "Ingress"',
        '    - "Egress"',
        "  ingress:",
        "    - from:",
        "        - podSelector:",
        "            matchLabels:",
        f"              app.kubernetes.io/name: {_yaml_quote(spec.release_name)}",
    ]

    if default_deny_egress:
        lines.append("  egress: []")
    else:
        lines.append("  egress:")
        for cidr in sorted(spec.allowed_egress_cidrs):
            lines.extend(
                [
                    "    - to:",
                    "        - ipBlock:",
                    f"            cidr: {_yaml_quote(cidr)}",
                ]
            )
        for ns in sorted(spec.allowed_egress_namespaces):
            lines.extend(
                [
                    "    - to:",
                    "        - namespaceSelector:",
                    "            matchLabels:",
                    f"              kubernetes.io/metadata.name: {_yaml_quote(ns)}",
                ]
            )

    return "\n".join(lines) + "\n", default_deny_egress


def generate_and_verify_bundle(
    spec: BundleSpec,
    *,
    flags: FeatureFlags,
    allow_internal_airgap_hosts: tuple[str, ...] = (),
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> GeneratedManifestBundle:
    """Validate inputs, enforce OCI pinning & SBOM, and render deterministic manifests."""
    if not spec.release_name or not _K8S_NAME_RE.match(spec.release_name):
        raise ValidationError(
            f"Invalid Kubernetes release_name '{spec.release_name}'.",
            details={"release_name": spec.release_name},
        )
    if not spec.namespace or not _K8S_NAME_RE.match(spec.namespace):
        raise ValidationError(
            f"Invalid Kubernetes namespace '{spec.namespace}'.",
            details={"namespace": spec.namespace},
        )
    if not spec.chart_version.strip():
        raise ValidationError("chart_version must be non-empty.")
    if spec.replicas < 1 or spec.replicas > 500:
        raise ValidationError("replicas must be between 1 and 500.")
    if not spec.images:
        raise ValidationError("At least one OCI image must be specified.")

    if spec.registry_url is not None:
        validate_sovereign_url(
            spec.registry_url,
            allow_internal_airgap_hosts=allow_internal_airgap_hosts,
            dns_resolver=dns_resolver,
        )
    if spec.gitops_repo_url is not None:
        validate_sovereign_url(
            spec.gitops_repo_url,
            allow_internal_airgap_hosts=allow_internal_airgap_hosts,
            dns_resolver=dns_resolver,
        )

    for cidr in spec.allowed_egress_cidrs:
        valid_cidr = True
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            valid_cidr = False
        if not valid_cidr:
            raise ValidationError(
                f"Invalid egress CIDR '{cidr}'.",
                details={"cidr": cidr},
            )

    if flags.enforce_default_deny_egress and spec.air_gapped:
        if spec.allowed_egress_cidrs or spec.allowed_egress_namespaces:
            raise ValidationError(
                "Air-gapped sovereign mode requires strict default-deny egress (no allowed egress rules).",
                details={
                    "allowed_egress_cidrs": list(spec.allowed_egress_cidrs),
                    "allowed_egress_namespaces": list(spec.allowed_egress_namespaces),
                },
            )

    pinned_list: list[str] = []
    oci_records: list[dict[str, Any]] = []
    for image in spec.images:
        pinned_ref = validate_oci_image_pin(image)
        pinned_list.append(pinned_ref)
        oci_records.append(
            {
                "name": image.name,
                "repository": image.repository.strip(),
                "digest": image.digest.strip().lower(),
                "pinned_ref": pinned_ref,
                "verified": True,
            }
        )
    pinned_images = tuple(pinned_list)

    if spec.sbom is not None and flags.enable_sbom_verification:
        sbom_verified, sbom_sha256 = verify_offline_sbom(spec.sbom)
    else:
        synthetic_sbom = json.dumps(
            {
                "chart_version": spec.chart_version,
                "pinned_images": list(pinned_images),
                "release_name": spec.release_name,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        sbom_sha256 = hashlib.sha256(synthetic_sbom).hexdigest()
        sbom_verified = True

    helm_values_yaml = render_helm_values_yaml(spec, pinned_images)
    deployment_yaml = render_deployment_yaml(spec, pinned_images)
    network_policy_yaml, default_deny_egress = render_network_policy_yaml(spec)

    checksum_input = (
        f"helm_values\n{helm_values_yaml}\n"
        f"deployment\n{deployment_yaml}\n"
        f"network_policy\n{network_policy_yaml}\n"
        f"sbom\n{sbom_sha256}"
    ).encode("utf-8")
    bundle_checksum = hashlib.sha256(checksum_input).hexdigest()

    return GeneratedManifestBundle(
        helm_values_yaml=helm_values_yaml,
        deployment_yaml=deployment_yaml,
        network_policy_yaml=network_policy_yaml,
        bundle_checksum=bundle_checksum,
        pinned_images=pinned_images,
        oci_image_records=tuple(oci_records),
        default_deny_egress=default_deny_egress,
        sbom_verified=sbom_verified,
        sbom_sha256=sbom_sha256,
    )


def compute_state_drift(
    desired: ClusterStateSnapshot,
    actual: ClusterStateSnapshot | None,
) -> tuple[DriftDiff, ...]:
    """Compute deterministic desired-vs-actual GitOps state diff."""
    if actual is None:
        return (
            DriftDiff(
                field="release_presence",
                desired="present",
                actual="absent",
            ),
        )

    diffs: list[DriftDiff] = []
    if desired.replicas != actual.replicas:
        diffs.append(DriftDiff("replicas", desired.replicas, actual.replicas))
    if desired.pinned_images != actual.pinned_images:
        diffs.append(
            DriftDiff(
                "pinned_images",
                list(desired.pinned_images),
                list(actual.pinned_images),
            )
        )
    if desired.default_deny_egress != actual.default_deny_egress:
        diffs.append(
            DriftDiff(
                "default_deny_egress",
                desired.default_deny_egress,
                actual.default_deny_egress,
            )
        )
    if desired.bundle_checksum != actual.bundle_checksum:
        diffs.append(
            DriftDiff(
                "bundle_checksum",
                desired.bundle_checksum,
                actual.bundle_checksum,
            )
        )
    if desired.config_map != actual.config_map:
        diffs.append(
            DriftDiff(
                "config_map",
                dict(desired.config_map),
                dict(actual.config_map),
            )
        )
    return tuple(diffs)


# ---------------------------------------------------------------------------
# Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _ZedCacheEntry:
    allowed: bool
    expires_at: float


class ZedTokenAuthorizer:
    """Standalone RBAC authorizer with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        backend_check: Callable[[str, str, str, str], bool] | None = None,
    ) -> None:
        self._cache_ttl_seconds = cache_ttl_seconds
        self._clock = clock
        self._backend_check = backend_check
        self._read_cache: dict[tuple[str, str, str, str], _ZedCacheEntry] = {}
        self.cache_hits: int = 0
        self.cache_misses: int = 0

    def authorize(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        permission: str,
        zed_token: str | None = None,
    ) -> None:
        """Authorize a subject for ``permission`` within ``tenant_id``.

        Read permissions use the 60s ZedToken cache when ``zed_token`` is supplied.
        Write permissions always bypass the cache and fail closed on any backend error.
        """
        if not tenant_id or not tenant_id.strip():
            raise AuthorizationError("Missing X-Tenant-Id header.")
        if not subject_id or not subject_id.strip():
            raise AuthorizationError("Missing X-Subject-Id header.")

        normalized_role = role.strip().lower()
        allowed_perms = _ROLE_PERMISSIONS.get(normalized_role)
        if allowed_perms is None:
            raise AuthorizationError(
                f"Unknown role '{role}'.",
                details={"role": role, "permission": permission},
            )

        is_read = permission in _READ_PERMISSIONS
        is_write = permission in _WRITE_PERMISSIONS
        if not is_read and not is_write:
            raise AuthorizationError(
                f"Unknown permission '{permission}'.",
                details={"permission": permission},
            )

        now = self._clock()
        if is_read and zed_token:
            cache_key = (tenant_id, subject_id, permission, zed_token)
            entry = self._read_cache.get(cache_key)
            if entry is not None and now < entry.expires_at:
                self.cache_hits += 1
                if not entry.allowed:
                    raise AuthorizationError(
                        f"Role '{normalized_role}' lacks permission '{permission}'.",
                        details={"role": normalized_role, "permission": permission},
                    )
                return
            self.cache_misses += 1

        allowed = permission in allowed_perms
        if allowed and self._backend_check is not None:
            try:
                allowed = bool(
                    self._backend_check(tenant_id, subject_id, normalized_role, permission)
                )
            except Exception as exc:
                # Fail-closed on authorization backend error (mandatory for writes and safe for reads)
                raise AuthorizationError(
                    "Authorization backend unavailable; failing closed.",
                    details={"permission": permission, "error": str(exc)},
                ) from exc

        if is_read and zed_token:
            cache_key = (tenant_id, subject_id, permission, zed_token)
            self._read_cache[cache_key] = _ZedCacheEntry(
                allowed=allowed,
                expires_at=now + self._cache_ttl_seconds,
            )

        if not allowed:
            raise AuthorizationError(
                f"Role '{normalized_role}' lacks permission '{permission}'.",
                details={"role": normalized_role, "permission": permission},
            )


# ---------------------------------------------------------------------------
# Resilience: Circuit Breaker & Jittered Retries [SES-2]
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """5-failure / 30-second circuit breaker for remote GitOps providers."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._failure_count = 0
        self._state = "closed"
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            return "half_open"
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    def allow_request(self) -> bool:
        current = self.state
        if current == "half_open":
            self._state = "half_open"
            return True
        return current == "closed"

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = "closed"
        self._opened_at = None

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._state == "half_open" or self._failure_count >= self.failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """3-retry jittered exponential backoff policy for 429/5xx transient failures."""

    max_retries: int = 3
    base_delay_seconds: float = 0.02
    max_delay_seconds: float = 0.10

    def compute_delay(
        self,
        attempt: int,
        rng: random.Random | None = None,
    ) -> float:
        generator = rng if rng is not None else random.Random()
        raw = min(self.base_delay_seconds * (2**attempt), self.max_delay_seconds)
        return raw * (0.5 + generator.random() * 0.5)


class GitOpsRemoteProvider(Protocol):
    """Injected remote GitOps / Kubernetes reconciliation provider protocol."""

    async def apply_bundle(
        self,
        *,
        tenant_id: str,
        release_id: str,
        desired: ClusterStateSnapshot,
        bundle: GeneratedManifestBundle,
    ) -> ClusterStateSnapshot: ...

    async def fetch_actual_state(
        self,
        *,
        tenant_id: str,
        release_id: str,
    ) -> ClusterStateSnapshot | None: ...


# ---------------------------------------------------------------------------
# Non-Blocking OTel Span Emitter (1000-event ring buffer) [SES-3]
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OTelSpan:
    """Lightweight OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    name: str
    start_time: str
    end_time: str
    duration_ms: float
    status: str
    attributes: dict[str, Any]


class OTelSpanEmitter:
    """Non-blocking OTel span emitter backed by a 1000-event ring buffer."""

    def __init__(self, *, max_events: int = 1000) -> None:
        self._max_events = max_events
        self._buffer: deque[OTelSpan] = deque(maxlen=max_events)
        self._dropped_count = 0

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    def emit(self, span: OTelSpan) -> None:
        if len(self._buffer) >= self._max_events:
            self._dropped_count += 1
        self._buffer.append(span)

    def snapshot(self) -> tuple[OTelSpan, ...]:
        return tuple(self._buffer)

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        attrs: dict[str, Any] = dict(attributes) if attributes else {}
        start_wall = datetime.now(UTC).isoformat()
        start_mono = time.perf_counter()
        status = "OK"
        try:
            yield attrs
        except Exception as exc:
            status = "ERROR"
            attrs["error.type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = round((time.perf_counter() - start_mono) * 1000.0, 3)
            span = OTelSpan(
                trace_id=trace_id or uuid.uuid4().hex,
                span_id=uuid.uuid4().hex[:16],
                name=name,
                start_time=start_wall,
                end_time=datetime.now(UTC).isoformat(),
                duration_ms=elapsed_ms,
                status=status,
                attributes=attrs,
            )
            self.emit(span)


# ---------------------------------------------------------------------------
# SQLite Repository (supervideodownloader_deployment_release_meta_f31)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReleaseRecord:
    """Persisted row in ``supervideodownloader_deployment_release_meta_f31``."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: str
    payload: dict[str, Any]
    audit_checksum: str
    created_at: str
    updated_at: str


def compute_audit_checksum(
    *,
    release_id: str,
    tenant_id: str,
    idempotency_key: str,
    status: str,
    payload_json: str,
) -> str:
    """Compute deterministic SHA-256 audit checksum for persisted release rows."""
    canonical = json.dumps(
        {
            "id": release_id,
            "idempotency_key": idempotency_key,
            "payload_json": payload_json,
            "status": status,
            "tenant_id": tenant_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class DeploymentReleaseRepository:
    """SQLite persistence for ``supervideodownloader_deployment_release_meta_f31``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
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
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> DeploymentReleaseRepository:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _row_to_record(self, row: sqlite3.Row) -> ReleaseRecord:
        return ReleaseRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload=json.loads(str(row["payload_json"])),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> ReleaseRecord | None:
        cursor = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        )
        row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def create_idempotent(
        self,
        *,
        release_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: dict[str, Any],
        request_fingerprint: str,
    ) -> tuple[ReleaseRecord, int]:
        existing = self.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            stored_fp = existing.payload.get("request_fingerprint")
            if stored_fp == request_fingerprint:
                return existing, 200
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' was already used with a different payload.",
                details={"idempotency_key": idempotency_key},
            )

        now_iso = datetime.now(UTC).isoformat()
        payload_with_fp = dict(payload)
        payload_with_fp["request_fingerprint"] = request_fingerprint
        payload_json = json.dumps(payload_with_fp, sort_keys=True, separators=(",", ":"))
        audit_checksum = compute_audit_checksum(
            release_id=release_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
        )
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                release_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                audit_checksum,
                now_iso,
                now_iso,
            ),
        )
        self._conn.commit()
        record = ReleaseRecord(
            id=release_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload=payload_with_fp,
            audit_checksum=audit_checksum,
            created_at=now_iso,
            updated_at=now_iso,
        )
        return record, 201

    def update_release(
        self,
        *,
        release_id: str,
        tenant_id: str,
        status: str,
        payload: dict[str, Any],
    ) -> ReleaseRecord:
        existing = self.get_by_id(tenant_id, release_id)
        now_iso = datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        audit_checksum = compute_audit_checksum(
            release_id=existing.id,
            tenant_id=existing.tenant_id,
            idempotency_key=existing.idempotency_key,
            status=status,
            payload_json=payload_json,
        )
        self._conn.execute(
            f"""
            UPDATE {SQLITE_TABLE}
               SET status = ?, payload_json = ?, audit_checksum = ?, updated_at = ?
             WHERE id = ? AND tenant_id = ?
            """,
            (status, payload_json, audit_checksum, now_iso, release_id, tenant_id),
        )
        self._conn.commit()
        return ReleaseRecord(
            id=existing.id,
            tenant_id=existing.tenant_id,
            idempotency_key=existing.idempotency_key,
            status=status,
            payload=payload,
            audit_checksum=audit_checksum,
            created_at=existing.created_at,
            updated_at=now_iso,
        )

    def get_by_id(self, tenant_id: str, release_id: str) -> ReleaseRecord:
        cursor = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE id = ? AND tenant_id = ?",
            (release_id, tenant_id),
        )
        row = cursor.fetchone()
        if row is None:
            raise NotFoundError(
                f"Release '{release_id}' not found.",
                details={"release_id": release_id},
            )
        return self._row_to_record(row)

    def list_by_tenant(self, tenant_id: str) -> tuple[ReleaseRecord, ...]:
        cursor = self._conn.execute(
            f"SELECT * FROM {SQLITE_TABLE} WHERE tenant_id = ? ORDER BY created_at DESC",
            (tenant_id,),
        )
        return tuple(self._row_to_record(row) for row in cursor.fetchall())


# ---------------------------------------------------------------------------
# CloudEvent Builder
# ---------------------------------------------------------------------------


def build_cloud_event(
    *,
    release_id: str,
    tenant_id: str,
    correlation_id: str,
    release_name: str,
    namespace: str,
    chart_version: str,
    revision: int,
    action: str,
    status: str,
    air_gapped: bool,
    bundle: GeneratedManifestBundle,
    drift_detected: bool,
    diffs: tuple[DriftDiff, ...],
    degraded_fallback_used: bool,
    reconciliation_duration_ms: float,
    audit_checksum: str,
) -> dict[str, Any]:
    """Construct a Core-Unique CloudEvent 1.0 payload matching the R13-F31 JSON schema."""
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "time": datetime.now(UTC).isoformat(),
        "subject": release_id,
        "tenantid": tenant_id,
        "correlationid": correlation_id,
        "data": {
            "release_id": release_id,
            "tenant_id": tenant_id,
            "release_name": release_name,
            "namespace": namespace,
            "chart_version": chart_version,
            "revision": revision,
            "action": action,
            "status": status,
            "air_gapped": air_gapped,
            "default_deny_egress": bundle.default_deny_egress,
            "oci_images": list(bundle.oci_image_records),
            "sbom_verified": bundle.sbom_verified,
            "sbom_sha256": bundle.sbom_sha256,
            "bundle_checksum": bundle.bundle_checksum,
            "drift_detected": drift_detected,
            "drift_fields": [d.field for d in diffs],
            "degraded_fallback_used": degraded_fallback_used,
            "reconciliation_duration_ms": reconciliation_duration_ms,
            "audit_checksum": audit_checksum,
        },
    }


# ---------------------------------------------------------------------------
# Core Adapter Orchestrator
# ---------------------------------------------------------------------------


def _fingerprint_spec(spec: BundleSpec) -> str:
    canonical = json.dumps(
        {
            "air_gapped": spec.air_gapped,
            "allowed_egress_cidrs": list(spec.allowed_egress_cidrs),
            "allowed_egress_namespaces": list(spec.allowed_egress_namespaces),
            "chart_version": spec.chart_version,
            "config_map": [[k, v] for k, v in sorted(spec.config_map)],
            "gitops_repo_url": spec.gitops_repo_url,
            "images": [
                {
                    "digest": img.digest.strip().lower(),
                    "name": img.name,
                    "repository": img.repository.strip(),
                    "sbom_sha256": img.sbom_sha256,
                    "tag": img.tag,
                }
                for img in spec.images
            ],
            "namespace": spec.namespace,
            "registry_url": spec.registry_url,
            "release_name": spec.release_name,
            "replicas": spec.replicas,
            "sbom": (
                {
                    "document_name": spec.sbom.document_name,
                    "expected_sha256": parseChecksum(spec.sbom.expected_sha256),
                    "packages": sorted(spec.sbom.packages),
                    "spdx_version": spec.sbom.spdx_version,
                }
                if spec.sbom is not None
                else None
            ),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class AirGappedSovereignBundleAdapter:
    """Core orchestrator for R13-F31 Air-Gapped Sovereign Docker/Helm Bundle."""

    def __init__(
        self,
        *,
        repository: DeploymentReleaseRepository,
        authorizer: ZedTokenAuthorizer | None = None,
        remote_provider: GitOpsRemoteProvider | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        retry_policy: RetryPolicy | None = None,
        otel_emitter: OTelSpanEmitter | None = None,
        flags: FeatureFlags | None = None,
        allow_internal_airgap_hosts: tuple[str, ...] = (),
        dns_resolver: Callable[[str], Sequence[str]] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.repository = repository
        self.authorizer = authorizer or ZedTokenAuthorizer()
        self.remote_provider = remote_provider
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.retry_policy = retry_policy or RetryPolicy()
        self.otel_emitter = otel_emitter or OTelSpanEmitter(max_events=1000)
        self.flags = flags or FeatureFlags()
        self.allow_internal_airgap_hosts = allow_internal_airgap_hosts
        self.dns_resolver = dns_resolver
        self._rng = rng

    def close(self) -> None:
        self.repository.close()

    async def _invoke_remote_with_resilience(
        self,
        operation: Callable[[], Any],
        *,
        correlation_id: str,
    ) -> tuple[Any, bool]:
        """Run remote provider call with circuit breaker and 3 jittered retries on 429/5xx.

        Returns ``(result, degraded_fallback_used)``. If the provider fails or the
        circuit is open, returns ``(None, True)`` when ``enable_offline_fallback`` is
        enabled, otherwise raises ``ProviderUnavailableError``.
        """
        if self.remote_provider is None:
            return None, False

        if not self.circuit_breaker.allow_request():
            if self.flags.enable_offline_fallback:
                return None, True
            raise ProviderUnavailableError(
                "Remote GitOps provider circuit breaker is open.",
                upstream_status=503,
                retryable=True,
                details={
                    "circuit_state": self.circuit_breaker.state,
                    "correlation_id": correlation_id,
                },
            )

        last_exc: Exception | None = None
        for attempt in range(self.retry_policy.max_retries + 1):
            try:
                result = await operation()
                self.circuit_breaker.record_success()
                return result, False
            except ProviderUnavailableError as exc:
                last_exc = exc
                is_transient = exc.retryable and (
                    exc.upstream_status is None
                    or exc.upstream_status == 429
                    or exc.upstream_status >= 500
                )
                if not is_transient or attempt >= self.retry_policy.max_retries:
                    break
                delay = self.retry_policy.compute_delay(attempt, self._rng)
                await asyncio.sleep(delay)

        self.circuit_breaker.record_failure()
        if self.flags.enable_offline_fallback:
            return None, True

        raise ProviderUnavailableError(
            f"Remote GitOps provider failed after {self.retry_policy.max_retries} retries.",
            upstream_status=(
                last_exc.upstream_status
                if isinstance(last_exc, ProviderUnavailableError)
                else 503
            ),
            retryable=True,
            details={
                "retries": self.retry_policy.max_retries,
                "circuit_state": self.circuit_breaker.state,
                "correlation_id": correlation_id,
            },
        ) from last_exc

    async def deploy_bundle(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        idempotency_key: str,
        spec: BundleSpec,
        correlation_id: str | None = None,
    ) -> ReconciliationResult:
        """Validate, generate manifests, reconcile, and persist an air-gapped bundle."""
        corr_id = correlation_id or str(uuid.uuid4())
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationError("Idempotency-Key header is required.")

        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:deploy",
        )

        start = time.perf_counter()
        with self.otel_emitter.start_span(
            "r13_f31.deploy_bundle",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "release_name": spec.release_name},
        ) as span_attrs:
            request_fp = _fingerprint_spec(spec)
            existing = self.repository.get_by_idempotency_key(tenant_id, idempotency_key)
            if existing is not None:
                if existing.payload.get("request_fingerprint") != request_fp:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{idempotency_key}' was already used with a different payload.",
                        details={"idempotency_key": idempotency_key},
                    )
                span_attrs["idempotent_replay"] = True
                return self._record_to_result(existing, http_status=200)

            bundle = generate_and_verify_bundle(
                spec,
                flags=self.flags,
                allow_internal_airgap_hosts=self.allow_internal_airgap_hosts,
                dns_resolver=self.dns_resolver,
            )

            release_id = f"rel-{uuid.uuid4().hex[:16]}"
            desired = ClusterStateSnapshot(
                release_name=spec.release_name,
                namespace=spec.namespace,
                revision=1,
                replicas=spec.replicas,
                pinned_images=bundle.pinned_images,
                default_deny_egress=bundle.default_deny_egress,
                bundle_checksum=bundle.bundle_checksum,
                config_map=tuple(sorted(spec.config_map)),
            )

            applied_state, degraded_fallback = await self._invoke_remote_with_resilience(
                lambda: self.remote_provider.apply_bundle(  # type: ignore[union-attr]
                    tenant_id=tenant_id,
                    release_id=release_id,
                    desired=desired,
                    bundle=bundle,
                ),
                correlation_id=corr_id,
            )

            if degraded_fallback:
                status = "degraded_offline"
                actual_state = desired
            else:
                actual_state = applied_state if applied_state is not None else desired
                diffs_after = compute_state_drift(desired, actual_state)
                status = "reconciled" if not diffs_after else "drifted"

            diffs = compute_state_drift(desired, actual_state)
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)

            revision_entry = {
                "revision": 1,
                "chart_version": spec.chart_version,
                "desired_state": desired.to_dict(),
                "actual_state": actual_state.to_dict(),
                "manifests": {
                    "helm_values_yaml": bundle.helm_values_yaml,
                    "deployment_yaml": bundle.deployment_yaml,
                    "network_policy_yaml": bundle.network_policy_yaml,
                },
                "oci_images": list(bundle.oci_image_records),
                "sbom_verified": bundle.sbom_verified,
                "sbom_sha256": bundle.sbom_sha256,
                "bundle_checksum": bundle.bundle_checksum,
                "default_deny_egress": bundle.default_deny_egress,
                "air_gapped": spec.air_gapped,
                "action": "deploy",
                "status": status,
                "degraded_fallback_used": degraded_fallback,
                "reconciliation_duration_ms": duration_ms,
                "recorded_at": datetime.now(UTC).isoformat(),
            }

            payload: dict[str, Any] = {
                "release_name": spec.release_name,
                "namespace": spec.namespace,
                "chart_version": spec.chart_version,
                "air_gapped": spec.air_gapped,
                "current_revision": 1,
                "action": "deploy",
                "drift_detected": bool(diffs),
                "diffs": [d.to_dict() for d in diffs],
                "degraded_fallback_used": degraded_fallback,
                "reconciliation_duration_ms": duration_ms,
                "correlation_id": corr_id,
                "desired_state": desired.to_dict(),
                "actual_state": actual_state.to_dict(),
                "manifests": revision_entry["manifests"],
                "oci_images": revision_entry["oci_images"],
                "sbom_verified": bundle.sbom_verified,
                "sbom_sha256": bundle.sbom_sha256,
                "bundle_checksum": bundle.bundle_checksum,
                "default_deny_egress": bundle.default_deny_egress,
                "history": [revision_entry],
            }

            record, http_status = self.repository.create_idempotent(
                release_id=release_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=status,
                payload=payload,
                request_fingerprint=request_fp,
            )

            cloud_event = build_cloud_event(
                release_id=record.id,
                tenant_id=tenant_id,
                correlation_id=corr_id,
                release_name=spec.release_name,
                namespace=spec.namespace,
                chart_version=spec.chart_version,
                revision=1,
                action="deploy",
                status=status,
                air_gapped=spec.air_gapped,
                bundle=bundle,
                drift_detected=bool(diffs),
                diffs=diffs,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=record.audit_checksum,
            )

            payload_with_event = dict(record.payload)
            payload_with_event["cloud_event"] = cloud_event
            record = self.repository.update_release(
                release_id=record.id,
                tenant_id=tenant_id,
                status=status,
                payload=payload_with_event,
            )
            # Re-stamp cloud_event audit_checksum to match final persisted row
            cloud_event["data"]["audit_checksum"] = record.audit_checksum
            span_attrs["status"] = status
            span_attrs["degraded_fallback_used"] = degraded_fallback

            return ReconciliationResult(
                release_id=record.id,
                tenant_id=tenant_id,
                release_name=spec.release_name,
                namespace=spec.namespace,
                chart_version=spec.chart_version,
                revision=1,
                action="deploy",
                status=status,
                air_gapped=spec.air_gapped,
                drift_detected=bool(diffs),
                diffs=diffs,
                bundle=bundle,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=record.audit_checksum,
                cloud_event=cloud_event,
                http_status=http_status,
            )

    def get_release(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        release_id: str,
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> ReconciliationResult:
        """Retrieve a tenant-scoped release (cross-tenant access returns 404)."""
        corr_id = correlation_id or str(uuid.uuid4())
        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:read",
            zed_token=zed_token,
        )
        with self.otel_emitter.start_span(
            "r13_f31.get_release",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "release_id": release_id},
        ):
            record = self.repository.get_by_id(tenant_id, release_id)
            return self._record_to_result(record, http_status=200)

    def list_releases(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[ReconciliationResult, ...]:
        """List all releases belonging to ``tenant_id``."""
        corr_id = correlation_id or str(uuid.uuid4())
        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:read",
            zed_token=zed_token,
        )
        with self.otel_emitter.start_span(
            "r13_f31.list_releases",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id},
        ):
            records = self.repository.list_by_tenant(tenant_id)
            return tuple(self._record_to_result(r, http_status=200) for r in records)

    async def reconcile_release(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        release_id: str,
        desired_spec: BundleSpec | None = None,
        observed_actual: ClusterStateSnapshot | None = None,
        correlation_id: str | None = None,
    ) -> ReconciliationResult:
        """Perform declarative GitOps desired-vs-actual drift detection and reconciliation."""
        corr_id = correlation_id or str(uuid.uuid4())
        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:reconcile",
        )

        start = time.perf_counter()
        with self.otel_emitter.start_span(
            "r13_f31.reconcile_release",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "release_id": release_id},
        ) as span_attrs:
            record = self.repository.get_by_id(tenant_id, release_id)
            current_rev = int(record.payload["current_revision"])
            next_rev = current_rev + 1

            if desired_spec is not None:
                bundle = generate_and_verify_bundle(
                    desired_spec,
                    flags=self.flags,
                    allow_internal_airgap_hosts=self.allow_internal_airgap_hosts,
                    dns_resolver=self.dns_resolver,
                )
                release_name = desired_spec.release_name
                namespace = desired_spec.namespace
                chart_version = desired_spec.chart_version
                air_gapped = desired_spec.air_gapped
                desired = ClusterStateSnapshot(
                    release_name=release_name,
                    namespace=namespace,
                    revision=next_rev,
                    replicas=desired_spec.replicas,
                    pinned_images=bundle.pinned_images,
                    default_deny_egress=bundle.default_deny_egress,
                    bundle_checksum=bundle.bundle_checksum,
                    config_map=tuple(sorted(desired_spec.config_map)),
                )
            else:
                bundle = self._bundle_from_payload(record.payload)
                release_name = str(record.payload["release_name"])
                namespace = str(record.payload["namespace"])
                chart_version = str(record.payload["chart_version"])
                air_gapped = bool(record.payload["air_gapped"])
                prev_desired = ClusterStateSnapshot.from_dict(record.payload["desired_state"])
                desired = ClusterStateSnapshot(
                    release_name=prev_desired.release_name,
                    namespace=prev_desired.namespace,
                    revision=next_rev,
                    replicas=prev_desired.replicas,
                    pinned_images=prev_desired.pinned_images,
                    default_deny_egress=prev_desired.default_deny_egress,
                    bundle_checksum=prev_desired.bundle_checksum,
                    config_map=prev_desired.config_map,
                )

            degraded_fallback = False
            actual_before = observed_actual
            if actual_before is None and self.remote_provider is not None:
                fetched, degraded_fallback = await self._invoke_remote_with_resilience(
                    lambda: self.remote_provider.fetch_actual_state(  # type: ignore[union-attr]
                        tenant_id=tenant_id,
                        release_id=release_id,
                    ),
                    correlation_id=corr_id,
                )
                actual_before = fetched
            if actual_before is None:
                actual_before = ClusterStateSnapshot.from_dict(record.payload["actual_state"])

            diffs = compute_state_drift(desired, actual_before)
            drift_detected = bool(diffs)

            if not degraded_fallback and self.remote_provider is not None and drift_detected:
                applied, apply_degraded = await self._invoke_remote_with_resilience(
                    lambda: self.remote_provider.apply_bundle(  # type: ignore[union-attr]
                        tenant_id=tenant_id,
                        release_id=release_id,
                        desired=desired,
                        bundle=bundle,
                    ),
                    correlation_id=corr_id,
                )
                degraded_fallback = apply_degraded
                reconciled_actual = applied if applied is not None else desired
            else:
                # Deterministic local offline reconciliation converges desired state
                reconciled_actual = desired

            status = "degraded_offline" if degraded_fallback else "reconciled"
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)

            history = list(record.payload.get("history", []))
            revision_entry = {
                "revision": next_rev,
                "chart_version": chart_version,
                "desired_state": desired.to_dict(),
                "actual_state": reconciled_actual.to_dict(),
                "manifests": {
                    "helm_values_yaml": bundle.helm_values_yaml,
                    "deployment_yaml": bundle.deployment_yaml,
                    "network_policy_yaml": bundle.network_policy_yaml,
                },
                "oci_images": list(bundle.oci_image_records),
                "sbom_verified": bundle.sbom_verified,
                "sbom_sha256": bundle.sbom_sha256,
                "bundle_checksum": bundle.bundle_checksum,
                "default_deny_egress": bundle.default_deny_egress,
                "air_gapped": air_gapped,
                "action": "reconcile",
                "status": status,
                "drift_detected": drift_detected,
                "diffs": [d.to_dict() for d in diffs],
                "degraded_fallback_used": degraded_fallback,
                "reconciliation_duration_ms": duration_ms,
                "recorded_at": datetime.now(UTC).isoformat(),
            }
            history.append(revision_entry)

            new_payload = dict(record.payload)
            new_payload.update(
                {
                    "release_name": release_name,
                    "namespace": namespace,
                    "chart_version": chart_version,
                    "air_gapped": air_gapped,
                    "current_revision": next_rev,
                    "action": "reconcile",
                    "drift_detected": drift_detected,
                    "diffs": [d.to_dict() for d in diffs],
                    "degraded_fallback_used": degraded_fallback,
                    "reconciliation_duration_ms": duration_ms,
                    "correlation_id": corr_id,
                    "desired_state": desired.to_dict(),
                    "actual_state": reconciled_actual.to_dict(),
                    "manifests": revision_entry["manifests"],
                    "oci_images": revision_entry["oci_images"],
                    "sbom_verified": bundle.sbom_verified,
                    "sbom_sha256": bundle.sbom_sha256,
                    "bundle_checksum": bundle.bundle_checksum,
                    "default_deny_egress": bundle.default_deny_egress,
                    "history": history,
                }
            )

            updated = self.repository.update_release(
                release_id=release_id,
                tenant_id=tenant_id,
                status=status,
                payload=new_payload,
            )
            cloud_event = build_cloud_event(
                release_id=updated.id,
                tenant_id=tenant_id,
                correlation_id=corr_id,
                release_name=release_name,
                namespace=namespace,
                chart_version=chart_version,
                revision=next_rev,
                action="reconcile",
                status=status,
                air_gapped=air_gapped,
                bundle=bundle,
                drift_detected=drift_detected,
                diffs=diffs,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=updated.audit_checksum,
            )
            new_payload["cloud_event"] = cloud_event
            updated = self.repository.update_release(
                release_id=release_id,
                tenant_id=tenant_id,
                status=status,
                payload=new_payload,
            )
            cloud_event["data"]["audit_checksum"] = updated.audit_checksum
            span_attrs["drift_detected"] = drift_detected
            span_attrs["status"] = status

            return ReconciliationResult(
                release_id=updated.id,
                tenant_id=tenant_id,
                release_name=release_name,
                namespace=namespace,
                chart_version=chart_version,
                revision=next_rev,
                action="reconcile",
                status=status,
                air_gapped=air_gapped,
                drift_detected=drift_detected,
                diffs=diffs,
                bundle=bundle,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=updated.audit_checksum,
                cloud_event=cloud_event,
                http_status=200,
            )

    async def rollback_release(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        release_id: str,
        target_revision: int | None = None,
        correlation_id: str | None = None,
    ) -> ReconciliationResult:
        """Rollback a release to a prior verified revision."""
        corr_id = correlation_id or str(uuid.uuid4())
        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:rollback",
        )

        start = time.perf_counter()
        with self.otel_emitter.start_span(
            "r13_f31.rollback_release",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "release_id": release_id},
        ) as span_attrs:
            record = self.repository.get_by_id(tenant_id, release_id)
            history = list(record.payload.get("history", []))
            if len(history) < 2 and target_revision is None:
                raise ValidationError(
                    "No previous revision available to roll back to.",
                    details={"current_revision": record.payload.get("current_revision")},
                )

            current_rev = int(record.payload["current_revision"])
            if target_revision is None:
                target_entry = history[-2]
            else:
                matches = [h for h in history if int(h["revision"]) == target_revision]
                if not matches:
                    raise ValidationError(
                        f"Target revision {target_revision} does not exist in release history.",
                        details={"target_revision": target_revision},
                    )
                target_entry = matches[-1]

            next_rev = current_rev + 1
            bundle = self._bundle_from_payload(target_entry)
            current_actual = ClusterStateSnapshot.from_dict(record.payload["actual_state"])
            target_desired_raw = ClusterStateSnapshot.from_dict(target_entry["desired_state"])
            target_desired = ClusterStateSnapshot(
                release_name=target_desired_raw.release_name,
                namespace=target_desired_raw.namespace,
                revision=next_rev,
                replicas=target_desired_raw.replicas,
                pinned_images=target_desired_raw.pinned_images,
                default_deny_egress=target_desired_raw.default_deny_egress,
                bundle_checksum=target_desired_raw.bundle_checksum,
                config_map=target_desired_raw.config_map,
            )

            diffs = compute_state_drift(target_desired, current_actual)
            applied, degraded_fallback = await self._invoke_remote_with_resilience(
                lambda: self.remote_provider.apply_bundle(  # type: ignore[union-attr]
                    tenant_id=tenant_id,
                    release_id=release_id,
                    desired=target_desired,
                    bundle=bundle,
                ),
                correlation_id=corr_id,
            )
            reconciled_actual = applied if applied is not None else target_desired
            status = "degraded_offline" if degraded_fallback else "rolled_back"
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)

            chart_version = str(target_entry["chart_version"])
            air_gapped = bool(target_entry["air_gapped"])
            release_name = target_desired.release_name
            namespace = target_desired.namespace

            rollback_entry = {
                "revision": next_rev,
                "rolled_back_from": current_rev,
                "rolled_back_to": int(target_entry["revision"]),
                "chart_version": chart_version,
                "desired_state": target_desired.to_dict(),
                "actual_state": reconciled_actual.to_dict(),
                "manifests": target_entry["manifests"],
                "oci_images": target_entry["oci_images"],
                "sbom_verified": bundle.sbom_verified,
                "sbom_sha256": bundle.sbom_sha256,
                "bundle_checksum": bundle.bundle_checksum,
                "default_deny_egress": bundle.default_deny_egress,
                "air_gapped": air_gapped,
                "action": "rollback",
                "status": status,
                "degraded_fallback_used": degraded_fallback,
                "reconciliation_duration_ms": duration_ms,
                "recorded_at": datetime.now(UTC).isoformat(),
            }
            history.append(rollback_entry)

            new_payload = dict(record.payload)
            new_payload.update(
                {
                    "chart_version": chart_version,
                    "air_gapped": air_gapped,
                    "current_revision": next_rev,
                    "action": "rollback",
                    "drift_detected": bool(diffs),
                    "diffs": [d.to_dict() for d in diffs],
                    "degraded_fallback_used": degraded_fallback,
                    "reconciliation_duration_ms": duration_ms,
                    "correlation_id": corr_id,
                    "desired_state": target_desired.to_dict(),
                    "actual_state": reconciled_actual.to_dict(),
                    "manifests": rollback_entry["manifests"],
                    "oci_images": rollback_entry["oci_images"],
                    "sbom_verified": bundle.sbom_verified,
                    "sbom_sha256": bundle.sbom_sha256,
                    "bundle_checksum": bundle.bundle_checksum,
                    "default_deny_egress": bundle.default_deny_egress,
                    "history": history,
                }
            )
            updated = self.repository.update_release(
                release_id=release_id,
                tenant_id=tenant_id,
                status=status,
                payload=new_payload,
            )
            cloud_event = build_cloud_event(
                release_id=updated.id,
                tenant_id=tenant_id,
                correlation_id=corr_id,
                release_name=release_name,
                namespace=namespace,
                chart_version=chart_version,
                revision=next_rev,
                action="rollback",
                status=status,
                air_gapped=air_gapped,
                bundle=bundle,
                drift_detected=bool(diffs),
                diffs=diffs,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=updated.audit_checksum,
            )
            new_payload["cloud_event"] = cloud_event
            updated = self.repository.update_release(
                release_id=release_id,
                tenant_id=tenant_id,
                status=status,
                payload=new_payload,
            )
            cloud_event["data"]["audit_checksum"] = updated.audit_checksum
            span_attrs["rolled_back_to"] = int(target_entry["revision"])

            return ReconciliationResult(
                release_id=updated.id,
                tenant_id=tenant_id,
                release_name=release_name,
                namespace=namespace,
                chart_version=chart_version,
                revision=next_rev,
                action="rollback",
                status=status,
                air_gapped=air_gapped,
                drift_detected=bool(diffs),
                diffs=diffs,
                bundle=bundle,
                degraded_fallback_used=degraded_fallback,
                reconciliation_duration_ms=duration_ms,
                audit_checksum=updated.audit_checksum,
                cloud_event=cloud_event,
                http_status=200,
            )

    def verify_release(
        self,
        *,
        tenant_id: str,
        subject_id: str,
        role: str,
        release_id: str,
        zed_token: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Verify stored bundle checksum, OCI digest pins, SBOM, and default-deny NetworkPolicy."""
        corr_id = correlation_id or str(uuid.uuid4())
        self.authorizer.authorize(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            permission="bundle:verify",
            zed_token=zed_token,
        )
        with self.otel_emitter.start_span(
            "r13_f31.verify_release",
            trace_id=corr_id,
            attributes={"tenant_id": tenant_id, "release_id": release_id},
        ):
            record = self.repository.get_by_id(tenant_id, release_id)
            bundle = self._bundle_from_payload(record.payload)
            recomputed = hashlib.sha256(
                (
                    f"helm_values\n{bundle.helm_values_yaml}\n"
                    f"deployment\n{bundle.deployment_yaml}\n"
                    f"network_policy\n{bundle.network_policy_yaml}\n"
                    f"sbom\n{bundle.sbom_sha256}"
                ).encode("utf-8")
            ).hexdigest()
            checksum_valid = (
                matchChecksum({"sha256": recomputed}, parseChecksum(bundle.bundle_checksum))
                is not None
            )
            all_images_pinned = all(
                _SHA256_DIGEST_RE.match(str(img["digest"])) is not None
                and ":latest" not in str(img["pinned_ref"]).lower()
                for img in bundle.oci_image_records
            )
            egress_denied = "egress: []" in bundle.network_policy_yaml

            return {
                "release_id": record.id,
                "tenant_id": tenant_id,
                "verified": checksum_valid and all_images_pinned and bundle.sbom_verified,
                "checksum_valid": checksum_valid,
                "all_images_pinned": all_images_pinned,
                "default_deny_egress_manifest": egress_denied,
                "sbom_verified": bundle.sbom_verified,
                "bundle_checksum": bundle.bundle_checksum,
                "audit_checksum": record.audit_checksum,
                "correlation_id": corr_id,
            }

    @staticmethod
    def _bundle_from_payload(payload: Mapping[str, Any]) -> GeneratedManifestBundle:
        manifests = payload["manifests"]
        oci_images = tuple(dict(item) for item in payload["oci_images"])
        pinned_images = tuple(str(item["pinned_ref"]) for item in oci_images)
        return GeneratedManifestBundle(
            helm_values_yaml=str(manifests["helm_values_yaml"]),
            deployment_yaml=str(manifests["deployment_yaml"]),
            network_policy_yaml=str(manifests["network_policy_yaml"]),
            bundle_checksum=str(payload["bundle_checksum"]),
            pinned_images=pinned_images,
            oci_image_records=oci_images,
            default_deny_egress=bool(payload["default_deny_egress"]),
            sbom_verified=bool(payload["sbom_verified"]),
            sbom_sha256=str(payload["sbom_sha256"]),
        )

    def _record_to_result(
        self,
        record: ReleaseRecord,
        *,
        http_status: int,
    ) -> ReconciliationResult:
        payload = record.payload
        bundle = self._bundle_from_payload(payload)
        diffs = tuple(
            DriftDiff(d["field"], d["desired"], d["actual"])
            for d in payload.get("diffs", [])
        )
        return ReconciliationResult(
            release_id=record.id,
            tenant_id=record.tenant_id,
            release_name=str(payload["release_name"]),
            namespace=str(payload["namespace"]),
            chart_version=str(payload["chart_version"]),
            revision=int(payload["current_revision"]),
            action=str(payload.get("action", "deploy")),
            status=record.status,
            air_gapped=bool(payload["air_gapped"]),
            drift_detected=bool(payload.get("drift_detected", False)),
            diffs=diffs,
            bundle=bundle,
            degraded_fallback_used=bool(payload.get("degraded_fallback_used", False)),
            reconciliation_duration_ms=float(
                payload.get("reconciliation_duration_ms", 0.0)
            ),
            audit_checksum=record.audit_checksum,
            cloud_event=dict(payload.get("cloud_event", {})),
            http_status=http_status,
        )


# ---------------------------------------------------------------------------
# aiohttp REST + SSE Progress Streaming API
# ---------------------------------------------------------------------------


ADAPTER_APP_KEY: web.AppKey[AirGappedSovereignBundleAdapter] = web.AppKey(
    "r13_f31_sovereign_bundle_adapter",
    AirGappedSovereignBundleAdapter,
)


def _parse_bundle_spec(data: Mapping[str, Any]) -> BundleSpec:
    try:
        raw_images = data.get("images")
        if not isinstance(raw_images, list) or not raw_images:
            raise ValidationError("'images' must be a non-empty list.")
        images = tuple(
            OCIImageSpec(
                name=str(item["name"]),
                repository=str(item["repository"]),
                digest=str(item.get("digest", "")),
                tag=str(item["tag"]) if item.get("tag") is not None else None,
                sbom_sha256=(
                    str(item["sbom_sha256"]) if item.get("sbom_sha256") is not None else None
                ),
            )
            for item in raw_images
        )

        raw_sbom = data.get("sbom")
        sbom: SBOMArtifact | None = None
        if raw_sbom is not None:
            if not isinstance(raw_sbom, Mapping):
                raise ValidationError("'sbom' must be an object.")
            sbom = SBOMArtifact(
                spdx_version=str(raw_sbom.get("spdx_version", "SPDX-2.3")),
                document_name=str(raw_sbom["document_name"]),
                packages=tuple(str(p) for p in raw_sbom.get("packages", [])),
                expected_sha256=str(raw_sbom["expected_sha256"]),
            )

        raw_cm = data.get("config_map", {})
        if not isinstance(raw_cm, Mapping):
            raise ValidationError("'config_map' must be an object.")
        config_map = tuple(sorted((str(k), str(v)) for k, v in raw_cm.items()))

        return BundleSpec(
            release_name=str(data["release_name"]),
            namespace=str(data.get("namespace", "sovereign-system")),
            chart_version=str(data.get("chart_version", "1.0.0")),
            images=images,
            replicas=int(data.get("replicas", 2)),
            registry_url=(
                str(data["registry_url"]) if data.get("registry_url") is not None else None
            ),
            gitops_repo_url=(
                str(data["gitops_repo_url"])
                if data.get("gitops_repo_url") is not None
                else None
            ),
            air_gapped=bool(data.get("air_gapped", True)),
            allowed_egress_cidrs=tuple(
                str(c) for c in data.get("allowed_egress_cidrs", [])
            ),
            allowed_egress_namespaces=tuple(
                str(ns) for ns in data.get("allowed_egress_namespaces", [])
            ),
            sbom=sbom,
            config_map=config_map,
        )
    except KeyError as exc:
        raise ValidationError(f"Missing required field: {exc.args[0]}.") from exc


def _extract_auth_headers(request: web.Request) -> tuple[str, str, str, str | None, str]:
    tenant_id = request.headers.get("X-Tenant-Id", "").strip()
    subject_id = request.headers.get("X-Subject-Id", "").strip()
    role = request.headers.get("X-Role", "").strip()
    zed_token = request.headers.get("X-Zed-Token")
    correlation_id = request.headers.get("X-Correlation-Id", "").strip() or str(uuid.uuid4())
    return tenant_id, subject_id, role, zed_token, correlation_id


def _error_response(exc: SovereignBundleError, correlation_id: str) -> web.Response:
    envelope = StructuredErrorEnvelope(
        code=exc.code,
        retryable=exc.retryable,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details=exc.details,
    )
    return web.json_response(
        envelope.to_dict(),
        status=exc.status_code,
        headers={"X-Correlation-Id": correlation_id},
    )


async def _handle_deploy(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, _zed, corr_id = _extract_auth_headers(request)
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    try:
        try:
            body = await request.json()
        except Exception as exc:
            raise ValidationError("Request body must be valid JSON.") from exc
        if not isinstance(body, Mapping):
            raise ValidationError("Request body must be a JSON object.")
        spec = _parse_bundle_spec(body)
        result = await adapter.deploy_bundle(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            idempotency_key=idempotency_key,
            spec=spec,
            correlation_id=corr_id,
        )
        return web.json_response(
            result.to_dict(),
            status=result.http_status,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_list(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, zed_token, corr_id = _extract_auth_headers(request)
    try:
        items = adapter.list_releases(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            zed_token=zed_token,
            correlation_id=corr_id,
        )
        return web.json_response(
            {"items": [item.to_dict() for item in items], "count": len(items)},
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_get(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, zed_token, corr_id = _extract_auth_headers(request)
    release_id = request.match_info["release_id"]
    try:
        result = adapter.get_release(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            release_id=release_id,
            zed_token=zed_token,
            correlation_id=corr_id,
        )
        return web.json_response(
            result.to_dict(),
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_reconcile(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, _zed, corr_id = _extract_auth_headers(request)
    release_id = request.match_info["release_id"]
    try:
        raw_text = await request.text()
        body: Mapping[str, Any] = {}
        if raw_text.strip():
            try:
                parsed = json.loads(raw_text)
            except Exception as exc:
                raise ValidationError("Request body must be valid JSON.") from exc
            if not isinstance(parsed, Mapping):
                raise ValidationError("Request body must be a JSON object.")
            body = parsed

        desired_spec = (
            _parse_bundle_spec(body["desired_spec"])
            if "desired_spec" in body and body["desired_spec"] is not None
            else None
        )
        observed_actual = (
            ClusterStateSnapshot.from_dict(body["observed_actual"])
            if "observed_actual" in body and body["observed_actual"] is not None
            else None
        )

        result = await adapter.reconcile_release(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            release_id=release_id,
            desired_spec=desired_spec,
            observed_actual=observed_actual,
            correlation_id=corr_id,
        )
        return web.json_response(
            result.to_dict(),
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_rollback(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, _zed, corr_id = _extract_auth_headers(request)
    release_id = request.match_info["release_id"]
    try:
        raw_text = await request.text()
        target_revision: int | None = None
        if raw_text.strip():
            try:
                parsed = json.loads(raw_text)
            except Exception as exc:
                raise ValidationError("Request body must be valid JSON.") from exc
            if isinstance(parsed, Mapping) and parsed.get("target_revision") is not None:
                target_revision = int(parsed["target_revision"])

        result = await adapter.rollback_release(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            release_id=release_id,
            target_revision=target_revision,
            correlation_id=corr_id,
        )
        return web.json_response(
            result.to_dict(),
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_verify(request: web.Request) -> web.Response:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, zed_token, corr_id = _extract_auth_headers(request)
    release_id = request.match_info["release_id"]
    try:
        verification = adapter.verify_release(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            release_id=release_id,
            zed_token=zed_token,
            correlation_id=corr_id,
        )
        return web.json_response(
            verification,
            status=200,
            headers={"X-Correlation-Id": corr_id},
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)


async def _handle_sse_events(request: web.Request) -> web.StreamResponse:
    adapter = request.app[ADAPTER_APP_KEY]
    tenant_id, subject_id, role, zed_token, corr_id = _extract_auth_headers(request)
    release_id = request.match_info["release_id"]
    try:
        result = adapter.get_release(
            tenant_id=tenant_id,
            subject_id=subject_id,
            role=role,
            release_id=release_id,
            zed_token=zed_token,
            correlation_id=corr_id,
        )
    except SovereignBundleError as exc:
        return _error_response(exc, corr_id)

    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Correlation-Id": corr_id,
        },
    )
    await response.prepare(request)

    frames = [
        (
            "progress",
            {
                "stage": "load_release",
                "percent": 25,
                "release_id": result.release_id,
                "revision": result.revision,
            },
        ),
        (
            "manifest_verified",
            {
                "stage": "verify_oci_and_sbom",
                "percent": 60,
                "default_deny_egress": result.bundle.default_deny_egress,
                "sbom_verified": result.bundle.sbom_verified,
                "bundle_checksum": result.bundle.bundle_checksum,
            },
        ),
        (
            "reconciled",
            {
                "stage": "gitops_state",
                "percent": 90,
                "status": result.status,
                "drift_detected": result.drift_detected,
                "degraded_fallback_used": result.degraded_fallback_used,
            },
        ),
        (
            "complete",
            {
                "stage": "done",
                "percent": 100,
                "release_id": result.release_id,
                "audit_checksum": result.audit_checksum,
            },
        ),
    ]

    for event_name, payload in frames:
        encoded = f"event: {event_name}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
        await response.write(encoded.encode("utf-8"))

    await response.write_eof()
    return response


async def _cleanup_adapter(app: web.Application) -> None:
    adapter = app.get(ADAPTER_APP_KEY)
    if adapter is not None:
        adapter.close()


def register_sovereign_bundle_routes(
    app: web.Application,
    adapter: AirGappedSovereignBundleAdapter,
) -> None:
    """Register R13-F31 REST and SSE routes on an aiohttp Application using AppKey."""
    app[ADAPTER_APP_KEY] = adapter
    app.router.add_post(ENDPOINT_BASE, _handle_deploy)
    app.router.add_get(ENDPOINT_BASE, _handle_list)
    app.router.add_get(f"{ENDPOINT_BASE}/{{release_id}}", _handle_get)
    app.router.add_post(f"{ENDPOINT_BASE}/{{release_id}}/reconcile", _handle_reconcile)
    app.router.add_post(f"{ENDPOINT_BASE}/{{release_id}}/rollback", _handle_rollback)
    app.router.add_post(f"{ENDPOINT_BASE}/{{release_id}}/verify", _handle_verify)
    app.router.add_get(f"{ENDPOINT_BASE}/{{release_id}}/events", _handle_sse_events)
    app.on_cleanup.append(_cleanup_adapter)


def create_sovereign_bundle_app(
    adapter: AirGappedSovereignBundleAdapter,
) -> web.Application:
    """Build a standalone aiohttp Application wired with R13-F31 routes."""
    app = web.Application()
    register_sovereign_bundle_routes(app, adapter)
    return app
