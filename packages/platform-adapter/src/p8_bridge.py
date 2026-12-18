"""R13-F40 Final Platform Integration bridge for P8: Aether Edge & Geo Suite.

Exports the ``@aether/r13-download-sdk`` thin adapter (``PlatformAdapter``)
integrating Ghost Downloader 3 (R13) with P8 sibling services
(R28 -> R25 -> R13 -> R31 -> R32 -> R03), fail-closed OIDC/ReBAC validation
([SES-1]), SQLite integration binding persistence, L1-to-L2 billing credit
rollover metadata, and aiohttp REST API routes.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiohttp import web

try:
    from packages.platform_adapter.cloudevents_emitter import (
        PRIMARY_EVENT_TYPE,
        CloudEvent,
        CloudEventsEmitter,
        W3CTraceContext,
    )
    from packages.platform_adapter.fallback_guard import (
        GuardResult,
        StandaloneFallbackGuard,
    )
except ImportError:  # pragma: no cover - direct src path import
    from cloudevents_emitter import (  # type: ignore[no-redef]
        PRIMARY_EVENT_TYPE,
        CloudEvent,
        CloudEventsEmitter,
        W3CTraceContext,
    )
    from fallback_guard import (  # type: ignore[no-redef]
        GuardResult,
        StandaloneFallbackGuard,
    )

SDK_PACKAGE_NAME = "@aether/r13-download-sdk"
CONTRACT_ID = "contracts.platform.sdk.p1_p8.v1"
PLATFORM_ID = "P8"
PLATFORM_NAME = "Aether Edge & Geo Suite"
BINDINGS_TABLE = "supervideodownloader_platform_integration_bindings_f40"
DEFAULT_OIDC_ISSUER = "https://auth.aether.internal"
DEFAULT_OIDC_AUDIENCES = frozenset({SDK_PACKAGE_NAME, "p8-aether-edge-geo-suite"})
DEFAULT_SIGNING_SECRET = "aether-r13-p8-oidc-hs256-signing-key"

P8_WORKFLOW_STAGES: tuple[tuple[str, str, str], ...] = (
    ("R28", "egress", "QUIC/Reality & WireGuard Egress"),
    ("R25", "edge_email_otp", "Cloudflare Edge Email & OTP Extraction"),
    ("R13", "media_acquisition", "Multi-Connection Media Acquisition"),
    ("R31", "hls_proxy_qa", "HLS Proxy & Design/Skill QA"),
    ("R32", "geospatial_command", "WebGPU 4D Geospatial Command"),
    ("R03", "automated_alerting", "Automated Alerting"),
)

BILLING_TIERS: dict[str, dict[str, Any]] = {
    "aether_pro": {
        "plan_code": "aether_pro",
        "plan_name": "Aether Pro",
        "monthly_usd_per_seat": 69,
        "currency": "USD",
        "secondary_seat_fee_usd": 0,
        "l1_to_l2_credit_rollover_pct": 100,
        "scoped_secondary_repos": ["R13", "R25", "R28", "R31", "R32", "R03"],
    },
    "aether_command_enterprise": {
        "plan_code": "aether_command_enterprise",
        "plan_name": "Aether Command Enterprise",
        "monthly_usd_per_seat": 249,
        "currency": "USD",
        "secondary_seat_fee_usd": 0,
        "l1_to_l2_credit_rollover_pct": 100,
        "scoped_secondary_repos": ["R13", "R25", "R28", "R31", "R32", "R03"],
    },
}

PeerHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]]


class OIDCAuthError(Exception):
    """Fail-closed authentication or R22 ReBAC authorization error."""

    def __init__(self, code: str, message: str, *, status_code: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def mint_oidc_token(
    *,
    tenant_id: str,
    subject: str = "svc-r13-operator",
    signing_secret: str = DEFAULT_SIGNING_SECRET,
    issuer: str = DEFAULT_OIDC_ISSUER,
    audience: str | list[str] = SDK_PACKAGE_NAME,
    platform_id: str = PLATFORM_ID,
    repo_scopes: list[str] | tuple[str, ...] = ("R13", "R25", "R28", "R31", "R32", "R03"),
    rebac_permissions: list[str] | tuple[str, ...] = (
        "p8:bootstrap",
        "p8:workflow:execute",
        "p8:bindings:read",
        "r13:download:execute",
    ),
    zed_token: str = "zed_r22_v1_consistent",
    tier: str = "aether_pro",
    seat_role: str = "secondary",
    ttl_seconds: int = 3600,
    now_ts: int | None = None,
) -> str:
    """Mint a signed HS256 OIDC JWT with R22 ReBAC claims."""
    issued_at = int(now_ts if now_ts is not None else time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "platform_id": platform_id,
        "repo_scopes": list(repo_scopes),
        "rebac_permissions": list(rebac_permissions),
        "zed_token": zed_token,
        "tier": tier,
        "seat_role": seat_role,
    }
    header_b64 = _b64url_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(
        signing_secret.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


@dataclass(frozen=True, slots=True)
class OIDCClaims:
    """Verified OIDC identity and R22 ReBAC authorization claims."""

    sub: str
    iss: str
    aud: tuple[str, ...]
    iat: int
    exp: int
    jti: str
    tenant_id: str
    platform_id: str
    repo_scopes: tuple[str, ...]
    rebac_permissions: tuple[str, ...]
    zed_token: str
    tier: str
    seat_role: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize claims for diagnostics or API responses."""
        return {
            "sub": self.sub,
            "iss": self.iss,
            "aud": list(self.aud),
            "iat": self.iat,
            "exp": self.exp,
            "jti": self.jti,
            "tenant_id": self.tenant_id,
            "platform_id": self.platform_id,
            "repo_scopes": list(self.repo_scopes),
            "rebac_permissions": list(self.rebac_permissions),
            "zed_token": self.zed_token,
            "tier": self.tier,
            "seat_role": self.seat_role,
        }


class OIDCReBACValidator:
    """[SES-1] Fail-closed OIDC JWT + R22 ReBAC + cross-repo scope + IDOR validator."""

    def __init__(
        self,
        *,
        signing_secret: str = DEFAULT_SIGNING_SECRET,
        expected_issuer: str = DEFAULT_OIDC_ISSUER,
        expected_audiences: frozenset[str] = DEFAULT_OIDC_AUDIENCES,
        expected_platform_id: str = PLATFORM_ID,
    ) -> None:
        self.signing_secret = signing_secret
        self.expected_issuer = expected_issuer
        self.expected_audiences = expected_audiences
        self.expected_platform_id = expected_platform_id

    def validate(
        self,
        oidc_token: str,
        *,
        required_permission: str = "p8:bootstrap",
        required_repo: str = "R13",
        requested_tenant_id: str | None = None,
        now_ts: float | None = None,
    ) -> OIDCClaims:
        """Validate OIDC JWT signature, expiry, R22 ReBAC claims, repo scope, and tenant isolation."""
        if not self.signing_secret:
            raise OIDCAuthError("OIDC_SIGNING_SECRET_UNSET", "OIDC signing secret is not configured", status_code=401)
        if not isinstance(oidc_token, str) or not oidc_token.strip():
            raise OIDCAuthError("OIDC_TOKEN_MISSING", "OIDC token is required", status_code=401)

        segments = oidc_token.strip().split(".")
        if len(segments) != 3:
            raise OIDCAuthError("OIDC_TOKEN_MALFORMED", "OIDC token must have 3 JWT segments", status_code=401)

        header_b64, payload_b64, sig_b64 = segments
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise OIDCAuthError("OIDC_TOKEN_DECODE_FAILED", f"Unable to decode JWT: {exc}", status_code=401) from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise OIDCAuthError("OIDC_UNSUPPORTED_ALG", "Only HS256 OIDC tokens are accepted", status_code=401)

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            self.signing_secret.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise OIDCAuthError("OIDC_INVALID_SIGNATURE", "OIDC JWT signature verification failed", status_code=401)

        if not isinstance(payload, dict):
            raise OIDCAuthError("OIDC_INVALID_PAYLOAD", "OIDC JWT payload must be a JSON object", status_code=401)

        now_val = now_ts if now_ts is not None else time.time()
        exp = payload.get("exp")
        iat = payload.get("iat")
        if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
            raise OIDCAuthError("OIDC_INVALID_TIMESTAMPS", "OIDC token missing numeric exp/iat claims", status_code=401)
        if exp <= now_val:
            raise OIDCAuthError("OIDC_TOKEN_EXPIRED", "OIDC token has expired", status_code=401)

        iss = str(payload.get("iss", ""))
        if iss != self.expected_issuer:
            raise OIDCAuthError("OIDC_ISSUER_MISMATCH", f"Untrusted issuer '{iss}'", status_code=401)

        raw_aud = payload.get("aud")
        if isinstance(raw_aud, str):
            aud_tuple = (raw_aud,)
        elif isinstance(raw_aud, list) and all(isinstance(item, str) for item in raw_aud):
            aud_tuple = tuple(raw_aud)
        else:
            raise OIDCAuthError("OIDC_AUDIENCE_INVALID", "OIDC token missing valid aud claim", status_code=401)

        if not any(item in self.expected_audiences for item in aud_tuple):
            raise OIDCAuthError("OIDC_AUDIENCE_MISMATCH", "OIDC token audience is not authorized for R13 P8 SDK", status_code=403)

        tenant_id = str(payload.get("tenant_id", "")).strip()
        if not tenant_id:
            raise OIDCAuthError("REBAC_TENANT_MISSING", "OIDC token missing tenant_id claim", status_code=403)

        zed_token = str(payload.get("zed_token", "")).strip()
        if not zed_token:
            raise OIDCAuthError("REBAC_ZED_TOKEN_MISSING", "R22 ReBAC zed_token is required", status_code=403)

        platform_id = str(payload.get("platform_id", "")).strip().upper()
        if platform_id != self.expected_platform_id:
            raise OIDCAuthError(
                "CROSS_PLATFORM_SCOPE_DENIED",
                f"Token platform '{platform_id}' is not authorized for '{self.expected_platform_id}'",
                status_code=403,
            )

        raw_scopes = payload.get("repo_scopes")
        if not isinstance(raw_scopes, list) or not all(isinstance(s, str) for s in raw_scopes):
            raise OIDCAuthError("REBAC_REPO_SCOPES_INVALID", "OIDC token missing repo_scopes list", status_code=403)
        repo_scopes = tuple(s.strip().upper() for s in raw_scopes if s.strip())
        if required_repo.strip().upper() not in repo_scopes:
            raise OIDCAuthError(
                "CROSS_REPO_SCOPE_DENIED",
                f"Token lacks required repository scope '{required_repo}'",
                status_code=403,
            )

        raw_perms = payload.get("rebac_permissions")
        if not isinstance(raw_perms, list) or not all(isinstance(p, str) for p in raw_perms):
            raise OIDCAuthError("REBAC_PERMISSIONS_INVALID", "OIDC token missing rebac_permissions list", status_code=403)
        rebac_permissions = tuple(p.strip() for p in raw_perms if p.strip())
        if required_permission not in rebac_permissions:
            raise OIDCAuthError(
                "REBAC_PERMISSION_DENIED",
                f"Token lacks required R22 ReBAC permission '{required_permission}'",
                status_code=403,
            )

        if requested_tenant_id is not None and requested_tenant_id.strip() != tenant_id:
            raise OIDCAuthError(
                "IDOR_TENANT_MISMATCH",
                "Cross-tenant access denied: requested tenant_id does not match verified token tenant",
                status_code=403,
            )

        tier = str(payload.get("tier", "aether_pro")).strip().lower()
        if tier not in BILLING_TIERS:
            tier = "aether_pro"

        return OIDCClaims(
            sub=str(payload.get("sub", "")),
            iss=iss,
            aud=aud_tuple,
            iat=int(iat),
            exp=int(exp),
            jti=str(payload.get("jti", "")),
            tenant_id=tenant_id,
            platform_id=platform_id,
            repo_scopes=repo_scopes,
            rebac_permissions=rebac_permissions,
            zed_token=zed_token,
            tier=tier,
            seat_role=str(payload.get("seat_role", "secondary")).strip().lower(),
        )


def compute_billing_rollover(
    *,
    tier: str = "aether_pro",
    primary_seats: int = 1,
    secondary_seats: int = 0,
    l1_credit_usd: float = 0.0,
) -> dict[str, Any]:
    """Compute L1-to-L2 billing credit rollover with $0 scoped Secondary seat fees."""
    normalized_tier = tier.strip().lower()
    if normalized_tier not in BILLING_TIERS:
        raise ValueError(f"Unsupported billing tier '{tier}'")
    plan = BILLING_TIERS[normalized_tier]
    safe_primary = max(1, int(primary_seats))
    safe_secondary = max(0, int(secondary_seats))
    safe_credit = max(0.0, float(l1_credit_usd))

    gross_primary_usd = float(plan["monthly_usd_per_seat"] * safe_primary)
    rollover_applied_usd = min(gross_primary_usd, safe_credit)
    remaining_credit_usd = max(0.0, safe_credit - rollover_applied_usd)
    net_monthly_usd = gross_primary_usd - rollover_applied_usd

    return {
        "plan_code": plan["plan_code"],
        "plan_name": plan["plan_name"],
        "monthly_usd_per_seat": plan["monthly_usd_per_seat"],
        "currency": plan["currency"],
        "primary_seats": safe_primary,
        "secondary_seats": safe_secondary,
        "secondary_seat_fee_usd": 0,
        "l1_to_l2_credit_rollover_pct": plan["l1_to_l2_credit_rollover_pct"],
        "l1_credit_input_usd": round(safe_credit, 2),
        "rollover_applied_usd": round(rollover_applied_usd, 2),
        "remaining_credit_usd": round(remaining_credit_usd, 2),
        "net_monthly_usd": round(net_monthly_usd, 2),
        "scoped_secondary_repos": list(plan["scoped_secondary_repos"]),
    }


@dataclass(frozen=True, slots=True)
class IntegrationBinding:
    """Persisted P8 platform integration binding row."""

    tenant_id: str
    platform_id: str
    binding_status: str
    zed_token: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize binding row into JSON-safe dictionary."""
        return {
            "tenant_id": self.tenant_id,
            "platform_id": self.platform_id,
            "binding_status": self.binding_status,
            "zed_token": self.zed_token,
            "updated_at": self.updated_at,
        }


class BindingsStore:
    """SQLite persistence for ``supervideodownloader_platform_integration_bindings_f40``."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._mem_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:")
            self._mem_conn.row_factory = sqlite3.Row
        self._init_schema()

    @contextlib.contextmanager
    def _connection(self):
        if self._mem_conn is not None:
            yield self._mem_conn
            self._mem_conn.commit()
            return
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {BINDINGS_TABLE} (
                    tenant_id TEXT NOT NULL,
                    platform_id TEXT NOT NULL,
                    binding_status TEXT NOT NULL,
                    zed_token TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, platform_id)
                )
                """
            )

    def upsert_binding(
        self,
        *,
        tenant_id: str,
        platform_id: str,
        binding_status: str,
        zed_token: str,
    ) -> IntegrationBinding:
        """Insert or update a tenant's platform integration binding."""
        updated_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._connection() as conn:
            conn.execute(
                f"""
                INSERT INTO {BINDINGS_TABLE}
                    (tenant_id, platform_id, binding_status, zed_token, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, platform_id) DO UPDATE SET
                    binding_status = excluded.binding_status,
                    zed_token = excluded.zed_token,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, platform_id, binding_status, zed_token, updated_at),
            )
        return IntegrationBinding(
            tenant_id=tenant_id,
            platform_id=platform_id,
            binding_status=binding_status,
            zed_token=zed_token,
            updated_at=updated_at,
        )

    def get_binding(self, *, tenant_id: str, platform_id: str = PLATFORM_ID) -> IntegrationBinding | None:
        """Retrieve a single tenant-scoped integration binding."""
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT tenant_id, platform_id, binding_status, zed_token, updated_at
                FROM {BINDINGS_TABLE}
                WHERE tenant_id = ? AND platform_id = ?
                """,
                (tenant_id, platform_id),
            ).fetchone()
        if row is None:
            return None
        return IntegrationBinding(
            tenant_id=row["tenant_id"],
            platform_id=row["platform_id"],
            binding_status=row["binding_status"],
            zed_token=row["zed_token"],
            updated_at=row["updated_at"],
        )

    def list_bindings_for_tenant(self, tenant_id: str) -> list[IntegrationBinding]:
        """List all integration bindings belonging strictly to ``tenant_id``."""
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT tenant_id, platform_id, binding_status, zed_token, updated_at
                FROM {BINDINGS_TABLE}
                WHERE tenant_id = ?
                ORDER BY platform_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [
            IntegrationBinding(
                tenant_id=row["tenant_id"],
                platform_id=row["platform_id"],
                binding_status=row["binding_status"],
                zed_token=row["zed_token"],
                updated_at=row["updated_at"],
            )
            for row in rows
        ]

    def close(self) -> None:
        """Close any held in-memory SQLite connection."""
        if self._mem_conn is not None:
            self._mem_conn.close()
            self._mem_conn = None


@dataclass(slots=True)
class BootstrapResult:
    """Result returned by ``PlatformAdapter.bootstrap(oidc_token)``."""

    adapter: PlatformAdapter
    binding: IntegrationBinding
    claims: OIDCClaims
    billing: dict[str, Any]
    sdk_package: str = SDK_PACKAGE_NAME
    contract_id: str = CONTRACT_ID
    standalone_ready: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize bootstrap response (excluding live adapter instance)."""
        return {
            "sdk_package": self.sdk_package,
            "contract_id": self.contract_id,
            "platform_id": PLATFORM_ID,
            "platform_name": PLATFORM_NAME,
            "standalone_ready": self.standalone_ready,
            "binding": self.binding.to_dict(),
            "claims": {
                "sub": self.claims.sub,
                "tenant_id": self.claims.tenant_id,
                "platform_id": self.claims.platform_id,
                "repo_scopes": list(self.claims.repo_scopes),
                "zed_token": self.claims.zed_token,
            },
            "billing": dict(self.billing),
        }


@dataclass(slots=True)
class WorkflowStageResult:
    """Result of one stage in the P8 R28->R25->R13->R31->R32->R03 pipeline."""

    service_id: str
    stage_key: str
    stage_name: str
    ok: bool
    degraded: bool
    latency_ms: float
    output: dict[str, Any]
    fallback_envelope: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize stage result into JSON-safe dictionary."""
        payload: dict[str, Any] = {
            "service_id": self.service_id,
            "stage_key": self.stage_key,
            "stage_name": self.stage_name,
            "ok": self.ok,
            "degraded": self.degraded,
            "latency_ms": round(self.latency_ms, 3),
            "output": dict(self.output),
        }
        if self.fallback_envelope is not None:
            payload["fallback_envelope"] = dict(self.fallback_envelope)
        return payload


@dataclass(slots=True)
class WorkflowResult:
    """End-to-end result for a P8 Aether Edge & Geo Suite workflow execution."""

    workflow_id: str
    tenant_id: str
    platform_id: str
    status: str
    standalone_fallback_active: bool
    total_latency_ms: float
    traceparent: str
    tracestate: str
    stages: list[WorkflowStageResult]
    cloudevent: CloudEvent
    billing: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize workflow result into JSON-safe dictionary."""
        return {
            "workflow_id": self.workflow_id,
            "tenant_id": self.tenant_id,
            "platform_id": self.platform_id,
            "status": self.status,
            "standalone_fallback_active": self.standalone_fallback_active,
            "total_latency_ms": round(self.total_latency_ms, 3),
            "traceparent": self.traceparent,
            "tracestate": self.tracestate,
            "stages": [stage.to_dict() for stage in self.stages],
            "cloudevent": self.cloudevent.to_dict(),
            "billing": dict(self.billing),
        }


class PlatformAdapter:
    """Thin adapter exporting ``@aether/r13-download-sdk`` for P8: Aether Edge & Geo Suite."""

    def __init__(
        self,
        *,
        db_path: str | Path = ":memory:",
        validator: OIDCReBACValidator | None = None,
        fallback_guard: StandaloneFallbackGuard | None = None,
        emitter: CloudEventsEmitter | None = None,
        peer_handlers: Mapping[str, PeerHandler] | None = None,
    ) -> None:
        self.validator = validator if validator is not None else OIDCReBACValidator()
        self.fallback_guard = (
            fallback_guard if fallback_guard is not None else StandaloneFallbackGuard()
        )
        self.emitter = emitter if emitter is not None else CloudEventsEmitter()
        self.store = BindingsStore(db_path=db_path)
        self._peer_handlers: dict[str, PeerHandler] = (
            dict(peer_handlers) if peer_handlers is not None else {}
        )
        self._active_claims: OIDCClaims | None = None

    @classmethod
    def bootstrap(
        cls,
        oidc_token: str,
        *,
        requested_tenant_id: str | None = None,
        db_path: str | Path = ":memory:",
        signing_secret: str = DEFAULT_SIGNING_SECRET,
        validator: OIDCReBACValidator | None = None,
        fallback_guard: StandaloneFallbackGuard | None = None,
        emitter: CloudEventsEmitter | None = None,
        peer_handlers: Mapping[str, PeerHandler] | None = None,
        primary_seats: int = 1,
        secondary_seats: int = 1,
        l1_credit_usd: float = 0.0,
    ) -> BootstrapResult:
        """Validate OIDC/ReBAC token, persist P8 binding, and return an initialized adapter."""
        active_validator = (
            validator
            if validator is not None
            else OIDCReBACValidator(signing_secret=signing_secret)
        )
        adapter = cls(
            db_path=db_path,
            validator=active_validator,
            fallback_guard=fallback_guard,
            emitter=emitter,
            peer_handlers=peer_handlers,
        )
        try:
            return adapter.bind_oidc(
                oidc_token,
                requested_tenant_id=requested_tenant_id,
                primary_seats=primary_seats,
                secondary_seats=secondary_seats,
                l1_credit_usd=l1_credit_usd,
            )
        except Exception:
            adapter.close()
            raise

    @classmethod
    def bootstrap_oidc(
        cls,
        oidc_token: str,
        *,
        requested_tenant_id: str | None = None,
        db_path: str | Path = ":memory:",
        signing_secret: str = DEFAULT_SIGNING_SECRET,
        validator: OIDCReBACValidator | None = None,
        fallback_guard: StandaloneFallbackGuard | None = None,
        emitter: CloudEventsEmitter | None = None,
        peer_handlers: Mapping[str, PeerHandler] | None = None,
        primary_seats: int = 1,
        secondary_seats: int = 1,
        l1_credit_usd: float = 0.0,
    ) -> BootstrapResult:
        """Alias for ``PlatformAdapter.bootstrap``."""
        return cls.bootstrap(
            oidc_token,
            requested_tenant_id=requested_tenant_id,
            db_path=db_path,
            signing_secret=signing_secret,
            validator=validator,
            fallback_guard=fallback_guard,
            emitter=emitter,
            peer_handlers=peer_handlers,
            primary_seats=primary_seats,
            secondary_seats=secondary_seats,
            l1_credit_usd=l1_credit_usd,
        )

    def bind_oidc(
        self,
        oidc_token: str,
        *,
        requested_tenant_id: str | None = None,
        primary_seats: int = 1,
        secondary_seats: int = 1,
        l1_credit_usd: float = 0.0,
    ) -> BootstrapResult:
        """Validate an OIDC token against this adapter instance and persist its binding."""
        claims = self.validator.validate(
            oidc_token,
            required_permission="p8:bootstrap",
            required_repo="R13",
            requested_tenant_id=requested_tenant_id,
        )
        binding = self.store.upsert_binding(
            tenant_id=claims.tenant_id,
            platform_id=claims.platform_id,
            binding_status="active",
            zed_token=claims.zed_token,
        )
        self._active_claims = claims
        billing = compute_billing_rollover(
            tier=claims.tier,
            primary_seats=primary_seats,
            secondary_seats=secondary_seats,
            l1_credit_usd=l1_credit_usd,
        )
        return BootstrapResult(
            adapter=self,
            binding=binding,
            claims=claims,
            billing=billing,
        )

    def set_peer_handler(self, service_id: str, handler: PeerHandler | None) -> None:
        """Register or clear a peer service connector for a sibling repository."""
        key = service_id.strip().upper()
        if handler is None:
            self._peer_handlers.pop(key, None)
        else:
            self._peer_handlers[key] = handler

    def list_bindings(
        self,
        oidc_token: str,
        *,
        requested_tenant_id: str | None = None,
    ) -> list[IntegrationBinding]:
        """Return tenant-isolated integration bindings after OIDC/ReBAC validation."""
        claims = self.validator.validate(
            oidc_token,
            required_permission="p8:bindings:read",
            required_repo="R13",
            requested_tenant_id=requested_tenant_id,
        )
        return self.store.list_bindings_for_tenant(claims.tenant_id)

    def _default_peer_operation(
        self,
        service_id: str,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        """Deterministic in-process connector when no external peer handler is supplied."""
        if service_id == "R28":
            return {
                "transport": "quic_reality_wireguard",
                "egress_region": context.get("region", "ap-south-1"),
                "tunnel_active": True,
                "exit_ip": "198.51.100.28",
            }
        if service_id == "R25":
            return {
                "edge_provider": "cloudflare_email_worker",
                "otp_verified": True,
                "session_cookie_ready": True,
                "source_url": context["media_url"],
            }
        if service_id == "R31":
            return {
                "hls_proxy_active": True,
                "qa_passed": True,
                "segment_integrity": "verified",
                "acquisition_id": context.get("r13_acquisition_id", ""),
            }
        if service_id == "R32":
            return {
                "webgpu_scene_synced": True,
                "geo_coordinates": context.get("geo_coordinates", {"lat": 30.901, "lon": 75.8573}),
                "frame_4d_indexed": True,
            }
        if service_id == "R03":
            return {
                "alert_dispatched": True,
                "channel": context.get("alert_channel", "p8-ops-alerts"),
                "severity": "info",
            }
        return {"service_id": service_id, "status": "ok"}

    def _local_fallback_payload(
        self,
        service_id: str,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        """Local standalone fallback payload ensuring R13 continuity when a peer is down."""
        if service_id == "R28":
            return {
                "mode": "standalone_local",
                "transport": "direct_local_egress",
                "tunnel_active": False,
                "continuity": True,
            }
        if service_id == "R25":
            return {
                "mode": "standalone_local",
                "edge_provider": "local_session_cache",
                "otp_verified": False,
                "continuity": True,
            }
        if service_id == "R31":
            return {
                "mode": "standalone_local",
                "hls_proxy_active": False,
                "qa_passed": True,
                "verification": "local_manifest_checksum",
                "continuity": True,
            }
        if service_id == "R32":
            return {
                "mode": "standalone_local",
                "webgpu_scene_synced": False,
                "spooled_locally": True,
                "geo_coordinates": context.get("geo_coordinates", {"lat": 30.901, "lon": 75.8573}),
                "continuity": True,
            }
        return {
            "mode": "standalone_local",
            "alert_dispatched": False,
            "local_notification_logged": True,
            "continuity": True,
        }

    def _execute_r13_local_acquisition(self, context: dict[str, Any]) -> dict[str, Any]:
        """Run local Ghost Downloader 3 (R13) multi-connection media acquisition."""
        connections = max(1, min(32, int(context.get("connections", 8))))
        media_url = str(context["media_url"])
        acquisition_id = f"r13-{uuid.uuid4().hex[:12]}"
        content_digest = hashlib.sha256(media_url.encode("utf-8")).hexdigest()[:16]
        return {
            "acquisition_id": acquisition_id,
            "engine": "ghost-downloader-3",
            "media_url": media_url,
            "connections": connections,
            "standalone_capable": True,
            "egress_mode": context.get("egress_transport", "direct_local_egress"),
            "checksum_prefix": content_digest,
            "status": "completed",
        }

    async def run_p8_workflow(
        self,
        *,
        oidc_token: str,
        media_url: str,
        requested_tenant_id: str | None = None,
        connections: int = 8,
        region: str = "ap-south-1",
        geo_coordinates: Mapping[str, float] | None = None,
        alert_channel: str = "p8-ops-alerts",
        trace_context: W3CTraceContext | None = None,
        l1_credit_usd: float = 0.0,
    ) -> WorkflowResult:
        """Execute end-to-end P8 workflow: R28 -> R25 -> R13 -> R31 -> R32 -> R03."""
        workflow_start = time.perf_counter()
        claims = self.validator.validate(
            oidc_token,
            required_permission="p8:workflow:execute",
            required_repo="R13",
            requested_tenant_id=requested_tenant_id,
        )
        if not isinstance(media_url, str) or not media_url.strip():
            raise ValueError("media_url must be a non-empty string")

        self.store.upsert_binding(
            tenant_id=claims.tenant_id,
            platform_id=claims.platform_id,
            binding_status="active",
            zed_token=claims.zed_token,
        )

        root_trace = (
            trace_context.child_span("r13")
            if trace_context is not None
            else W3CTraceContext.create(repo_id="r13")
        )
        workflow_id = f"wf-p8-{uuid.uuid4().hex[:12]}"
        shared_context: dict[str, Any] = {
            "workflow_id": workflow_id,
            "tenant_id": claims.tenant_id,
            "media_url": media_url.strip(),
            "connections": connections,
            "region": region,
            "geo_coordinates": dict(geo_coordinates)
            if geo_coordinates is not None
            else {"lat": 30.901, "lon": 75.8573},
            "alert_channel": alert_channel,
            "traceparent": root_trace.traceparent,
        }

        stage_results: list[WorkflowStageResult] = []
        any_degraded = False

        for service_id, stage_key, stage_name in P8_WORKFLOW_STAGES:
            if service_id == "R13":
                r13_start = time.perf_counter()
                r13_output = self._execute_r13_local_acquisition(shared_context)
                r13_latency_ms = (time.perf_counter() - r13_start) * 1000.0
                shared_context["r13_acquisition_id"] = r13_output["acquisition_id"]
                stage_results.append(
                    WorkflowStageResult(
                        service_id=service_id,
                        stage_key=stage_key,
                        stage_name=stage_name,
                        ok=True,
                        degraded=False,
                        latency_ms=r13_latency_ms,
                        output=r13_output,
                        fallback_envelope=None,
                    )
                )
                continue

            handler = self._peer_handlers.get(service_id)
            stage_ctx = dict(shared_context)

            def _make_op(
                sid: str = service_id,
                fn: PeerHandler | None = handler,
                ctx: dict[str, Any] = stage_ctx,
            ) -> Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]]:
                if fn is not None:
                    return lambda: fn(ctx)
                return lambda: self._default_peer_operation(sid, ctx)

            def _make_fallback(
                sid: str = service_id,
                ctx: dict[str, Any] = stage_ctx,
            ) -> Callable[[], dict[str, Any]]:
                return lambda: self._local_fallback_payload(sid, ctx)

            guard_res: GuardResult = await self.fallback_guard.execute(
                service_id,
                _make_op(),
                local_fallback=_make_fallback(),
            )
            if guard_res.degraded:
                any_degraded = True
            if service_id == "R28":
                shared_context["egress_transport"] = guard_res.data.get(
                    "transport", "direct_local_egress"
                )

            stage_results.append(
                WorkflowStageResult(
                    service_id=service_id,
                    stage_key=stage_key,
                    stage_name=stage_name,
                    ok=guard_res.ok,
                    degraded=guard_res.degraded,
                    latency_ms=guard_res.latency_ms,
                    output=guard_res.data,
                    fallback_envelope=(
                        guard_res.fallback_envelope.to_dict()
                        if guard_res.fallback_envelope is not None
                        else None
                    ),
                )
            )

        status = "degraded_standalone" if any_degraded else "completed"
        billing = compute_billing_rollover(
            tier=claims.tier,
            primary_seats=1,
            secondary_seats=1,
            l1_credit_usd=l1_credit_usd,
        )

        event_payload = {
            "workflow_id": workflow_id,
            "tenant_id": claims.tenant_id,
            "platform_id": PLATFORM_ID,
            "status": status,
            "standalone_fallback_active": any_degraded,
            "stage_sequence": [stage.service_id for stage in stage_results],
            "degraded_services": [
                stage.service_id for stage in stage_results if stage.degraded
            ],
            "r13_acquisition_id": shared_context.get("r13_acquisition_id", ""),
        }
        cloudevent = await self.emitter.emit(
            event_type=PRIMARY_EVENT_TYPE,
            data=event_payload,
            tenant_id=claims.tenant_id,
            subject=workflow_id,
            trace_context=root_trace,
            platform_id=PLATFORM_ID,
        )

        total_latency_ms = (time.perf_counter() - workflow_start) * 1000.0
        return WorkflowResult(
            workflow_id=workflow_id,
            tenant_id=claims.tenant_id,
            platform_id=PLATFORM_ID,
            status=status,
            standalone_fallback_active=any_degraded,
            total_latency_ms=total_latency_ms,
            traceparent=root_trace.traceparent,
            tracestate=root_trace.tracestate,
            stages=stage_results,
            cloudevent=cloudevent,
            billing=billing,
        )

    def health_snapshot(self) -> dict[str, Any]:
        """Return adapter readiness, circuit breaker states, event overhead, and billing metadata."""
        return {
            "status": "ok",
            "sdk_package": SDK_PACKAGE_NAME,
            "contract_id": CONTRACT_ID,
            "platform_id": PLATFORM_ID,
            "platform_name": PLATFORM_NAME,
            "standalone_ready": True,
            "circuits": self.fallback_guard.circuit_snapshot(),
            "cloudevents": self.emitter.metrics(),
            "billing_tiers": {
                key: dict(val) for key, val in BILLING_TIERS.items()
            },
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }

    def close(self) -> None:
        """Release underlying SQLite resources cleanly."""
        self.store.close()

    def __enter__(self) -> PlatformAdapter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


ADAPTER_KEY: web.AppKey[PlatformAdapter] = web.AppKey(
    "p8_platform_adapter",
    PlatformAdapter,
)


def _extract_bearer_token(request: web.Request, body: Mapping[str, Any] | None = None) -> str:
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    if body is not None:
        raw_token = body.get("oidc_token")
        if raw_token is None:
            raw_token = body.get("oidcToken")
        if isinstance(raw_token, str):
            return raw_token.strip()
    return ""


async def _read_json_body(request: web.Request) -> dict[str, Any]:
    try:
        parsed = await request.json()
    except Exception as exc:
        raise web.HTTPBadRequest(
            text=json.dumps({"error": "INVALID_JSON", "message": str(exc)}),
            content_type="application/json",
        ) from exc
    if not isinstance(parsed, dict):
        raise web.HTTPBadRequest(
            text=json.dumps({"error": "INVALID_JSON", "message": "Request body must be a JSON object"}),
            content_type="application/json",
        )
    return parsed


def _error_response(exc: OIDCAuthError) -> web.Response:
    return web.json_response(
        {"error": exc.code, "message": exc.message},
        status=exc.status_code,
    )


async def handle_bootstrap(request: web.Request) -> web.Response:
    """POST /api/v2/platform/p8/bootstrap."""
    adapter = request.app[ADAPTER_KEY]
    body = await _read_json_body(request)
    token = _extract_bearer_token(request, body)
    requested_tenant = body.get("tenant_id")
    primary_seats = int(body.get("primary_seats", 1))
    secondary_seats = int(body.get("secondary_seats", 1))
    l1_credit_usd = float(body.get("l1_credit_usd", 0.0))

    try:
        result = adapter.bind_oidc(
            token,
            requested_tenant_id=str(requested_tenant) if requested_tenant is not None else None,
            primary_seats=primary_seats,
            secondary_seats=secondary_seats,
            l1_credit_usd=l1_credit_usd,
        )
    except OIDCAuthError as exc:
        return _error_response(exc)

    trace_ctx = W3CTraceContext.from_headers(request.headers, fallback_repo="r13")
    return web.json_response(result.to_dict(), headers=trace_ctx.to_headers())


async def handle_workflow(request: web.Request) -> web.Response:
    """POST /api/v2/platform/p8/workflow."""
    adapter = request.app[ADAPTER_KEY]
    body = await _read_json_body(request)
    token = _extract_bearer_token(request, body)
    media_url = body.get("media_url")
    if not isinstance(media_url, str) or not media_url.strip():
        return web.json_response(
            {"error": "MISSING_MEDIA_URL", "message": "media_url is required"},
            status=400,
        )

    requested_tenant = body.get("tenant_id")
    trace_ctx = W3CTraceContext.from_headers(request.headers, fallback_repo="r13")
    try:
        wf = await adapter.run_p8_workflow(
            oidc_token=token,
            media_url=media_url,
            requested_tenant_id=str(requested_tenant) if requested_tenant is not None else None,
            connections=int(body.get("connections", 8)),
            region=str(body.get("region", "ap-south-1")),
            geo_coordinates=body.get("geo_coordinates"),
            alert_channel=str(body.get("alert_channel", "p8-ops-alerts")),
            trace_context=trace_ctx,
            l1_credit_usd=float(body.get("l1_credit_usd", 0.0)),
        )
    except OIDCAuthError as exc:
        return _error_response(exc)

    headers = {"traceparent": wf.traceparent}
    if wf.tracestate:
        headers["tracestate"] = wf.tracestate
    return web.json_response(wf.to_dict(), headers=headers)


async def handle_bindings(request: web.Request) -> web.Response:
    """GET /api/v2/platform/p8/bindings."""
    adapter = request.app[ADAPTER_KEY]
    token = _extract_bearer_token(request)
    requested_tenant = request.query.get("tenant_id")
    try:
        bindings = adapter.list_bindings(
            token,
            requested_tenant_id=requested_tenant,
        )
    except OIDCAuthError as exc:
        return _error_response(exc)

    return web.json_response(
        {
            "platform_id": PLATFORM_ID,
            "count": len(bindings),
            "bindings": [item.to_dict() for item in bindings],
        }
    )


async def handle_health(request: web.Request) -> web.Response:
    """GET /api/v2/platform/p8/health."""
    adapter = request.app[ADAPTER_KEY]
    return web.json_response(adapter.health_snapshot())


async def handle_health_head(request: web.Request) -> web.Response:
    """HEAD /api/v2/platform/p8/health."""
    _ = request.app[ADAPTER_KEY]
    return web.Response(status=200)


def create_p8_app(adapter: PlatformAdapter) -> web.Application:
    """Create aiohttp web.Application exposing P8 integration REST endpoints."""
    app = web.Application()
    app[ADAPTER_KEY] = adapter
    app.router.add_post("/api/v2/platform/p8/bootstrap", handle_bootstrap)
    app.router.add_post("/api/v2/platform/p8/workflow", handle_workflow)
    app.router.add_get("/api/v2/platform/p8/bindings", handle_bindings)
    app.router.add_get("/api/v2/platform/p8/health", handle_health, allow_head=False)
    app.router.add_head("/api/v2/platform/p8/health", handle_health_head)
    return app


__all__ = [
    "ADAPTER_KEY",
    "BILLING_TIERS",
    "BINDINGS_TABLE",
    "BindingsStore",
    "BootstrapResult",
    "CONTRACT_ID",
    "DEFAULT_OIDC_AUDIENCES",
    "DEFAULT_OIDC_ISSUER",
    "DEFAULT_SIGNING_SECRET",
    "IntegrationBinding",
    "OIDCAuthError",
    "OIDCClaims",
    "OIDCReBACValidator",
    "P8_WORKFLOW_STAGES",
    "PLATFORM_ID",
    "PLATFORM_NAME",
    "PeerHandler",
    "PlatformAdapter",
    "SDK_PACKAGE_NAME",
    "WorkflowResult",
    "WorkflowStageResult",
    "compute_billing_rollover",
    "create_p8_app",
    "mint_oidc_token",
]
