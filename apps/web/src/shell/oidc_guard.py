"""OIDC/SAML/Passkey SSO verification, fail-closed ReBAC guard, API/MCP keys, and OWN-13 DTCG/WCAG 2.2 AA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

AuthMethod = Literal["oidc", "saml", "passkey"]
KeyType = Literal["api", "mcp"]
RoleName = Literal["viewer", "operator", "admin", "owner"]

VALID_ROLES: frozenset[str] = frozenset({"viewer", "operator", "admin", "owner"})
VALID_AUTH_METHODS: frozenset[str] = frozenset({"oidc", "saml", "passkey"})
VALID_DTCG_TYPES: frozenset[str] = frozenset(
    {
        "color",
        "dimension",
        "fontFamily",
        "fontWeight",
        "duration",
        "cubicBezier",
        "number",
        "shadow",
    }
)


class SecurityError(Exception):
    """Base error for authentication and authorization failures."""

    status_code: int = 403
    error_code: str = "SECURITY_ERROR"

    def __init__(self, message: str, *, error_code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(message)
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code


class AuthenticationError(SecurityError):
    """Raised when an SSO token or API/MCP credential fails verification."""

    status_code = 401
    error_code = "AUTHENTICATION_FAILED"


class TokenExpiredError(AuthenticationError):
    """Raised when an SSO token or credential has expired."""

    status_code = 401
    error_code = "TOKEN_EXPIRED"


class AuthorizationError(SecurityError):
    """Raised when ReBAC denies an action on a workspace resource."""

    status_code = 403
    error_code = "AUTHORIZATION_DENIED"


class CrossTenantAccessError(AuthorizationError):
    """Raised when a principal attempts to access another tenant's resource (IDOR protection)."""

    status_code = 403
    error_code = "CROSS_TENANT_IDOR_DENIED"


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Verified SSO principal extracted from an OIDC, SAML, or Passkey JWT."""

    user_id: str
    tenant_id: str
    roles: tuple[str, ...]
    auth_method: AuthMethod
    passkey_attested: bool
    issuer: str
    audience: str
    jti: str
    expires_at: datetime
    saml_assertion_id: str | None = None
    allowed_tenants: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Serialize principal metadata for session bootstrap and settings responses."""
        tenants = self.allowed_tenants if len(self.allowed_tenants) > 0 else (self.tenant_id,)
        return {
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "roles": list(self.roles),
            "auth_method": self.auth_method,
            "passkey_attested": self.passkey_attested,
            "issuer": self.issuer,
            "jti": self.jti,
            "expires_at": self.expires_at.isoformat(),
            "allowed_tenants": list(tenants),
        }


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Malformed base64url segment in token") from exc


def mint_sso_token(
    *,
    secret: str,
    user_id: str,
    tenant_id: str,
    roles: list[str] | tuple[str, ...],
    issuer: str = "https://auth.supervideodownloader.local",
    audience: str = "supervideodownloader-web",
    auth_method: AuthMethod = "oidc",
    passkey_attested: bool = False,
    saml_assertion_id: str | None = None,
    expires_in_seconds: int = 3600,
    not_before_offset_seconds: int = 0,
    jti: str | None = None,
    allowed_tenants: list[str] | tuple[str, ...] | None = None,
    now: datetime | None = None,
) -> str:
    """Create an HMAC-SHA256 signed JWT for OIDC, SAML, or Passkey SSO authentication."""
    issued_at = now if now is not None else datetime.now(UTC)
    exp_ts = int((issued_at + timedelta(seconds=expires_in_seconds)).timestamp())
    iat_ts = int(issued_at.timestamp())
    nbf_ts = int((issued_at + timedelta(seconds=not_before_offset_seconds)).timestamp())

    header = {
        "alg": "HS256",
        "typ": "saml+jwt" if auth_method == "saml" else "JWT",
    }
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": user_id,
        "user_id": user_id,
        "tenant_id": tenant_id,
        "roles": list(roles),
        "auth_method": auth_method,
        "passkey_attested": bool(passkey_attested),
        "iat": iat_ts,
        "nbf": nbf_ts,
        "exp": exp_ts,
        "jti": jti if jti is not None else f"jti_{secrets.token_hex(12)}",
    }
    if saml_assertion_id is not None:
        payload["saml_assertion_id"] = saml_assertion_id
    if allowed_tenants is not None:
        payload["allowed_tenants"] = list(allowed_tenants)

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


class OidcSsoVerifier:
    """Strict HMAC-SHA256 JWT verifier supporting OIDC, SAML federation, and Passkeys."""

    def __init__(
        self,
        *,
        signing_secret: str,
        allowed_issuers: set[str] | frozenset[str] | None = None,
        expected_audience: str = "supervideodownloader-web",
        leeway_seconds: int = 15,
    ) -> None:
        if not signing_secret or len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 characters")
        self._secret = signing_secret.encode("utf-8")
        self._allowed_issuers: frozenset[str] = (
            frozenset(allowed_issuers)
            if allowed_issuers is not None
            else frozenset({"https://auth.supervideodownloader.local"})
        )
        self._expected_audience = expected_audience
        self._leeway_seconds = max(0, int(leeway_seconds))
        self._revoked_jtis: set[str] = set()

    def revoke_token(self, jti: str) -> None:
        """Add a token identifier to the active revocation set."""
        if jti:
            self._revoked_jtis.add(jti)

    def verify_token(self, token: str, *, now: datetime | None = None) -> AuthenticatedPrincipal:
        """Verify JWT signature, expiry, issuer, audience, roles, and passkey/SAML claims."""
        if not token or not isinstance(token, str):
            raise AuthenticationError("Missing authentication token")

        raw = token.strip()
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()

        parts = raw.split(".")
        if len(parts) != 3:
            raise AuthenticationError("Invalid JWT structure")

        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("Invalid JSON in token segments") from exc

        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise AuthenticationError("Token header and payload must be JSON objects")

        if header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported JWT signing algorithm")
        if header.get("typ") not in {"JWT", "at+jwt", "saml+jwt"}:
            raise AuthenticationError("Unsupported JWT type")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Invalid JWT signature")

        current_time = now if now is not None else datetime.now(UTC)
        now_ts = int(current_time.timestamp())

        exp = payload.get("exp")
        if not isinstance(exp, int):
            raise AuthenticationError("Missing numeric exp claim")
        if exp + self._leeway_seconds < now_ts:
            raise TokenExpiredError("SSO token has expired")

        nbf = payload.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, int):
                raise AuthenticationError("Invalid nbf claim")
            if nbf - self._leeway_seconds > now_ts:
                raise AuthenticationError("SSO token is not yet valid")

        issuer = payload.get("iss")
        if not isinstance(issuer, str) or issuer not in self._allowed_issuers:
            raise AuthenticationError("Untrusted token issuer")

        aud = payload.get("aud")
        if isinstance(aud, str):
            aud_ok = aud == self._expected_audience
            matched_aud = aud
        elif isinstance(aud, list):
            aud_ok = self._expected_audience in aud
            matched_aud = self._expected_audience
        else:
            aud_ok = False
            matched_aud = ""
        if not aud_ok:
            raise AuthenticationError("Invalid token audience")

        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti.strip():
            raise AuthenticationError("Missing jti claim")
        if jti in self._revoked_jtis:
            raise AuthenticationError("SSO token has been revoked", error_code="TOKEN_REVOKED")

        user_id = payload.get("user_id") if payload.get("user_id") is not None else payload.get("sub")
        tenant_id = payload.get("tenant_id")
        if not isinstance(user_id, str) or not user_id.strip():
            raise AuthenticationError("Missing user_id/sub claim")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise AuthenticationError("Missing tenant_id claim")

        raw_roles = payload.get("roles")
        if not isinstance(raw_roles, list) or len(raw_roles) == 0:
            raise AuthenticationError("Token must include at least one role")
        roles: list[str] = []
        for role in raw_roles:
            if not isinstance(role, str) or role not in VALID_ROLES:
                raise AuthenticationError(f"Unrecognized role claim: {role!r}")
            if role not in roles:
                roles.append(role)

        auth_method = payload.get("auth_method", "oidc")
        if not isinstance(auth_method, str) or auth_method not in VALID_AUTH_METHODS:
            raise AuthenticationError("Unsupported auth_method claim")

        passkey_attested = payload.get("passkey_attested", False)
        if not isinstance(passkey_attested, bool):
            raise AuthenticationError("passkey_attested claim must be boolean")
        if auth_method == "passkey" and not passkey_attested:
            raise AuthenticationError("Passkey authentication requires verified passkey_attested=true")

        saml_assertion_id = payload.get("saml_assertion_id")
        if auth_method == "saml":
            if not isinstance(saml_assertion_id, str) or not saml_assertion_id.strip():
                raise AuthenticationError("SAML authentication requires non-empty saml_assertion_id")

        raw_allowed_tenants = payload.get("allowed_tenants")
        if isinstance(raw_allowed_tenants, list) and all(isinstance(t, str) and t.strip() for t in raw_allowed_tenants):
            allowed_tenants = tuple(dict.fromkeys([tenant_id, *raw_allowed_tenants]))
        else:
            allowed_tenants = (tenant_id,)

        return AuthenticatedPrincipal(
            user_id=user_id.strip(),
            tenant_id=tenant_id.strip(),
            roles=tuple(roles),
            auth_method=auth_method,  # type: ignore[arg-type]
            passkey_attested=passkey_attested,
            issuer=issuer,
            audience=matched_aud,
            jti=jti,
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
            saml_assertion_id=saml_assertion_id if isinstance(saml_assertion_id, str) else None,
            allowed_tenants=allowed_tenants,
        )


# Fail-closed ReBAC matrix [SES-1]
ROLE_RESOURCE_ACTIONS: dict[str, dict[str, frozenset[str]]] = {
    "viewer": {
        "session": frozenset({"read"}),
        "queue": frozenset({"read"}),
        "feeds": frozenset({"read"}),
        "storage": frozenset({"read"}),
        "settings": frozenset({"read"}),
        "command_palette": frozenset({"read"}),
        "web_vitals": frozenset({"read"}),
    },
    "operator": {
        "session": frozenset({"read", "write"}),
        "queue": frozenset({"read", "write"}),
        "feeds": frozenset({"read", "write"}),
        "storage": frozenset({"read", "write"}),
        "settings": frozenset({"read", "write"}),
        "rpc": frozenset({"read"}),
        "command_palette": frozenset({"read"}),
        "web_vitals": frozenset({"read", "write"}),
    },
    "admin": {
        "session": frozenset({"read", "write"}),
        "queue": frozenset({"read", "write", "delete"}),
        "feeds": frozenset({"read", "write", "delete"}),
        "storage": frozenset({"read", "write", "delete"}),
        "rpc": frozenset({"read", "write", "rotate_key", "delete"}),
        "api_key": frozenset({"read", "write", "rotate_key", "delete"}),
        "settings": frozenset({"read", "write"}),
        "command_palette": frozenset({"read"}),
        "web_vitals": frozenset({"read", "write"}),
    },
    "owner": {
        "session": frozenset({"read", "write", "admin"}),
        "queue": frozenset({"read", "write", "delete", "admin"}),
        "feeds": frozenset({"read", "write", "delete", "admin"}),
        "storage": frozenset({"read", "write", "delete", "admin"}),
        "rpc": frozenset({"read", "write", "rotate_key", "delete", "admin"}),
        "api_key": frozenset({"read", "write", "rotate_key", "delete", "admin"}),
        "settings": frozenset({"read", "write", "admin"}),
        "billing": frozenset({"read", "write", "admin"}),
        "command_palette": frozenset({"read"}),
        "web_vitals": frozenset({"read", "write", "admin"}),
    },
}

RELATION_ACTIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "editor": frozenset({"read", "write"}),
    "maintainer": frozenset({"read", "write", "delete", "rotate_key"}),
    "owner": frozenset({"read", "write", "delete", "rotate_key", "admin"}),
}


class WorkspaceRebacGuard:
    """Fail-closed Workspace ReBAC guard [SES-1] with strict cross-tenant IDOR protection."""

    def __init__(self) -> None:
        # (tenant_id, user_id, resource_type, resource_id) -> set of relation names
        self._relations: dict[tuple[str, str, str, str], set[str]] = {}

    def grant_relation(
        self,
        *,
        tenant_id: str,
        user_id: str,
        resource_type: str,
        resource_id: str,
        relation: str,
    ) -> None:
        """Grant a tenant-scoped relationship tuple to a specific resource."""
        if relation not in RELATION_ACTIONS:
            raise ValueError(f"Unsupported ReBAC relation: {relation!r}")
        key = (tenant_id, user_id, resource_type, resource_id)
        self._relations.setdefault(key, set()).add(relation)

    def revoke_relation(
        self,
        *,
        tenant_id: str,
        user_id: str,
        resource_type: str,
        resource_id: str,
        relation: str,
    ) -> None:
        """Revoke a previously granted tenant-scoped relationship tuple."""
        key = (tenant_id, user_id, resource_type, resource_id)
        existing = self._relations.get(key)
        if existing is not None:
            existing.discard(relation)
            if len(existing) == 0:
                self._relations.pop(key, None)

    def check_access(
        self,
        principal: AuthenticatedPrincipal,
        *,
        resource_type: str,
        action: str,
        target_tenant_id: str | None = None,
        resource_id: str | None = None,
        require_passkey: bool = False,
    ) -> bool:
        """Return True if permitted; raise CrossTenantAccessError on IDOR mismatch."""
        resolved_tenant = target_tenant_id if target_tenant_id is not None else principal.tenant_id
        if resolved_tenant != principal.tenant_id:
            raise CrossTenantAccessError(
                f"Cross-tenant access denied for tenant {resolved_tenant!r}"
            )

        if require_passkey and not principal.passkey_attested:
            return False

        for role in principal.roles:
            allowed_actions = ROLE_RESOURCE_ACTIONS.get(role, {}).get(resource_type)
            if allowed_actions is not None and action in allowed_actions:
                return True

        if resource_id is not None:
            rels = self._relations.get((principal.tenant_id, principal.user_id, resource_type, resource_id))
            if rels is not None:
                for rel in rels:
                    if action in RELATION_ACTIONS.get(rel, frozenset()):
                        return True

        return False

    def enforce(
        self,
        principal: AuthenticatedPrincipal,
        *,
        resource_type: str,
        action: str,
        target_tenant_id: str | None = None,
        resource_id: str | None = None,
        require_passkey: bool = False,
    ) -> None:
        """Fail-closed enforcement raising AuthorizationError or CrossTenantAccessError."""
        allowed = self.check_access(
            principal,
            resource_type=resource_type,
            action=action,
            target_tenant_id=target_tenant_id,
            resource_id=resource_id,
            require_passkey=require_passkey,
        )
        if not allowed:
            raise AuthorizationError(
                f"Action {action!r} on resource {resource_type!r} denied by ReBAC policy"
            )

    def describe_principal_permissions(self, principal: AuthenticatedPrincipal) -> dict[str, list[str]]:
        """Summarize effective tenant-scoped permissions for settings and command palette."""
        summary: dict[str, set[str]] = {}
        for role in principal.roles:
            for res_type, actions in ROLE_RESOURCE_ACTIONS.get(role, {}).items():
                summary.setdefault(res_type, set()).update(actions)
        return {res: sorted(acts) for res, acts in sorted(summary.items())}


@dataclass(slots=True)
class ManagedKeyRecord:
    """Stored API or MCP key metadata (never stores raw secret)."""

    key_id: str
    tenant_id: str
    created_by: str
    key_type: KeyType
    label: str
    key_prefix: str
    key_hash: str
    scopes: tuple[str, ...]
    created_at: str
    expires_at: str | None
    revoked: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        """Return safe public metadata without exposing key material."""
        return {
            "key_id": self.key_id,
            "tenant_id": self.tenant_id,
            "created_by": self.created_by,
            "key_type": self.key_type,
            "label": self.label,
            "key_prefix": self.key_prefix,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked": self.revoked,
        }


class ApiMcpKeyManager:
    """Tenant-isolated API and MCP token lifecycle manager."""

    def __init__(self) -> None:
        self._keys_by_id: dict[str, ManagedKeyRecord] = {}
        self._id_by_hash: dict[str, str] = {}

    @staticmethod
    def _hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def issue_key(
        self,
        *,
        tenant_id: str,
        user_id: str,
        key_type: KeyType,
        label: str,
        scopes: list[str] | tuple[str, ...],
        ttl_days: int | None = 90,
    ) -> tuple[ManagedKeyRecord, str]:
        """Issue a new API or MCP key and return (record, plaintext_secret_once)."""
        if key_type not in ("api", "mcp"):
            raise ValueError("key_type must be 'api' or 'mcp'")
        clean_label = label.strip()
        if not clean_label:
            raise ValueError("label must be non-empty")
        clean_scopes = tuple(dict.fromkeys(s.strip() for s in scopes if isinstance(s, str) and s.strip()))
        if len(clean_scopes) == 0:
            raise ValueError("At least one scope is required")

        now = datetime.now(UTC)
        prefix = f"svd_{key_type}_{secrets.token_hex(4)}"
        raw_secret = f"{prefix}_{secrets.token_urlsafe(24)}"
        key_hash = self._hash_key(raw_secret)
        key_id = f"key_{secrets.token_hex(8)}"
        expires_at = (now + timedelta(days=ttl_days)).isoformat() if ttl_days is not None else None

        record = ManagedKeyRecord(
            key_id=key_id,
            tenant_id=tenant_id,
            created_by=user_id,
            key_type=key_type,
            label=clean_label,
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=clean_scopes,
            created_at=now.isoformat(),
            expires_at=expires_at,
        )
        self._keys_by_id[key_id] = record
        self._id_by_hash[key_hash] = key_id
        return record, raw_secret

    def list_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all keys belonging strictly to the requested tenant."""
        return [
            rec.to_public_dict()
            for rec in self._keys_by_id.values()
            if rec.tenant_id == tenant_id
        ]

    def verify_key(
        self,
        raw_key: str,
        *,
        expected_tenant_id: str | None = None,
        required_scope: str | None = None,
        now: datetime | None = None,
    ) -> ManagedKeyRecord:
        """Verify an API/MCP key, checking revocation, expiry, tenant isolation, and scope."""
        key_hash = self._hash_key(raw_key)
        key_id = self._id_by_hash.get(key_hash)
        if key_id is None:
            raise AuthenticationError("Invalid API/MCP key")
        record = self._keys_by_id[key_id]
        if record.revoked:
            raise AuthenticationError("API/MCP key has been revoked", error_code="KEY_REVOKED")
        if record.expires_at is not None:
            check_now = now if now is not None else datetime.now(UTC)
            if datetime.fromisoformat(record.expires_at) < check_now:
                raise TokenExpiredError("API/MCP key has expired")
        if expected_tenant_id is not None and record.tenant_id != expected_tenant_id:
            raise CrossTenantAccessError("API/MCP key does not belong to target tenant")
        if required_scope is not None and required_scope not in record.scopes:
            raise AuthorizationError(f"API/MCP key lacks required scope {required_scope!r}")
        return record

    def revoke_key(self, *, tenant_id: str, key_id: str) -> ManagedKeyRecord:
        """Revoke a key, rejecting cross-tenant revocation attempts."""
        record = self._keys_by_id.get(key_id)
        if record is None:
            raise AuthorizationError("Key not found", error_code="KEY_NOT_FOUND", status_code=404)
        if record.tenant_id != tenant_id:
            raise CrossTenantAccessError("Cannot revoke key belonging to another tenant")
        record.revoked = True
        return record

    def rotate_key(self, *, tenant_id: str, key_id: str, actor_user_id: str) -> tuple[ManagedKeyRecord, str]:
        """Revoke an existing key and issue a replacement with identical type and scopes."""
        existing = self.revoke_key(tenant_id=tenant_id, key_id=key_id)
        return self.issue_key(
            tenant_id=tenant_id,
            user_id=actor_user_id,
            key_type=existing.key_type,
            label=f"{existing.label} (rotated)",
            scopes=existing.scopes,
        )


def build_dtcg_token_bundle(theme: Literal["dark", "light"] = "dark") -> dict[str, Any]:
    """Build the OWN-13 W3C Design Tokens Community Group (DTCG) token bundle."""
    if theme == "light":
        colors = {
            "surface": {
                "canvas": {"$value": "#FFFFFF", "$type": "color", "$description": "Primary page background"},
                "elevated": {"$value": "#F4F6F8", "$type": "color", "$description": "Card and panel surface"},
                "border": {"$value": "#4B5563", "$type": "color", "$description": "High-contrast component border"},
            },
            "text": {
                "primary": {"$value": "#111827", "$type": "color", "$description": "Primary body copy"},
                "secondary": {"$value": "#374151", "$type": "color", "$description": "Secondary metadata copy"},
                "onAccent": {"$value": "#FFFFFF", "$type": "color", "$description": "Text rendered on accent controls"},
            },
            "accent": {
                "primary": {"$value": "#1D4ED8", "$type": "color", "$description": "Primary interactive action"},
                "focus": {"$value": "#1E40AF", "$type": "color", "$description": "Keyboard focus ring"},
            },
            "status": {
                "success": {"$value": "#047857", "$type": "color", "$description": "Completed download or healthy service"},
                "warning": {"$value": "#B45309", "$type": "color", "$description": "Degraded sibling service warning"},
                "danger": {"$value": "#B91C1C", "$type": "color", "$description": "Failed mutation or error state"},
            },
        }
    else:
        colors = {
            "surface": {
                "canvas": {"$value": "#0B1120", "$type": "color", "$description": "Primary dark workspace canvas"},
                "elevated": {"$value": "#111827", "$type": "color", "$description": "Card and drawer surface"},
                "border": {"$value": "#94A3B8", "$type": "color", "$description": "Accessible dark-mode UI border"},
            },
            "text": {
                "primary": {"$value": "#F8FAFC", "$type": "color", "$description": "Primary readable text"},
                "secondary": {"$value": "#CBD5E1", "$type": "color", "$description": "Secondary metadata text"},
                "onAccent": {"$value": "#0B1120", "$type": "color", "$description": "High-contrast label on accent buttons"},
            },
            "accent": {
                "primary": {"$value": "#38BDF8", "$type": "color", "$description": "Primary action accent"},
                "focus": {"$value": "#7DD3FC", "$type": "color", "$description": "WCAG 2.2 keyboard focus outline"},
            },
            "status": {
                "success": {"$value": "#34D399", "$type": "color", "$description": "Healthy status indicator"},
                "warning": {"$value": "#FBBF24", "$type": "color", "$description": "Degraded sibling banner indicator"},
                "danger": {"$value": "#F87171", "$type": "color", "$description": "Error or rollback indicator"},
            },
        }

    return {
        "schema": "https://design-tokens.github.io/community-group/format/",
        "owner": "OWN-13",
        "theme": theme,
        "tokens": {
            "color": colors,
            "dimension": {
                "touchTargetMin": {"$value": "24px", "$type": "dimension", "$description": "WCAG 2.2 SC 2.5.8 minimum target"},
                "focusRingWidth": {"$value": "2px", "$type": "dimension", "$description": "Focus indicator thickness"},
                "radiusMd": {"$value": "8px", "$type": "dimension", "$description": "Default card border radius"},
                "spaceMd": {"$value": "16px", "$type": "dimension", "$description": "Base layout spacing unit"},
            },
            "typography": {
                "fontSans": {
                    "$value": ["Inter", "system-ui", "sans-serif"],
                    "$type": "fontFamily",
                    "$description": "Primary UI sans-serif stack",
                },
                "fontMono": {
                    "$value": ["JetBrains Mono", "ui-monospace", "monospace"],
                    "$type": "fontFamily",
                    "$description": "Monospace stack for URLs, speeds, and RPC tokens",
                },
                "weightMedium": {"$value": 500, "$type": "fontWeight", "$description": "Control label weight"},
            },
            "motion": {
                "fast": {"$value": "120ms", "$type": "duration", "$description": "Micro-interaction transition"},
                "easingStandard": {
                    "$value": [0.2, 0.0, 0.0, 1.0],
                    "$type": "cubicBezier",
                    "$description": "Standard easing curve",
                },
            },
        },
        "a11y_metadata": {
            "standard": "WCAG 2.2 AA",
            "skip_link": True,
            "landmark_regions": ["banner", "navigation", "main", "complementary", "contentinfo"],
            "aria_live_regions": ["queue-status", "degraded-banners", "command-palette-results"],
            "command_palette_shortcut": "Mod+K",
            "min_target_size_px": 24,
            "focus_ring_px": 2,
        },
    }


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    if len(cleaned) != 6:
        raise ValueError(f"Expected 6-digit hex color, got {hex_color!r}")
    return int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16)


def _relative_luminance(hex_color: str) -> float:
    r, g, b = _hex_to_rgb(hex_color)

    def _linearize(channel: int) -> float:
        srgb = channel / 255.0
        if srgb <= 0.03928:
            return srgb / 12.92
        return ((srgb + 0.055) / 1.055) ** 2.4

    return 0.2126 * _linearize(r) + 0.7152 * _linearize(g) + 0.0722 * _linearize(b)


def compute_contrast_ratio(foreground_hex: str, background_hex: str) -> float:
    """Compute WCAG 2.2 contrast ratio between two hex colors."""
    lum1 = _relative_luminance(foreground_hex)
    lum2 = _relative_luminance(background_hex)
    lighter = max(lum1, lum2)
    darker = min(lum1, lum2)
    return round((lighter + 0.05) / (darker + 0.05), 2)


def validate_dtcg_token_bundle(bundle: dict[str, Any]) -> list[str]:
    """Validate that a W3C DTCG bundle contains well-formed leaf tokens with valid $type."""
    errors: list[str] = []
    if bundle.get("owner") != "OWN-13":
        errors.append("DTCG bundle owner must be OWN-13")
    tokens = bundle.get("tokens")
    if not isinstance(tokens, dict) or len(tokens) == 0:
        return [*errors, "DTCG bundle must contain a non-empty tokens object"]

    def _walk(node: dict[str, Any], path: str) -> None:
        if "$value" in node:
            token_type = node.get("$type")
            if not isinstance(token_type, str) or token_type not in VALID_DTCG_TYPES:
                errors.append(f"Token {path} has invalid $type: {token_type!r}")
            return
        for key, value in node.items():
            if key.startswith("$"):
                continue
            if isinstance(value, dict):
                _walk(value, f"{path}.{key}" if path else key)
            else:
                errors.append(f"Non-object token group at {path}.{key}")

    _walk(tokens, "")
    return errors


def validate_wcag_22_aa(bundle: dict[str, Any]) -> dict[str, Any]:
    """Run WCAG 2.2 AA accessibility validation on a DTCG token bundle and metadata."""
    checks: list[dict[str, Any]] = []
    critical_violations = 0
    warnings = 0

    dtcg_errors = validate_dtcg_token_bundle(bundle)
    if len(dtcg_errors) > 0:
        critical_violations += len(dtcg_errors)
        checks.append(
            {
                "id": "dtcg-structure",
                "criterion": "OWN-13 DTCG Integrity",
                "passed": False,
                "severity": "critical",
                "details": "; ".join(dtcg_errors),
            }
        )
    else:
        checks.append(
            {
                "id": "dtcg-structure",
                "criterion": "OWN-13 DTCG Integrity",
                "passed": True,
                "severity": "info",
                "details": "All W3C DTCG tokens valid",
            }
        )

    color_tokens = bundle.get("tokens", {}).get("color", {})
    surface = color_tokens.get("surface", {})
    text = color_tokens.get("text", {})
    accent = color_tokens.get("accent", {})
    status = color_tokens.get("status", {})

    contrast_pairs = [
        ("text-primary-on-canvas", "WCAG 2.2 SC 1.4.3", text.get("primary", {}).get("$value"), surface.get("canvas", {}).get("$value"), 4.5),
        ("text-secondary-on-canvas", "WCAG 2.2 SC 1.4.3", text.get("secondary", {}).get("$value"), surface.get("canvas", {}).get("$value"), 4.5),
        ("text-primary-on-elevated", "WCAG 2.2 SC 1.4.3", text.get("primary", {}).get("$value"), surface.get("elevated", {}).get("$value"), 4.5),
        ("text-on-accent", "WCAG 2.2 SC 1.4.3", text.get("onAccent", {}).get("$value"), accent.get("primary", {}).get("$value"), 4.5),
        ("focus-ring-on-canvas", "WCAG 2.2 SC 2.4.11", accent.get("focus", {}).get("$value"), surface.get("canvas", {}).get("$value"), 3.0),
        ("border-on-canvas", "WCAG 2.2 SC 1.4.11", surface.get("border", {}).get("$value"), surface.get("canvas", {}).get("$value"), 3.0),
        ("status-warning-on-canvas", "WCAG 2.2 SC 1.4.11", status.get("warning", {}).get("$value"), surface.get("canvas", {}).get("$value"), 3.0),
        ("status-danger-on-canvas", "WCAG 2.2 SC 1.4.11", status.get("danger", {}).get("$value"), surface.get("canvas", {}).get("$value"), 3.0),
    ]

    for check_id, criterion, fg, bg, min_ratio in contrast_pairs:
        if not isinstance(fg, str) or not isinstance(bg, str):
            critical_violations += 1
            checks.append(
                {
                    "id": check_id,
                    "criterion": criterion,
                    "passed": False,
                    "severity": "critical",
                    "details": "Missing foreground or background color token",
                }
            )
            continue
        ratio = compute_contrast_ratio(fg, bg)
        passed = ratio >= min_ratio
        if not passed:
            critical_violations += 1
        checks.append(
            {
                "id": check_id,
                "criterion": criterion,
                "passed": passed,
                "severity": "info" if passed else "critical",
                "details": f"Contrast ratio {ratio}:1 (minimum {min_ratio}:1)",
            }
        )

    a11y = bundle.get("a11y_metadata", {})
    min_target = a11y.get("min_target_size_px", 0)
    target_ok = isinstance(min_target, (int, float)) and min_target >= 24
    if not target_ok:
        critical_violations += 1
    checks.append(
        {
            "id": "target-size-minimum",
            "criterion": "WCAG 2.2 SC 2.5.8",
            "passed": target_ok,
            "severity": "info" if target_ok else "critical",
            "details": f"Minimum interactive target size {min_target}px (required >= 24px)",
        }
    )

    focus_px = a11y.get("focus_ring_px", 0)
    focus_ok = isinstance(focus_px, (int, float)) and focus_px >= 2
    if not focus_ok:
        critical_violations += 1
    checks.append(
        {
            "id": "focus-appearance",
            "criterion": "WCAG 2.2 SC 2.4.13",
            "passed": focus_ok,
            "severity": "info" if focus_ok else "critical",
            "details": f"Focus indicator width {focus_px}px (required >= 2px)",
        }
    )

    skip_link = bool(a11y.get("skip_link", False))
    landmarks = a11y.get("landmark_regions", [])
    landmarks_ok = isinstance(landmarks, list) and "main" in landmarks and "navigation" in landmarks
    if not skip_link or not landmarks_ok:
        critical_violations += 1
    checks.append(
        {
            "id": "keyboard-landmarks",
            "criterion": "WCAG 2.2 SC 2.4.1",
            "passed": skip_link and landmarks_ok,
            "severity": "info" if (skip_link and landmarks_ok) else "critical",
            "details": "Skip link and navigation/main landmark regions present"
            if (skip_link and landmarks_ok)
            else "Missing skip link or required landmark regions",
        }
    )

    live_regions = a11y.get("aria_live_regions", [])
    if not isinstance(live_regions, list) or len(live_regions) == 0:
        warnings += 1
        checks.append(
            {
                "id": "aria-live-regions",
                "criterion": "WCAG 2.2 SC 4.1.3",
                "passed": False,
                "severity": "warning",
                "details": "No ARIA live regions declared for dynamic status updates",
            }
        )
    else:
        checks.append(
            {
                "id": "aria-live-regions",
                "criterion": "WCAG 2.2 SC 4.1.3",
                "passed": True,
                "severity": "info",
                "details": f"{len(live_regions)} ARIA live regions declared",
            }
        )

    return {
        "standard": "WCAG 2.2 AA",
        "passed": critical_violations == 0,
        "critical_violations": critical_violations,
        "warnings": warnings,
        "checks": checks,
        "evaluated_at": datetime.now(UTC).isoformat(),
    }
