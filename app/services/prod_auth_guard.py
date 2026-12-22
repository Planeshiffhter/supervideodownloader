"""Centralized fail-closed server-side authentication, tenant isolation, and RBAC guard."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aiohttp import web

MIN_SECRET_LENGTH = 32
ROLE_HIERARCHY: dict[str, int] = {
    "viewer": 10,
    "operator": 20,
    "editor": 30,
    "admin": 40,
    "owner": 50,
}


class AuthConfigurationError(RuntimeError):
    """Raised when required cryptographic signing/encryption environment secrets are missing or weak."""


class AuthGuardError(Exception):
    """Structured fail-closed HTTP authentication/authorization error."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_response(self) -> web.Response:
        return web.json_response(
            {"error": {"code": self.code, "message": self.message}},
            status=self.status,
            headers={"Cache-Control": "no-store"},
        )


@dataclass(frozen=True, slots=True)
class ValidatedSecrets:
    signing_secret: str
    encryption_key: str


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    tenant_id: str
    actor_id: str
    roles: tuple[str, ...]
    auth_method: str
    credential_id: str


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def sha256_hex(value: str | bytes) -> str:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(raw).hexdigest()


def load_validated_secrets(env: Mapping[str, str] | None = None) -> ValidatedSecrets:
    """Load and strictly validate required cryptographic secrets from environment."""
    source = os.environ if env is None else env
    signing = source.get("SVD_SIGNING_SECRET", "").strip()
    encryption = source.get("SVD_ENCRYPTION_KEY", "").strip()
    if len(signing) < MIN_SECRET_LENGTH:
        raise AuthConfigurationError(
            f"SVD_SIGNING_SECRET must be configured with at least {MIN_SECRET_LENGTH} characters."
        )
    if len(encryption) < MIN_SECRET_LENGTH:
        raise AuthConfigurationError(
            f"SVD_ENCRYPTION_KEY must be configured with at least {MIN_SECRET_LENGTH} characters."
        )
    return ValidatedSecrets(signing_secret=signing, encryption_key=encryption)


class SqliteAuthRepository:
    """SQLite-backed repository for API keys (SHA-256 lookupHash) and signed sessions."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._apply_migration()

    def _apply_migration(self) -> None:
        mig_path = (
            Path(__file__).resolve().parents[2]
            / "db"
            / "migrations"
            / "202612190000_prod_auth_guard.sql"
        )
        sql = mig_path.read_text(encoding="utf-8")
        self._conn.executescript(sql)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def issue_api_key(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        roles: Iterable[str],
        expires_in_seconds: int | None = None,
    ) -> tuple[str, str]:
        """Create a persisted API key, storing only its SHA-256 lookup_hash."""
        clean_roles = sorted({r.strip().lower() for r in roles if r.strip()})
        if not tenant_id.strip() or not actor_id.strip():
            raise ValueError("tenant_id and actor_id are required")
        key_id = f"key_{secrets.token_hex(8)}"
        raw_key = f"svd_live_{secrets.token_urlsafe(32)}"
        lookup_hash = sha256_hex(raw_key)
        expires_at = (
            (_utc_now() + timedelta(seconds=expires_in_seconds)).isoformat()
            if expires_in_seconds is not None
            else None
        )
        self._conn.execute(
            """
            INSERT INTO svd_auth_api_keys
                (key_id, tenant_id, actor_id, lookup_hash, roles_json, revoked, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                key_id,
                tenant_id.strip(),
                actor_id.strip(),
                lookup_hash,
                json.dumps(clean_roles),
                expires_at,
                _utc_now_iso(),
            ),
        )
        self._conn.commit()
        return key_id, raw_key

    def revoke_api_key(self, key_id: str) -> None:
        self._conn.execute(
            "UPDATE svd_auth_api_keys SET revoked = 1 WHERE key_id = ?", (key_id,)
        )
        self._conn.commit()

    def lookup_api_key(self, raw_key: str) -> AuthPrincipal | None:
        if not raw_key or not raw_key.strip():
            return None
        row = self._conn.execute(
            """
            SELECT key_id, tenant_id, actor_id, roles_json, revoked, expires_at
            FROM svd_auth_api_keys
            WHERE lookup_hash = ?
            """,
            (sha256_hex(raw_key.strip()),),
        ).fetchone()
        if row is None or int(row["revoked"]) != 0:
            return None
        if (
            row["expires_at"] is not None
            and datetime.fromisoformat(row["expires_at"]) <= _utc_now()
        ):
            return None
        roles = tuple(json.loads(row["roles_json"]))
        return AuthPrincipal(
            tenant_id=str(row["tenant_id"]),
            actor_id=str(row["actor_id"]),
            roles=roles,
            auth_method="api_key",
            credential_id=str(row["key_id"]),
        )

    def create_session(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        roles: Iterable[str],
        signing_secret: str,
        ttl_seconds: int = 3600,
    ) -> tuple[str, str]:
        """Issue an HMAC-SHA256 signed session token backed by SQLite."""
        clean_roles = sorted({r.strip().lower() for r in roles if r.strip()})
        session_id = f"sess_{secrets.token_hex(8)}"
        expires_dt = _utc_now() + timedelta(seconds=ttl_seconds)
        payload = {
            "sid": session_id,
            "tid": tenant_id.strip(),
            "sub": actor_id.strip(),
            "exp": int(expires_dt.timestamp()),
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(
            signing_secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        signed_token = f"{payload_b64}.{sig}"
        self._conn.execute(
            """
            INSERT INTO svd_auth_sessions
                (session_id, tenant_id, actor_id, token_hash, roles_json, revoked, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                session_id,
                tenant_id.strip(),
                actor_id.strip(),
                sha256_hex(signed_token),
                json.dumps(clean_roles),
                expires_dt.isoformat(),
                _utc_now_iso(),
            ),
        )
        self._conn.commit()
        return session_id, signed_token

    def revoke_session(self, session_id: str) -> None:
        self._conn.execute(
            "UPDATE svd_auth_sessions SET revoked = 1 WHERE session_id = ?",
            (session_id,),
        )
        self._conn.commit()

    def lookup_session(
        self, signed_token: str, *, signing_secret: str
    ) -> AuthPrincipal | None:
        if "." not in signed_token:
            return None
        payload_b64, provided_sig = signed_token.rsplit(".", 1)
        expected_sig = hmac.new(
            signing_secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        try:
            payload = json.loads(
                base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8")
            )
        except (ValueError, KeyError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if int(payload.get("exp", 0)) <= int(_utc_now().timestamp()):
            return None
        row = self._conn.execute(
            """
            SELECT session_id, tenant_id, actor_id, roles_json, revoked, expires_at
            FROM svd_auth_sessions
            WHERE token_hash = ? AND session_id = ?
            """,
            (sha256_hex(signed_token), str(payload.get("sid", ""))),
        ).fetchone()
        if row is None or int(row["revoked"]) != 0:
            return None
        if datetime.fromisoformat(row["expires_at"]) <= _utc_now():
            return None
        if row["tenant_id"] != payload.get("tid") or row["actor_id"] != payload.get(
            "sub"
        ):
            return None
        roles = tuple(json.loads(row["roles_json"]))
        return AuthPrincipal(
            tenant_id=str(row["tenant_id"]),
            actor_id=str(row["actor_id"]),
            roles=roles,
            auth_method="session",
            credential_id=str(row["session_id"]),
        )


class ProdAuthGuard:
    """Fail-closed authentication, tenant isolation, and RBAC enforcement."""

    def __init__(
        self, repo: SqliteAuthRepository, secrets_cfg: ValidatedSecrets
    ) -> None:
        self._repo = repo
        self._secrets = secrets_cfg

    @property
    def secrets(self) -> ValidatedSecrets:
        return self._secrets

    def authenticate_request(
        self,
        request: web.BaseRequest,
        *,
        required_role: str = "viewer",
        target_tenant_id: str | None = None,
    ) -> AuthPrincipal:
        """Extract real credentials, verify DB state, enforce tenant match & RBAC."""
        principal: AuthPrincipal | None = None

        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            principal = self._repo.lookup_api_key(token)
            if principal is None:
                principal = self._repo.lookup_session(
                    token, signing_secret=self._secrets.signing_secret
                )

        if principal is None:
            api_key_header = request.headers.get("X-API-Key", "").strip()
            if api_key_header:
                principal = self._repo.lookup_api_key(api_key_header)

        if principal is None:
            session_cookie = request.cookies.get("svd_session", "").strip()
            if session_cookie:
                principal = self._repo.lookup_session(
                    session_cookie, signing_secret=self._secrets.signing_secret
                )

        if principal is None:
            raise AuthGuardError(
                401,
                "UNAUTHENTICATED",
                "Valid API key or signed session credential is required.",
            )

        # Reject any mismatched tenant header (never trust x-tenant-id as identity truth)
        claimed_header_tenant = request.headers.get("x-tenant-id", "").strip()
        if claimed_header_tenant and claimed_header_tenant != principal.tenant_id:
            raise AuthGuardError(
                403,
                "TENANT_HEADER_MISMATCH",
                "Request tenant header does not match authenticated principal tenant.",
            )

        if (
            target_tenant_id is not None
            and target_tenant_id.strip() != principal.tenant_id
        ):
            raise AuthGuardError(
                403,
                "TENANT_MISMATCH",
                "Cross-tenant access is forbidden.",
            )

        if not principal.roles:
            raise AuthGuardError(
                403, "FORBIDDEN_ROLE", "Authenticated principal has no assigned roles."
            )

        req_rank = ROLE_HIERARCHY.get(required_role.strip().lower(), 999)
        max_rank = max((ROLE_HIERARCHY.get(r, -1) for r in principal.roles), default=-1)
        if max_rank < req_rank:
            raise AuthGuardError(
                403,
                "FORBIDDEN_ROLE",
                f"Role '{required_role}' or higher is required.",
            )

        return principal


def no_store_json(data: Any, *, status: int = 200) -> web.Response:
    """Return a JSON response with mandatory Cache-Control: no-store header."""
    return web.json_response(data, status=status, headers={"Cache-Control": "no-store"})
