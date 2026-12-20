"""R13-F23: R37 Embedded Analytics & Executive Dashboards service.

Provides tenant-isolated executive dashboard management, scheduled report
definitions, optimistic concurrency control, and HS256 embed JWT minting,
verification, and revocation backed by live SQLite persistence.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F23"
CLOUDEVENT_TYPE = "com.aether.r13.r37_embedded_analytics_executive_dashboards.v1"

MIN_EMBED_TTL_SECONDS = 60
MAX_EMBED_TTL_SECONDS = 3600


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _serialize_dashboard(
    row: sqlite3.Row, *, active_embed_tokens: int = 0
) -> dict[str, Any]:
    return {
        "dashboard_id": row["dashboard_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "slug": row["slug"],
        "title": row["title"],
        "cron_expr": row["cron_expr"],
        "widgets": json.loads(row["widgets_json"]),
        "rls_filters": json.loads(row["rls_filters_json"]),
        "max_embed_ttl_seconds": int(row["max_embed_ttl_seconds"]),
        "status": row["status"],
        "version": int(row["version"]),
        "active_embed_tokens": active_embed_tokens,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _sign_hs256(signing_secret: str, signing_input: bytes) -> str:
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()
    return _b64url_encode(digest)


class EmbeddedAnalyticsService:
    """Service layer for R13-F23 Embedded Analytics & Executive Dashboards."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch13SqliteDatabase) -> None:
        self.db = db

    def list_dashboards(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all dashboards belonging to the given tenant."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT d.*,
                       COALESCE(t.active_count, 0) AS active_embed_tokens
                FROM supervideodownloader_report_schedules_f23 d
                LEFT JOIN (
                    SELECT dashboard_id, tenant_id, COUNT(*) AS active_count
                    FROM supervideodownloader_embed_tokens_f23
                    WHERE tenant_id = ? AND revoked = 0
                    GROUP BY dashboard_id, tenant_id
                ) t
                  ON t.dashboard_id = d.dashboard_id AND t.tenant_id = d.tenant_id
                WHERE d.tenant_id = ?
                ORDER BY d.created_at DESC, d.dashboard_id DESC
                """,
                (tenant_id, tenant_id),
            ).fetchall()
        return [
            _serialize_dashboard(
                row, active_embed_tokens=int(row["active_embed_tokens"])
            )
            for row in rows
        ]

    def get_dashboard(self, tenant_id: str, dashboard_id: str) -> dict[str, Any]:
        """Fetch a single tenant-scoped dashboard including active embed token count."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Dashboard '{dashboard_id}' not found for tenant '{tenant_id}'."
                )
            token_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND dashboard_id = ? AND revoked = 0
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
        active_count = int(token_count_row["cnt"]) if token_count_row is not None else 0
        return _serialize_dashboard(row, active_embed_tokens=active_count)

    def create_dashboard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        slug: str,
        title: str,
        cron_expr: str = "0 8 * * 1",
        widgets: list[dict[str, Any]] | None = None,
        rls_filters: dict[str, Any] | None = None,
        max_embed_ttl_seconds: int = 900,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a tenant-scoped executive dashboard with idempotency support."""
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(max_embed_ttl_seconds, int)
            or isinstance(max_embed_ttl_seconds, bool)
            or not (
                MIN_EMBED_TTL_SECONDS <= max_embed_ttl_seconds <= MAX_EMBED_TTL_SECONDS
            )
        ):
            raise DomainValidationError(
                f"max_embed_ttl_seconds must be between {MIN_EMBED_TTL_SECONDS} and {MAX_EMBED_TTL_SECONDS}."
            )
        if not slug or not slug.strip():
            raise DomainValidationError("slug must be a non-empty string.")
        if not title or not title.strip():
            raise DomainValidationError("title must be a non-empty string.")

        widgets_val = widgets if widgets is not None else []
        rls_val = rls_filters if rls_filters is not None else {}
        request_payload = {
            "slug": slug,
            "title": title,
            "cron_expr": cron_expr,
            "widgets": widgets_val,
            "rls_filters": rls_val,
            "max_embed_ttl_seconds": max_embed_ttl_seconds,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        dashboard_id = f"dsh_{secrets.token_hex(10)}"
        now_iso = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_report_schedules_f23 (
                        dashboard_id, tenant_id, actor_id, slug, title, cron_expr,
                        widgets_json, rls_filters_json, max_embed_ttl_seconds,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        dashboard_id,
                        tenant_id,
                        actor_id,
                        slug,
                        title,
                        cron_expr,
                        canonical_json(widgets_val),
                        canonical_json(rls_val),
                        max_embed_ttl_seconds,
                        now_iso,
                        now_iso,
                    ),
                )
                row = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_report_schedules_f23
                    WHERE tenant_id = ? AND dashboard_id = ?
                    """,
                    (tenant_id, dashboard_id),
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Dashboard with slug '{slug}' already exists for tenant '{tenant_id}'.",
                code="DUPLICATE_SLUG",
            ) from exc

        result = _serialize_dashboard(row, active_embed_tokens=0)
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="dashboard.create",
            resource_id=dashboard_id,
            units=1.0,
            unit_type="dashboard",
            metadata={"slug": slug, "max_embed_ttl_seconds": max_embed_ttl_seconds},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"dashboard/{dashboard_id}",
            data={"action": "dashboard.created", "dashboard": result},
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def update_dashboard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        dashboard_id: str,
        expected_version: int,
        title: str | None = None,
        cron_expr: str | None = None,
        widgets: list[dict[str, Any]] | None = None,
        rls_filters: dict[str, Any] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Update dashboard fields with optimistic locking on expected_version."""
        self.db.enforce_guards(tenant_id)
        now_iso = utc_now_iso()
        with self.db.connect() as conn:
            current = conn.execute(
                """
                SELECT * FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            if current is None:
                raise ResourceNotFoundError(
                    f"Dashboard '{dashboard_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(current["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for dashboard '{dashboard_id}': "
                    f"expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )

            new_title = title if title is not None else current["title"]
            new_cron = cron_expr if cron_expr is not None else current["cron_expr"]
            new_widgets_json = (
                canonical_json(widgets)
                if widgets is not None
                else current["widgets_json"]
            )
            new_rls_json = (
                canonical_json(rls_filters)
                if rls_filters is not None
                else current["rls_filters_json"]
            )
            new_status = status if status is not None else current["status"]
            new_version = current_version + 1

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_report_schedules_f23
                SET title = ?,
                    cron_expr = ?,
                    widgets_json = ?,
                    rls_filters_json = ?,
                    status = ?,
                    version = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND dashboard_id = ? AND version = ?
                """,
                (
                    new_title,
                    new_cron,
                    new_widgets_json,
                    new_rls_json,
                    new_status,
                    new_version,
                    now_iso,
                    tenant_id,
                    dashboard_id,
                    expected_version,
                ),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_report_schedules_f23
                    WHERE tenant_id = ? AND dashboard_id = ?
                    """,
                    (tenant_id, dashboard_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent update conflict for dashboard '{dashboard_id}'.",
                    current_version=latest_version,
                )

            updated = conn.execute(
                """
                SELECT * FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            token_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND dashboard_id = ? AND revoked = 0
                """,
                (tenant_id, dashboard_id),
            ).fetchone()

        active_count = int(token_count_row["cnt"]) if token_count_row is not None else 0
        result = _serialize_dashboard(updated, active_embed_tokens=active_count)
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="dashboard.update",
            resource_id=dashboard_id,
            units=1.0,
            unit_type="dashboard",
            metadata={"version": new_version, "status": new_status},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"dashboard/{dashboard_id}",
            data={"action": "dashboard.updated", "dashboard": result},
        )
        return result

    def mint_embed_jwt(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        dashboard_id: str,
        viewer_subject: str,
        scopes: list[str] | None = None,
        ttl_seconds: int = 300,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Mint a signed HS256 embed JWT bound to a dashboard and tenant."""
        self.db.enforce_guards(tenant_id)
        if not viewer_subject or not viewer_subject.strip():
            raise DomainValidationError("viewer_subject must be a non-empty string.")
        scopes_val = list(scopes) if scopes is not None else ["read"]
        request_payload = {
            "dashboard_id": dashboard_id,
            "viewer_subject": viewer_subject,
            "scopes": scopes_val,
            "ttl_seconds": ttl_seconds,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        with self.db.connect() as conn:
            dashboard = conn.execute(
                """
                SELECT dashboard_id, max_embed_ttl_seconds, rls_filters_json
                FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            if dashboard is None:
                raise ResourceNotFoundError(
                    f"Dashboard '{dashboard_id}' not found for tenant '{tenant_id}'."
                )

            max_ttl = int(dashboard["max_embed_ttl_seconds"])
            if (
                not isinstance(ttl_seconds, int)
                or isinstance(ttl_seconds, bool)
                or not (1 <= ttl_seconds <= max_ttl)
            ):
                raise DomainValidationError(
                    f"ttl_seconds must be between 1 and {max_ttl} for dashboard '{dashboard_id}'."
                )

            now_dt = datetime.now(UTC)
            iat = int(now_dt.timestamp())
            exp = iat + ttl_seconds
            issued_at = now_dt.isoformat().replace("+00:00", "Z")
            expires_at = (
                (now_dt + timedelta(seconds=ttl_seconds))
                .isoformat()
                .replace("+00:00", "Z")
            )
            jti = f"jti_{secrets.token_hex(12)}"

            header = {"alg": "HS256", "typ": "JWT"}
            claims: dict[str, Any] = {
                "jti": jti,
                "tenant_id": tenant_id,
                "dashboard_id": dashboard_id,
                "sub": viewer_subject,
                "scopes": scopes_val,
                "rls_filters": json.loads(dashboard["rls_filters_json"]),
                "iat": iat,
                "exp": exp,
            }
            header_b64 = _b64url_encode(canonical_json(header).encode("utf-8"))
            payload_b64 = _b64url_encode(canonical_json(claims).encode("utf-8"))
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            signature_b64 = _sign_hs256(self.db.signing_secret, signing_input)
            token = f"{header_b64}.{payload_b64}.{signature_b64}"
            token_hash = sha256_hex(token.encode("utf-8"))

            conn.execute(
                """
                INSERT INTO supervideodownloader_embed_tokens_f23 (
                    jti, dashboard_id, tenant_id, actor_id, viewer_subject,
                    scopes_json, token_sha256, issued_at, expires_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    jti,
                    dashboard_id,
                    tenant_id,
                    actor_id,
                    viewer_subject,
                    canonical_json(scopes_val),
                    token_hash,
                    issued_at,
                    expires_at,
                ),
            )

        result: dict[str, Any] = {
            "jti": jti,
            "dashboard_id": dashboard_id,
            "tenant_id": tenant_id,
            "viewer_subject": viewer_subject,
            "scopes": scopes_val,
            "token": token,
            "token_sha256": token_hash,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "ttl_seconds": ttl_seconds,
            "revoked": False,
        }
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="embed_jwt.mint",
            resource_id=jti,
            units=1.0,
            unit_type="token",
            metadata={"dashboard_id": dashboard_id, "ttl_seconds": ttl_seconds},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"embed_token/{jti}",
            data={
                "action": "embed_jwt.minted",
                "jti": jti,
                "dashboard_id": dashboard_id,
                "viewer_subject": viewer_subject,
                "expires_at": expires_at,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def verify_embed_jwt(self, *, tenant_id: str, token: str) -> dict[str, Any]:
        """Verify HS256 signature, expiration, tenant binding, and revocation state."""
        self.db.enforce_guards(tenant_id)
        if not isinstance(token, str) or not token:
            raise DomainValidationError(
                "Embed token must be a non-empty string.", code="INVALID_JWT"
            )

        parts = token.split(".")
        if len(parts) != 3:
            raise DomainValidationError(
                "Embed token must have 3 dot-separated parts.", code="INVALID_JWT"
            )
        header_b64, payload_b64, signature_b64 = parts

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = _sign_hs256(self.db.signing_secret, signing_input)
        if not hmac.compare_digest(expected_sig, signature_b64):
            raise DomainValidationError(
                "Invalid embed token signature.", code="INVALID_JWT_SIGNATURE"
            )

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise DomainValidationError(
                "Malformed embed token encoding.", code="INVALID_JWT"
            ) from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise DomainValidationError(
                "Unsupported JWT algorithm.", code="INVALID_JWT"
            )
        if not isinstance(claims, dict):
            raise DomainValidationError(
                "Invalid JWT claims payload.", code="INVALID_JWT"
            )

        exp = claims.get("exp")
        now_ts = int(datetime.now(UTC).timestamp())
        if not isinstance(exp, (int, float)) or exp <= now_ts:
            raise DomainValidationError("Embed token has expired.", code="EXPIRED_JWT")

        if claims.get("tenant_id") != tenant_id:
            raise DomainValidationError(
                "Embed token tenant_id does not match requesting tenant.",
                code="CROSS_TENANT_JWT",
            )

        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise DomainValidationError(
                "Embed token missing jti claim.", code="INVALID_JWT"
            )

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT jti, dashboard_id, tenant_id, viewer_subject,
                       scopes_json, token_sha256, issued_at, expires_at, revoked
                FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND jti = ?
                """,
                (tenant_id, jti),
            ).fetchone()

        if row is None:
            raise DomainValidationError(
                "Embed token jti not found for tenant.",
                code="UNKNOWN_JWT",
            )
        if int(row["revoked"]) != 0:
            raise DomainValidationError(
                "Embed token has been revoked.",
                code="REVOKED_JWT",
            )

        return {
            "valid": True,
            "jti": row["jti"],
            "tenant_id": row["tenant_id"],
            "dashboard_id": row["dashboard_id"],
            "viewer_subject": row["viewer_subject"],
            "scopes": json.loads(row["scopes_json"]),
            "rls_filters": claims.get("rls_filters", {}),
            "issued_at": row["issued_at"],
            "expires_at": row["expires_at"],
            "claims": claims,
        }

    def revoke_embed_jwt(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        jti: str,
    ) -> dict[str, Any]:
        """Revoke an active embed JWT identified by jti for the given tenant."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT jti, dashboard_id, viewer_subject, revoked
                FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND jti = ?
                """,
                (tenant_id, jti),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Embed token '{jti}' not found for tenant '{tenant_id}'."
                )
            conn.execute(
                """
                UPDATE supervideodownloader_embed_tokens_f23
                SET revoked = 1
                WHERE tenant_id = ? AND jti = ?
                """,
                (tenant_id, jti),
            )

        result = {
            "jti": jti,
            "tenant_id": tenant_id,
            "dashboard_id": row["dashboard_id"],
            "viewer_subject": row["viewer_subject"],
            "revoked": True,
        }
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="embed_jwt.revoke",
            resource_id=jti,
            units=1.0,
            unit_type="token",
            metadata={"dashboard_id": row["dashboard_id"]},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"embed_token/{jti}",
            data={
                "action": "embed_jwt.revoked",
                "jti": jti,
                "dashboard_id": row["dashboard_id"],
            },
        )
        return result

    def delete_dashboard(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        dashboard_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Delete a dashboard with optimistic locking and cascading embed token removal."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            current = conn.execute(
                """
                SELECT dashboard_id, slug, version
                FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            if current is None:
                raise ResourceNotFoundError(
                    f"Dashboard '{dashboard_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(current["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for dashboard '{dashboard_id}': "
                    f"expected {expected_version}, current {current_version}.",
                    current_version=current_version,
                )

            token_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            ).fetchone()
            tokens_deleted = (
                int(token_count_row["cnt"]) if token_count_row is not None else 0
            )

            conn.execute(
                """
                DELETE FROM supervideodownloader_embed_tokens_f23
                WHERE tenant_id = ? AND dashboard_id = ?
                """,
                (tenant_id, dashboard_id),
            )
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_report_schedules_f23
                WHERE tenant_id = ? AND dashboard_id = ? AND version = ?
                """,
                (tenant_id, dashboard_id, expected_version),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_report_schedules_f23
                    WHERE tenant_id = ? AND dashboard_id = ?
                    """,
                    (tenant_id, dashboard_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent delete conflict for dashboard '{dashboard_id}'.",
                    current_version=latest_version,
                )

        result = {
            "deleted": True,
            "dashboard_id": dashboard_id,
            "tenant_id": tenant_id,
            "slug": current["slug"],
            "tokens_deleted": tokens_deleted,
        }
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="dashboard.delete",
            resource_id=dashboard_id,
            units=1.0,
            unit_type="dashboard",
            metadata={"tokens_deleted": tokens_deleted},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"dashboard/{dashboard_id}",
            data={"action": "dashboard.deleted", **result},
        )
        return result
