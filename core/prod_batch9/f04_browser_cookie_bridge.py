"""R13-F04: Authenticated Browser Cookie Bridge (Tracker #1 4-layer prod upgrade)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from .repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
    canonical_json,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F04"
EVENT_TYPE = "com.aether.r13.authenticated_browser_cookie_bridge.v1"
EVENT_SOURCE = "/aether/r13/f04-browser-cookie-bridge"
IDEMPOTENCY_SCOPE = "r13_f04_create_bridge"
ALLOWED_BROWSER_FAMILIES = frozenset({"chromium", "firefox", "edge", "safari"})
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 86_400


def _validate_target_domain(target_domain: str) -> str:
    if not isinstance(target_domain, str) or not target_domain.strip():
        raise DomainValidationError("target_domain must be a non-empty hostname.")
    cleaned = target_domain.strip().lower()
    if any(ch.isspace() for ch in cleaned):
        raise DomainValidationError("target_domain must not contain whitespace.")
    if "*" in cleaned:
        raise DomainValidationError("Wildcard target_domain values are not permitted.")
    if "://" in cleaned or any(ch in cleaned for ch in ("/", "?", "#", "@")):
        raise DomainValidationError(
            "target_domain must be a bare public hostname without scheme or path."
        )
    validate_public_https_url(f"https://{cleaned}")
    return cleaned


def _validate_browser_family(browser_family: str) -> str:
    if not isinstance(browser_family, str):
        raise DomainValidationError("browser_family must be a string.")
    cleaned = browser_family.strip().lower()
    if cleaned not in ALLOWED_BROWSER_FAMILIES:
        allowed = ", ".join(sorted(ALLOWED_BROWSER_FAMILIES))
        raise DomainValidationError(
            f"Unsupported browser_family '{browser_family}'. Allowed: {allowed}."
        )
    return cleaned


def _validate_confidence_score(confidence_score: float) -> float:
    if isinstance(confidence_score, bool) or not isinstance(
        confidence_score, (int, float)
    ):
        raise DomainValidationError("confidence_score must be a number in [0.0, 1.0].")
    score = float(confidence_score)
    if not (0.0 <= score <= 1.0):
        raise DomainValidationError("confidence_score must be between 0.0 and 1.0.")
    return score


def _validate_ttl_seconds(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise DomainValidationError(
            f"ttl_seconds must be an integer in [{MIN_TTL_SECONDS}, {MAX_TTL_SECONDS}]."
        )
    if not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
        raise DomainValidationError(
            f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}."
        )
    return ttl_seconds


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _compute_bridge_checksum(
    *,
    bridge_id: str,
    tenant_id: str,
    target_domain: str,
    browser_family: str,
    confidence_score: float,
    status: str,
    version: int,
    updated_at: str,
) -> str:
    payload = {
        "bridge_id": bridge_id,
        "tenant_id": tenant_id,
        "target_domain": target_domain,
        "browser_family": browser_family,
        "confidence_score": confidence_score,
        "status": status,
        "version": version,
        "updated_at": updated_at,
    }
    return sha256_hex(canonical_json(payload).encode())


def _serialize_bridge_row(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "bridge_id": row["id"],
        "tenant_id": row["tenant_id"],
        "idempotency_key": row["idempotency_key"],
        "target_domain": row["target_domain"],
        "browser_family": row["browser_family"],
        "confidence_score": float(row["confidence_score"]),
        "status": row["status"],
        "audit_checksum": row["audit_checksum"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_grant_row(row: Any) -> dict[str, Any]:
    return {
        "grant_id": row["grant_id"],
        "bridge_id": row["bridge_id"],
        "tenant_id": row["tenant_id"],
        "cookie_name": row["cookie_name"],
        "cookie_scope_domain": row["cookie_scope_domain"],
        "sealed_digest_hmac": row["sealed_digest_hmac"],
        "expires_at": row["expires_at"],
        "revoked": bool(row["revoked"]),
        "created_at": row["created_at"],
    }


class BrowserCookieBridgeService:
    """Tenant-scoped authenticated browser cookie bridge service with sealed grants."""

    def __init__(self, db: Batch9SqliteDatabase) -> None:
        self.db = db

    def _seal_cookie_value(
        self,
        *,
        tenant_id: str,
        bridge_id: str,
        cookie_name: str,
        cookie_value: str,
        grant_id: str,
    ) -> str:
        salt = f"{tenant_id}|{bridge_id}|{cookie_name}|{grant_id}".encode()
        derived_hex = pbkdf2_sha256_hex(cookie_value, salt)
        return hmac_sha256_hex(
            self.db.encryption_key,
            f"{tenant_id}|{bridge_id}|{grant_id}|{cookie_name}|{derived_hex}",
        )

    def create_bridge(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        target_domain: str,
        browser_family: str = "chromium",
        confidence_score: float = 0.96,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        try:
            tenant = _require_non_empty(tenant_id, "tenant_id")
            actor = _require_non_empty(actor_id, "actor_id")
            domain = _validate_target_domain(target_domain)
            browser = _validate_browser_family(browser_family)
            score = _validate_confidence_score(confidence_score)

            req_payload = {
                "target_domain": domain,
                "browser_family": browser,
                "confidence_score": score,
            }
            cached = self.db.check_idempotency(
                tenant_id=tenant,
                scope=IDEMPOTENCY_SCOPE,
                idempotency_key=idempotency_key,
                request_payload=req_payload,
            )
            if cached is not None:
                self.db.circuit_breaker.record_success(tenant)
                return cached

            bridge_id = f"brg_{secrets.token_hex(12)}"
            now = utc_now_iso()
            status = "active"
            version = 1
            checksum = _compute_bridge_checksum(
                bridge_id=bridge_id,
                tenant_id=tenant,
                target_domain=domain,
                browser_family=browser,
                confidence_score=score,
                status=status,
                version=version,
                updated_at=now,
            )
            payload_json = canonical_json({"actor_id": actor})

            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_core_f04_state_f04
                    (id, tenant_id, idempotency_key, target_domain, browser_family,
                     confidence_score, status, payload_json, audit_checksum, version,
                     created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        bridge_id,
                        tenant,
                        idempotency_key,
                        domain,
                        browser,
                        score,
                        status,
                        payload_json,
                        checksum,
                        version,
                        now,
                        now,
                    ),
                )

            self.db.record_usage(
                tenant_id=tenant,
                actor_id=actor,
                feature_id=FEATURE_ID,
                resource_id=bridge_id,
                operation="create_bridge",
                units=1.0,
                unit_kind="bridge_ops",
                metadata={"target_domain": domain, "browser_family": browser},
            )
            event = self.db.emit_cloudevent(
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=bridge_id,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": "bridge.created",
                    "bridge_id": bridge_id,
                    "target_domain": domain,
                    "browser_family": browser,
                    "confidence_score": score,
                    "version": version,
                    "audit_checksum": checksum,
                },
            )
            response = {
                "id": bridge_id,
                "bridge_id": bridge_id,
                "tenant_id": tenant,
                "idempotency_key": idempotency_key,
                "target_domain": domain,
                "browser_family": browser,
                "confidence_score": score,
                "status": status,
                "audit_checksum": checksum,
                "version": version,
                "created_at": now,
                "updated_at": now,
                "grants": [],
                "cloudevent": event,
            }
            self.db.save_idempotency(
                tenant_id=tenant,
                scope=IDEMPOTENCY_SCOPE,
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                status_code=201,
                response_payload=response,
            )
            self.db.circuit_breaker.record_success(tenant)
            return 201, response
        except (DomainValidationError, SSRFBlockedError):
            self.db.circuit_breaker.record_failure(tenant_id)
            raise

    def list_bridges(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        tenant = _require_non_empty(tenant_id, "tenant_id")
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, target_domain, browser_family,
                       confidence_score, status, audit_checksum, version,
                       created_at, updated_at
                FROM supervideodownloader_core_f04_state_f04
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant,),
            ).fetchall()
        self.db.circuit_breaker.record_success(tenant)
        return [_serialize_bridge_row(row) for row in rows]

    def get_bridge(self, *, tenant_id: str, bridge_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        tenant = _require_non_empty(tenant_id, "tenant_id")
        bid = _require_non_empty(bridge_id, "bridge_id")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT id, tenant_id, idempotency_key, target_domain, browser_family,
                       confidence_score, status, audit_checksum, version,
                       created_at, updated_at
                FROM supervideodownloader_core_f04_state_f04
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, bid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Browser cookie bridge '{bid}' not found for tenant '{tenant}'."
                )
            grant_rows = conn.execute(
                """
                SELECT grant_id, bridge_id, tenant_id, cookie_name,
                       cookie_scope_domain, sealed_digest_hmac, expires_at,
                       revoked, created_at
                FROM svd_b9_f04_cookie_grants
                WHERE tenant_id = ? AND bridge_id = ?
                ORDER BY created_at DESC
                """,
                (tenant, bid),
            ).fetchall()
        result = _serialize_bridge_row(row)
        result["grants"] = [_serialize_grant_row(g) for g in grant_rows]
        self.db.circuit_breaker.record_success(tenant)
        return result

    def issue_cookie_grant(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bridge_id: str,
        cookie_name: str,
        cookie_value: str,
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        try:
            tenant = _require_non_empty(tenant_id, "tenant_id")
            actor = _require_non_empty(actor_id, "actor_id")
            bid = _require_non_empty(bridge_id, "bridge_id")
            name = _require_non_empty(cookie_name, "cookie_name")
            if not isinstance(cookie_value, str) or not cookie_value:
                raise DomainValidationError("cookie_value must be a non-empty string.")
            ttl = _validate_ttl_seconds(ttl_seconds)

            with self.db.connect() as conn:
                bridge = conn.execute(
                    """
                    SELECT id, target_domain
                    FROM supervideodownloader_core_f04_state_f04
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant, bid),
                ).fetchone()
                if bridge is None:
                    raise ResourceNotFoundError(
                        f"Browser cookie bridge '{bid}' not found for tenant '{tenant}'."
                    )

                grant_id = f"cgr_{secrets.token_hex(12)}"
                sealed_digest = self._seal_cookie_value(
                    tenant_id=tenant,
                    bridge_id=bid,
                    cookie_name=name,
                    cookie_value=cookie_value,
                    grant_id=grant_id,
                )
                now_dt = datetime.now(UTC)
                created_at = now_dt.isoformat().replace("+00:00", "Z")
                expires_at = (
                    (now_dt + timedelta(seconds=ttl)).isoformat().replace("+00:00", "Z")
                )
                scope_domain = str(bridge["target_domain"])

                conn.execute(
                    """
                    INSERT INTO svd_b9_f04_cookie_grants
                    (grant_id, bridge_id, tenant_id, cookie_name, cookie_scope_domain,
                     sealed_digest_hmac, expires_at, revoked, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        grant_id,
                        bid,
                        tenant,
                        name,
                        scope_domain,
                        sealed_digest,
                        expires_at,
                        created_at,
                    ),
                )

            self.db.record_usage(
                tenant_id=tenant,
                actor_id=actor,
                feature_id=FEATURE_ID,
                resource_id=bid,
                operation="issue_cookie_grant",
                units=1.0,
                unit_kind="grant_ops",
                metadata={
                    "grant_id": grant_id,
                    "cookie_name": name,
                    "ttl_seconds": ttl,
                },
            )
            event = self.db.emit_cloudevent(
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=bid,
                tenant_id=tenant,
                actor_id=actor,
                data={
                    "action": "grant.issued",
                    "bridge_id": bid,
                    "grant_id": grant_id,
                    "cookie_name": name,
                    "cookie_scope_domain": scope_domain,
                    "sealed_digest_hmac": sealed_digest,
                    "expires_at": expires_at,
                },
            )
            self.db.circuit_breaker.record_success(tenant)
            return {
                "grant_id": grant_id,
                "bridge_id": bid,
                "tenant_id": tenant,
                "cookie_name": name,
                "cookie_scope_domain": scope_domain,
                "sealed_digest_hmac": sealed_digest,
                "expires_at": expires_at,
                "revoked": False,
                "created_at": created_at,
                "cloudevent": event,
            }
        except DomainValidationError:
            self.db.circuit_breaker.record_failure(tenant_id)
            raise

    def revoke_grant(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bridge_id: str,
        grant_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        tenant = _require_non_empty(tenant_id, "tenant_id")
        actor = _require_non_empty(actor_id, "actor_id")
        bid = _require_non_empty(bridge_id, "bridge_id")
        gid = _require_non_empty(grant_id, "grant_id")

        with self.db.connect() as conn:
            bridge = conn.execute(
                """
                SELECT id, target_domain, browser_family, confidence_score, status, version
                FROM supervideodownloader_core_f04_state_f04
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, bid),
            ).fetchone()
            if bridge is None:
                raise ResourceNotFoundError(
                    f"Browser cookie bridge '{bid}' not found for tenant '{tenant}'."
                )

            current_version = int(bridge["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on bridge '{bid}': expected {expected_version}, got {current_version}.",
                    current_version=current_version,
                )

            grant = conn.execute(
                """
                SELECT grant_id, cookie_name, cookie_scope_domain, sealed_digest_hmac, expires_at
                FROM svd_b9_f04_cookie_grants
                WHERE tenant_id = ? AND bridge_id = ? AND grant_id = ?
                """,
                (tenant, bid, gid),
            ).fetchone()
            if grant is None:
                raise ResourceNotFoundError(
                    f"Cookie grant '{gid}' not found on bridge '{bid}' for tenant '{tenant}'."
                )

            new_version = current_version + 1
            now = utc_now_iso()
            new_checksum = _compute_bridge_checksum(
                bridge_id=bid,
                tenant_id=tenant,
                target_domain=str(bridge["target_domain"]),
                browser_family=str(bridge["browser_family"]),
                confidence_score=float(bridge["confidence_score"]),
                status=str(bridge["status"]),
                version=new_version,
                updated_at=now,
            )

            conn.execute(
                """
                UPDATE svd_b9_f04_cookie_grants
                SET revoked = 1
                WHERE tenant_id = ? AND bridge_id = ? AND grant_id = ?
                """,
                (tenant, bid, gid),
            )
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_core_f04_state_f04
                SET version = ?, audit_checksum = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (new_version, new_checksum, now, tenant, bid, current_version),
            )
            if cursor.rowcount != 1:
                raise OptimisticLockError(
                    f"Concurrent modification detected on bridge '{bid}'.",
                    current_version=current_version,
                )

        self.db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=bid,
            operation="revoke_grant",
            units=1.0,
            unit_kind="grant_ops",
            metadata={"grant_id": gid, "new_version": new_version},
        )
        event = self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=bid,
            tenant_id=tenant,
            actor_id=actor,
            data={
                "action": "grant.revoked",
                "bridge_id": bid,
                "grant_id": gid,
                "version": new_version,
                "audit_checksum": new_checksum,
            },
        )
        self.db.circuit_breaker.record_success(tenant)
        return {
            "grant_id": gid,
            "bridge_id": bid,
            "tenant_id": tenant,
            "cookie_name": grant["cookie_name"],
            "cookie_scope_domain": grant["cookie_scope_domain"],
            "sealed_digest_hmac": grant["sealed_digest_hmac"],
            "expires_at": grant["expires_at"],
            "revoked": True,
            "version": new_version,
            "audit_checksum": new_checksum,
            "updated_at": now,
            "cloudevent": event,
        }

    def delete_bridge(
        self, *, tenant_id: str, actor_id: str, bridge_id: str
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        tenant = _require_non_empty(tenant_id, "tenant_id")
        actor = _require_non_empty(actor_id, "actor_id")
        bid = _require_non_empty(bridge_id, "bridge_id")

        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_core_f04_state_f04
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant, bid),
            )
            if cursor.rowcount == 0:
                raise ResourceNotFoundError(
                    f"Browser cookie bridge '{bid}' not found for tenant '{tenant}'."
                )

        self.db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=bid,
            operation="delete_bridge",
            units=1.0,
            unit_kind="bridge_ops",
        )
        event = self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=bid,
            tenant_id=tenant,
            actor_id=actor,
            data={"action": "bridge.deleted", "bridge_id": bid},
        )
        self.db.circuit_breaker.record_success(tenant)
        return {
            "deleted": True,
            "bridge_id": bid,
            "tenant_id": tenant,
            "cloudevent": event,
        }
