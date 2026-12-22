"""R13-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs (Batch 12, Tracker #1).

Implements schema-first frozen v1.0 OpenAPI/gRPC contract registry, scoped API key
grant issuance (SHA-256 lookup hash + PBKDF2-HMAC-SHA256 verifier + hmac.compare_digest),
checksummed typed SDK artifact manifests (Python/TypeScript/Go/Rust), optimistic
locking, cascading deletes, per-tenant circuit breakers & rate limiters, immutable
usage ledgers, and CloudEvents 1.0 outbox.
"""

from __future__ import annotations

import hmac
import json
import secrets
from typing import Any
from contextlib import closing

from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    canonical_json,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

F16_EVENT_TYPE = "com.aether.r13.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
F16_SOURCE = "/supervideodownloader/r13-f16/openapi-grpc-sdks"
VALID_PROTOCOLS = frozenset({"openapi", "grpc", "dual"})
VALID_LANGUAGES = frozenset({"python", "typescript", "go", "rust"})


def _scopes(value: list[str] | None) -> list[str]:
    if value is None:
        return ["sdk:read"]
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise DomainValidationError("Scopes must be a list of non-empty strings.")
    return sorted(set(item.strip() for item in value))


class OpenApiGrpcSdkService:
    """Live SQLite-backed frozen v1.0 API grant & typed client SDK generator."""

    def __init__(
        self,
        db: Batch12SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = signing_secret
        self._shared = Batch12SharedRepository(db, signing_secret=signing_secret)
        self._limiter = rate_limiter or TenantTokenBucketLimiter()
        self._breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> None:
        self._breaker.assert_closed(tenant_id)
        self._limiter.consume(tenant_id)

    def _row_to_grant(self, row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "grant_name": row["grant_name"],
            "contract_version": row["contract_version"],
            "protocol": row["protocol"],
            "scopes": json.loads(row["scopes_json"]),
            "key_lookup_hash": row["key_lookup_hash"],
            "frozen": bool(row["frozen"]),
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_grant(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        grant_name: str,
        contract_version: str = "1.0.0",
        protocol: str = "dual",
        scopes: list[str] | None = None,
        frozen: bool = True,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        if not isinstance(grant_name, str) or not grant_name.strip():
            raise DomainValidationError("grant_name must be a non-empty string")
        if not isinstance(contract_version, str) or not contract_version.strip():
            raise DomainValidationError("contract_version must be a non-empty string")
        if protocol not in VALID_PROTOCOLS:
            raise DomainValidationError(
                f"protocol must be one of {sorted(VALID_PROTOCOLS)}"
            )
        resolved_scopes = _scopes(scopes)
        if type(frozen) is not bool:
            raise DomainValidationError("frozen must be boolean.")

        req_payload = {
            "grant_name": grant_name.strip(),
            "contract_version": contract_version.strip(),
            "protocol": protocol,
            "scopes": resolved_scopes,
            "frozen": bool(frozen),
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f16:create_grant",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                cached = dict(hit.response)
                if cached.get("actor_id") != actor_id:
                    raise DomainValidationError(
                        "Grant replay belongs to a different actor."
                    )
                # Previously persisted credential material must never be returned on replay.
                legacy = "issued_token" in cached
                cached.pop("issued_token", None)
                cached["token_available"] = False
                if legacy:
                    conn.execute(
                        "UPDATE svd_b12_idempotency_keys SET response_json=? WHERE tenant_id=? AND scope='f16:create_grant' AND idempotency_key=?",
                        (canonical_json(cached), tenant_id, idempotency_key),
                    )
                return cached

            grant_id = f"grt_{secrets.token_hex(12)}"
            raw_api_token = f"svd_v1_{secrets.token_urlsafe(24)}"
            lookup_hash = sha256_hex(raw_api_token.encode("utf-8"))
            salt_hex = secrets.token_hex(16)
            pbkdf2_hash = pbkdf2_sha256_hex(raw_api_token, salt_hex, iterations=120_000)
            now = utc_now_iso()
            checksum = hmac_sha256_hex(
                self._signing_secret,
                canonical_json(
                    {
                        "id": grant_id,
                        "tenant_id": tenant_id,
                        "version": 1,
                        **req_payload,
                    }
                ),
            )
            conn.execute(
                """
                INSERT INTO supervideodownloader_api_key_grants_f16
                    (id, tenant_id, actor_id, grant_name, contract_version, protocol, scopes_json,
                     key_lookup_hash, key_pbkdf2_salt, key_pbkdf2_hash, frozen, status, version,
                     audit_checksum, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?)
                """,
                (
                    grant_id,
                    tenant_id,
                    actor_id,
                    req_payload["grant_name"],
                    req_payload["contract_version"],
                    protocol,
                    canonical_json(resolved_scopes),
                    lookup_hash,
                    salt_hex,
                    pbkdf2_hash,
                    1 if frozen else 0,
                    checksum,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            ).fetchone()

            result = self._row_to_grant(row)
            replay = result | {"token_available": False}
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f16:create_grant",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=replay,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F16",
                operation="create_grant",
                units=1.0,
                cost_micro_usd=75,
                metadata={"grant_id": grant_id, "protocol": protocol},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F16_EVENT_TYPE,
                source=F16_SOURCE,
                subject=grant_id,
                data={
                    "action": "api_grant_created",
                    "grant_id": grant_id,
                    "contract_version": req_payload["contract_version"],
                },
            )
            self._breaker.record_success(tenant_id)
            return result | {"issued_token": raw_api_token, "token_available": True}

    def verify_grant_token(self, tenant_id: str, raw_token: str) -> dict[str, Any]:
        self._guard(tenant_id)
        if not isinstance(raw_token, str) or not raw_token or len(raw_token) > 512:
            return {"valid": False, "grant_id": None}
        lookup_hash = sha256_hex(raw_token.encode("utf-8"))
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_api_key_grants_f16
                WHERE tenant_id = ? AND key_lookup_hash = ? AND status = 'active'
                """,
                (tenant_id, lookup_hash),
            ).fetchone()
        if row is None:
            return {"valid": False, "grant_id": None}
        candidate = pbkdf2_sha256_hex(
            raw_token, row["key_pbkdf2_salt"], iterations=120_000
        )
        is_valid = hmac.compare_digest(candidate, row["key_pbkdf2_hash"])
        return {
            "valid": is_valid,
            "grant_id": row["id"] if is_valid else None,
            "scopes": json.loads(row["scopes_json"]) if is_valid else [],
        }

    def list_grants(self, tenant_id: str) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_api_key_grants_f16 WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_grant(r) for r in rows]

    def get_grant(self, tenant_id: str, grant_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"API grant '{grant_id}' not found")
        return self._row_to_grant(row)

    def update_grant(
        self,
        tenant_id: str,
        actor_id: str,
        grant_id: str,
        *,
        expected_version: int,
        scopes: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"API grant '{grant_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on API grant '{grant_id}'",
                    current_version=current_version,
                )
            new_scopes = (
                json.loads(row["scopes_json"]) if scopes is None else _scopes(scopes)
            )
            new_status = row["status"] if status is None else status
            if new_status not in {"active", "revoked"}:
                raise DomainValidationError("status must be 'active' or 'revoked'")
            if row["status"] == "revoked" and new_status != "revoked":
                raise DomainValidationError(
                    "Revoked grants cannot be reactivated; issue a new grant."
                )
            next_version = current_version + 1
            now = utc_now_iso()
            checksum = hmac_sha256_hex(
                self._signing_secret,
                canonical_json(
                    {
                        "id": grant_id,
                        "tenant_id": tenant_id,
                        "version": next_version,
                        "scopes": new_scopes,
                        "status": new_status,
                    }
                ),
            )
            cur = conn.execute(
                """
                UPDATE supervideodownloader_api_key_grants_f16
                SET scopes_json = ?, status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    canonical_json(new_scopes),
                    new_status,
                    next_version,
                    checksum,
                    now,
                    grant_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on API grant '{grant_id}'",
                    current_version=current_version,
                )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            ).fetchone()
        return self._row_to_grant(updated)

    def delete_grant(
        self, tenant_id: str, actor_id: str, grant_id: str, *, expected_version: int
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT version FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (grant_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"API grant '{grant_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict deleting API grant '{grant_id}'",
                    current_version=current_version,
                )
            conn.execute(
                "DELETE FROM supervideodownloader_api_key_grants_f16 WHERE id = ? AND tenant_id = ? AND version = ?",
                (grant_id, tenant_id, expected_version),
            )
            conn.commit()
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F16_EVENT_TYPE,
            source=F16_SOURCE,
            subject=grant_id,
            data={
                "action": "api_grant_deleted",
                "grant_id": grant_id,
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "id": grant_id}

    def generate_sdk_artifact(
        self,
        tenant_id: str,
        actor_id: str,
        grant_id: str,
        *,
        target_language: str,
        openapi_paths: list[str],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        if target_language not in VALID_LANGUAGES:
            raise DomainValidationError(
                f"target_language must be one of {sorted(VALID_LANGUAGES)}"
            )
        if not isinstance(openapi_paths, list) or not openapi_paths:
            raise DomainValidationError(
                "openapi_paths must be a non-empty list of route strings"
            )
        grant = self.get_grant(tenant_id, grant_id)
        req_payload = {
            "grant_id": grant_id,
            "target_language": target_language,
            "openapi_paths": sorted(openapi_paths),
        }
        hit = self._shared.check_idempotency(
            tenant_id=tenant_id,
            scope="f16:generate_sdk",
            idempotency_key=idempotency_key,
            payload=req_payload,
        )
        if hit is not None:
            return hit.response

        artifact_id = f"sdk_{secrets.token_hex(12)}"
        schema_hash = sha256_hex(
            canonical_json(req_payload["openapi_paths"]).encode("utf-8")
        )
        manifest = {
            "package": f"supervideodownloader-sdk-{target_language}",
            "version": grant["contract_version"],
            "protocol": grant["protocol"],
            "frozen": grant["frozen"],
            "endpoints": req_payload["openapi_paths"],
            "schema_hash": schema_hash,
        }
        artifact_hmac = hmac_sha256_hex(
            self._signing_secret,
            f"{artifact_id}|{tenant_id}|{grant_id}|{canonical_json(manifest)}",
        )
        now = utc_now_iso()
        with closing(self._db.connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO svd_b12_f16_sdk_artifacts
                    (id, grant_id, tenant_id, target_language, sdk_version, schema_hash,
                     manifest_json, artifact_hmac, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_id,
                    grant_id,
                    tenant_id,
                    target_language,
                    grant["contract_version"],
                    schema_hash,
                    canonical_json(manifest),
                    artifact_hmac,
                    now,
                ),
            )
            conn.commit()

        result = {
            "id": artifact_id,
            "grant_id": grant_id,
            "tenant_id": tenant_id,
            "target_language": target_language,
            "sdk_version": grant["contract_version"],
            "schema_hash": schema_hash,
            "manifest": manifest,
            "artifact_hmac": artifact_hmac,
            "created_at": now,
        }
        self._shared.save_idempotency(
            tenant_id=tenant_id,
            scope="f16:generate_sdk",
            idempotency_key=idempotency_key,
            payload=req_payload,
            response=result,
            status_code=201,
        )
        self._shared.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code="R13-F16",
            operation="generate_sdk_artifact",
            units=1.0,
            cost_micro_usd=150,
            metadata={"artifact_id": artifact_id, "target_language": target_language},
        )
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F16_EVENT_TYPE,
            source=F16_SOURCE,
            subject=artifact_id,
            data={
                "action": "sdk_artifact_generated",
                "grant_id": grant_id,
                "target_language": target_language,
            },
        )
        return result

    def list_sdk_artifacts(
        self, tenant_id: str, grant_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            if grant_id:
                rows = conn.execute(
                    "SELECT * FROM svd_b12_f16_sdk_artifacts WHERE tenant_id = ? AND grant_id = ? ORDER BY created_at DESC",
                    (tenant_id, grant_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM svd_b12_f16_sdk_artifacts WHERE tenant_id = ? ORDER BY created_at DESC",
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "id": r["id"],
                "grant_id": r["grant_id"],
                "tenant_id": r["tenant_id"],
                "target_language": r["target_language"],
                "sdk_version": r["sdk_version"],
                "schema_hash": r["schema_hash"],
                "manifest": json.loads(r["manifest_json"]),
                "artifact_hmac": r["artifact_hmac"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._breaker.record_failure(tenant_id)
