"""R13-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log service for Batch 14."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    pbkdf2_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_CODE = "R13-F27"
CLOUDEVENT_TYPE = "com.aether.r13.sso_saml_oidc_scim_immutable_audit_log.v1"

ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"saml2", "oidc"})
GENESIS_AUDIT_HASH = "0" * 64


class SsoScimAuditService:
    """Tenant-scoped SSO provider registry, SCIM group sync, and hash-chained audit log."""

    def __init__(self, db: Batch14SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _serialize_provider(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "provider_id": row["provider_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "protocol": row["protocol"],
            "issuer_url": row["issuer_url"],
            "client_id": row["client_id"],
            "scim_enabled": bool(row["scim_enabled"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _compute_audit_hash(
        *,
        prev_audit_hash: str,
        sync_id: str,
        provider_id: str,
        tenant_id: str,
        actor_id: str,
        scim_group: str,
        rebac_relation: str,
        rebac_object: str,
        member_subjects_json: str,
        created_at: str,
    ) -> str:
        payload = (
            f"{prev_audit_hash}|{sync_id}|{provider_id}|{tenant_id}|{actor_id}|"
            f"{scim_group}|{rebac_relation}|{rebac_object}|{member_subjects_json}|{created_at}"
        )
        return sha256_hex(payload.encode("utf-8"))

    def list_providers(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all SSO providers for a tenant without exposing secret hashes or salts."""
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT provider_id, tenant_id, actor_id, protocol, issuer_url,
                       client_id, scim_enabled, status, version, created_at, updated_at
                FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ?
                ORDER BY created_at DESC, provider_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_provider(row) for row in rows]

    def get_provider(self, tenant_id: str, provider_id: str) -> dict[str, Any]:
        """Fetch a single SSO provider including its SCIM sync event count."""
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT provider_id, tenant_id, actor_id, protocol, issuer_url,
                       client_id, scim_enabled, status, version, created_at, updated_at
                FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )
            count_row = conn.execute(
                """
                SELECT COUNT(*) AS sync_events
                FROM supervideodownloader_enterprise_scim_sync_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
        data = self._serialize_provider(row)
        data["sync_events"] = int(count_row["sync_events"]) if count_row else 0
        return data

    def create_provider(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        protocol: str,
        issuer_url: str,
        client_id: str,
        client_secret: str,
        scim_enabled: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a tenant-scoped SAML2/OIDC SSO provider with PBKDF2-SHA256 secret hashing."""
        self.db.enforce_guards(tenant_id)

        norm_protocol = protocol.strip().lower()
        if norm_protocol not in ALLOWED_PROTOCOLS:
            raise DomainValidationError(
                f"Unsupported SSO protocol '{protocol}'. Must be one of: saml2, oidc.",
                code="INVALID_SSO_PROTOCOL",
            )
        clean_issuer = validate_public_https_url(issuer_url, field_name="issuer_url")
        clean_client_id = client_id.strip()
        if not clean_client_id:
            raise DomainValidationError("client_id must be non-empty.")
        if not client_secret:
            raise DomainValidationError("client_secret must be non-empty.")

        request_payload = {
            "protocol": norm_protocol,
            "issuer_url": clean_issuer,
            "client_id": clean_client_id,
            "client_secret_sha256": sha256_hex(client_secret.encode("utf-8")),
            "scim_enabled": bool(scim_enabled),
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        salt_hex = secrets.token_hex(16)
        secret_pbkdf2_hex = pbkdf2_sha256_hex(client_secret, salt_hex)
        provider_id = f"sso_{secrets.token_hex(12)}"
        now = utc_now_iso()

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_sso_providers_f27 (
                        provider_id, tenant_id, actor_id, protocol, issuer_url,
                        client_id, secret_salt_hex, secret_pbkdf2_hex, scim_enabled,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                    """,
                    (
                        provider_id,
                        tenant_id,
                        actor_id,
                        norm_protocol,
                        clean_issuer,
                        clean_client_id,
                        salt_hex,
                        secret_pbkdf2_hex,
                        1 if scim_enabled else 0,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"SSO provider for issuer '{clean_issuer}' already exists.",
                code="DUPLICATE_SSO_PROVIDER",
            ) from exc

        result: dict[str, Any] = {
            "provider_id": provider_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "protocol": norm_protocol,
            "issuer_url": clean_issuer,
            "client_id": clean_client_id,
            "scim_enabled": bool(scim_enabled),
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_provider",
            resource_id=provider_id,
            metadata={"protocol": norm_protocol, "scim_enabled": bool(scim_enabled)},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"sso_provider/{provider_id}",
            data={
                "action": "provider_created",
                "provider_id": provider_id,
                "protocol": norm_protocol,
                "issuer_url": clean_issuer,
                "scim_enabled": bool(scim_enabled),
                "version": 1,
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
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def sync_scim_group(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        provider_id: str,
        scim_group: str,
        rebac_relation: str,
        rebac_object: str,
        member_subjects: list[str],
        expected_version: int,
    ) -> dict[str, Any]:
        """Record a SCIM group sync event chained to the tenant's previous audit hash."""
        self.db.enforce_guards(tenant_id)

        clean_group = scim_group.strip()
        clean_relation = rebac_relation.strip()
        clean_object = rebac_object.strip()
        if not clean_group or not clean_relation or not clean_object:
            raise DomainValidationError(
                "scim_group, rebac_relation, and rebac_object must be non-empty."
            )
        clean_members = [
            str(member).strip() for member in member_subjects if str(member).strip()
        ]
        members_json = canonical_json(clean_members)

        sync_id = f"scim_{secrets.token_hex(12)}"
        now = utc_now_iso()

        with self.db.connect() as conn:
            provider = conn.execute(
                """
                SELECT provider_id, scim_enabled, version
                FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if provider is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )
            if not bool(provider["scim_enabled"]):
                raise DomainValidationError(
                    f"SCIM provisioning is disabled for provider '{provider_id}'.",
                    code="SCIM_DISABLED",
                )
            current_version = int(provider["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"SSO provider '{provider_id}' version mismatch: "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            prev_row = conn.execute(
                """
                SELECT audit_hash
                FROM supervideodownloader_enterprise_scim_sync_f27
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
            prev_audit_hash = prev_row["audit_hash"] if prev_row else GENESIS_AUDIT_HASH
            audit_hash = self._compute_audit_hash(
                prev_audit_hash=prev_audit_hash,
                sync_id=sync_id,
                provider_id=provider_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                scim_group=clean_group,
                rebac_relation=clean_relation,
                rebac_object=clean_object,
                member_subjects_json=members_json,
                created_at=now,
            )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_sso_providers_f27
                SET version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND provider_id = ? AND version = ?
                """,
                (now, tenant_id, provider_id, expected_version),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_sso_providers_f27
                    WHERE tenant_id = ? AND provider_id = ?
                    """,
                    (tenant_id, provider_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"SSO provider '{provider_id}' version conflict during SCIM sync.",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )

            conn.execute(
                """
                INSERT INTO supervideodownloader_enterprise_scim_sync_f27 (
                    sync_id, provider_id, tenant_id, actor_id, scim_group,
                    rebac_relation, rebac_object, member_subjects_json,
                    prev_audit_hash, audit_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sync_id,
                    provider_id,
                    tenant_id,
                    actor_id,
                    clean_group,
                    clean_relation,
                    clean_object,
                    members_json,
                    prev_audit_hash,
                    audit_hash,
                    now,
                ),
            )

        new_version = expected_version + 1
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="sync_scim_group",
            resource_id=sync_id,
            metadata={
                "provider_id": provider_id,
                "scim_group": clean_group,
                "member_count": len(clean_members),
            },
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"sso_provider/{provider_id}/scim_sync/{sync_id}",
            data={
                "action": "scim_group_synced",
                "sync_id": sync_id,
                "provider_id": provider_id,
                "scim_group": clean_group,
                "rebac_relation": clean_relation,
                "rebac_object": clean_object,
                "member_count": len(clean_members),
                "prev_audit_hash": prev_audit_hash,
                "audit_hash": audit_hash,
                "provider_version": new_version,
            },
        )
        self.db.circuit_breaker.record_success(tenant_id)
        return {
            "sync_id": sync_id,
            "provider_id": provider_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "scim_group": clean_group,
            "rebac_relation": clean_relation,
            "rebac_object": clean_object,
            "member_subjects": clean_members,
            "prev_audit_hash": prev_audit_hash,
            "audit_hash": audit_hash,
            "provider_version": new_version,
            "created_at": now,
        }

    def verify_audit_chain(self, tenant_id: str, provider_id: str) -> dict[str, Any]:
        """Verify every prev_audit_hash -> audit_hash link for the provider's SCIM audit log."""
        with self.db.connect() as conn:
            provider = conn.execute(
                """
                SELECT provider_id FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if provider is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )

            tenant_rows = conn.execute(
                """
                SELECT rowid, sync_id, provider_id, tenant_id, actor_id, scim_group,
                       rebac_relation, rebac_object, member_subjects_json,
                       prev_audit_hash, audit_hash, created_at
                FROM supervideodownloader_enterprise_scim_sync_f27
                WHERE tenant_id = ?
                ORDER BY rowid ASC
                """,
                (tenant_id,),
            ).fetchall()

        provider_count = 0
        expected_prev = GENESIS_AUDIT_HASH
        for row in tenant_rows:
            if row["provider_id"] == provider_id:
                provider_count += 1
                if not hmac.compare_digest(row["prev_audit_hash"], expected_prev):
                    return {
                        "valid": False,
                        "chain_length": provider_count,
                        "broken_sync_id": row["sync_id"],
                    }
                recomputed = self._compute_audit_hash(
                    prev_audit_hash=row["prev_audit_hash"],
                    sync_id=row["sync_id"],
                    provider_id=row["provider_id"],
                    tenant_id=row["tenant_id"],
                    actor_id=row["actor_id"],
                    scim_group=row["scim_group"],
                    rebac_relation=row["rebac_relation"],
                    rebac_object=row["rebac_object"],
                    member_subjects_json=row["member_subjects_json"],
                    created_at=row["created_at"],
                )
                if not hmac.compare_digest(row["audit_hash"], recomputed):
                    return {
                        "valid": False,
                        "chain_length": provider_count,
                        "broken_sync_id": row["sync_id"],
                    }
            expected_prev = row["audit_hash"]

        return {"valid": True, "chain_length": provider_count}

    def delete_provider(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        provider_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Optimistically delete an SSO provider and cascade its SCIM sync records."""
        self.db.enforce_guards(tenant_id)

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"SSO provider '{provider_id}' version mismatch: "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            count_row = conn.execute(
                """
                SELECT COUNT(*) AS sync_events
                FROM supervideodownloader_enterprise_scim_sync_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            cascaded_sync_events = int(count_row["sync_events"]) if count_row else 0

            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ? AND version = ?
                """,
                (tenant_id, provider_id, expected_version),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_sso_providers_f27
                    WHERE tenant_id = ? AND provider_id = ?
                    """,
                    (tenant_id, provider_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"SSO provider '{provider_id}' version conflict during delete.",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_provider",
            resource_id=provider_id,
            metadata={"cascaded_sync_events": cascaded_sync_events},
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"sso_provider/{provider_id}",
            data={
                "action": "provider_deleted",
                "provider_id": provider_id,
                "previous_version": expected_version,
                "cascaded_sync_events": cascaded_sync_events,
            },
        )
        self.db.circuit_breaker.record_success(tenant_id)
        return {
            "deleted": True,
            "provider_id": provider_id,
            "tenant_id": tenant_id,
            "previous_version": expected_version,
            "cascaded_sync_events": cascaded_sync_events,
        }
