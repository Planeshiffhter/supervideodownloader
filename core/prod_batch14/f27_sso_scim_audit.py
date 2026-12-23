"""R13-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log service for Batch 14."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from typing import Any
from urllib.parse import urlsplit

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
            "status": "retired"
            if row["status"] == "retired"
            else "pending_verification",
            "login_enabled": False,
            "provider_verified": False,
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
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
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
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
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

        norm_protocol = protocol.strip().lower() if isinstance(protocol, str) else ""
        if norm_protocol not in ALLOWED_PROTOCOLS:
            raise DomainValidationError(
                f"Unsupported SSO protocol '{protocol}'. Must be one of: saml2, oidc.",
                code="INVALID_SSO_PROTOCOL",
            )
        if not isinstance(issuer_url, str) or len(issuer_url) > 2048:
            raise DomainValidationError("Invalid issuer metadata.")
        clean_issuer = validate_public_https_url(issuer_url, field_name="issuer_url")
        issuer = urlsplit(clean_issuer)
        if issuer.username or issuer.password or issuer.query or issuer.fragment:
            raise DomainValidationError(
                "Issuer metadata cannot contain credentials or query/fragment."
            )
        if type(scim_enabled) is not bool:
            raise DomainValidationError("SCIM configuration must be a boolean.")
        clean_client_id = (
            client_id.strip()
            if isinstance(client_id, str) and len(client_id) <= 128
            else ""
        )
        if not clean_client_id:
            raise DomainValidationError("client_id must be non-empty.")
        if not isinstance(client_secret, str) or not 1 <= len(client_secret) <= 4096:
            raise DomainValidationError("client_secret must be non-empty.")

        request_payload = {
            "operation": "provider.create",
            "actor_id": actor_id,
            "protocol": norm_protocol,
            "issuer_url": clean_issuer,
            "client_id": clean_client_id,
            "client_secret_sha256": sha256_hex(client_secret.encode("utf-8")),
            "scim_enabled": bool(scim_enabled),
        }
        salt_hex = secrets.token_hex(16)
        secret_pbkdf2_hex = pbkdf2_sha256_hex(client_secret, salt_hex)
        provider_id = f"sso_{secrets.token_hex(12)}"
        now = utc_now_iso()

        try:
            with self.db.transaction() as conn:
                cached = self.db.check_idempotency(
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=request_payload,
                    connection=conn,
                )
                if cached is not None:
                    existing = conn.execute(
                        "SELECT status FROM supervideodownloader_sso_providers_f27 WHERE tenant_id=? AND provider_id=?",
                        (tenant_id, cached[1]["provider_id"]),
                    ).fetchone()
                    if existing is None or existing["status"] == "retired":
                        raise ResourceNotFoundError("Provider is no longer available.")
                    return cached
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_sso_providers_f27 (
                        provider_id, tenant_id, actor_id, protocol, issuer_url,
                        client_id, secret_salt_hex, secret_pbkdf2_hex, scim_enabled,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_verification', 1, ?, ?)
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
                result: dict[str, Any] = {
                    "provider_id": provider_id,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "protocol": norm_protocol,
                    "issuer_url": clean_issuer,
                    "client_id": clean_client_id,
                    "scim_enabled": bool(scim_enabled),
                    "status": "pending_verification",
                    "login_enabled": False,
                    "provider_verified": False,
                    "version": 1,
                    "created_at": now,
                    "updated_at": now,
                }

                self.db.append_usage_ledger(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    operation="create_provider",
                    resource_id=provider_id,
                    metadata={
                        "protocol": norm_protocol,
                        "scim_enabled": bool(scim_enabled),
                    },
                )
                self.db.emit_cloudevent(
                    connection=conn,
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
                    connection=conn,
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=request_payload,
                    status_code=201,
                    response_payload=result,
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"SSO provider for issuer '{clean_issuer}' already exists.",
                code="DUPLICATE_SSO_PROVIDER",
            ) from exc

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
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Record a SCIM group sync event chained to the tenant's previous audit hash."""
        self.db.enforce_guards(tenant_id)

        def name(value):
            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > 128
                or not value.isprintable()
            ):
                raise DomainValidationError("Invalid SCIM proposal identifier.")
            return value.strip()

        clean_group, clean_relation, clean_object = map(
            name, (scim_group, rebac_relation, rebac_object)
        )
        if not isinstance(member_subjects, list) or len(member_subjects) > 1000:
            raise DomainValidationError("Invalid or oversized proposed member list.")
        clean_members = sorted(set(name(member) for member in member_subjects))
        members_json = canonical_json(clean_members)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Invalid expected version.")
        fingerprint = {
            "operation": "scim.proposal",
            "actor_id": actor_id,
            "provider_id": provider_id,
            "group": clean_group,
            "relation": clean_relation,
            "object": clean_object,
            "members": clean_members,
            "expected_version": expected_version,
        }

        sync_id = f"scim_{secrets.token_hex(12)}"
        now = utc_now_iso()

        with self.db.transaction() as conn:
            provider = conn.execute(
                """
                SELECT provider_id, scim_enabled, version, status
                FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if provider is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )
            if provider["status"] == "retired" or not bool(provider["scim_enabled"]):
                raise DomainValidationError(
                    f"SCIM provisioning is disabled for provider '{provider_id}'.",
                    code="SCIM_DISABLED",
                )
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fingerprint,
                connection=conn,
            )
            if cached is not None:
                return cached[1]
            current_version = int(provider["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"SSO provider '{provider_id}' version mismatch: "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            if not self._verify_chain(conn, tenant_id, provider_id)["valid"]:
                raise DomainValidationError("Local audit history requires review.")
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
                connection=conn,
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=f"sso_provider/{provider_id}/scim_sync/{sync_id}",
                data={
                    "action": "scim_proposal_recorded",
                    "access_granted": False,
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
            result = {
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
                "status": "pending_review",
                "provider_verified": False,
                "access_granted": False,
            }
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fingerprint,
                status_code=201,
                response_payload=result,
                connection=conn,
            )
            return result

    def verify_audit_chain(self, tenant_id: str, provider_id: str) -> dict[str, Any]:
        """Check all tenant links before reporting a provider's audit integrity."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            provider = conn.execute(
                "SELECT 1 FROM supervideodownloader_sso_providers_f27 WHERE tenant_id=? AND provider_id=?",
                (tenant_id, provider_id),
            ).fetchone()
            if provider is None:
                raise ResourceNotFoundError("Provider not found.")
            return self._verify_chain(conn, tenant_id, provider_id)

    def _verify_chain(self, conn, tenant_id, provider_id):
        rows = conn.execute(
            "SELECT * FROM supervideodownloader_enterprise_scim_sync_f27 WHERE tenant_id=? ORDER BY rowid",
            (tenant_id,),
        )
        previous = GENESIS_AUDIT_HASH
        provider_count = 0
        tenant_count = 0
        for row in rows:
            tenant_count += 1
            if row["provider_id"] == provider_id:
                provider_count += 1
            recomputed = self._compute_audit_hash(
                prev_audit_hash=previous,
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
            if not hmac.compare_digest(
                row["prev_audit_hash"], previous
            ) or not hmac.compare_digest(row["audit_hash"], recomputed):
                return {
                    "valid": False,
                    "chain_length": provider_count,
                    "tenant_records_checked": tenant_count,
                    "externally_anchored": False,
                }
            previous = row["audit_hash"]
        return {
            "valid": True,
            "chain_length": provider_count,
            "tenant_records_checked": tenant_count,
            "externally_anchored": False,
        }

    def delete_provider(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        provider_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Retire provider configuration without deleting audit history."""
        self.db.enforce_guards(tenant_id)

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT version,status FROM supervideodownloader_sso_providers_f27
                WHERE tenant_id = ? AND provider_id = ?
                """,
                (tenant_id, provider_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"SSO provider '{provider_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if type(expected_version) is not int or current_version != expected_version:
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

            if row["status"] == "retired":
                return {
                    "deleted": False,
                    "provider_id": provider_id,
                    "status": "retired",
                    "preserved_sync_events": cascaded_sync_events,
                    "version": current_version,
                }
            cursor = conn.execute(
                """
                UPDATE supervideodownloader_sso_providers_f27 SET status='retired',scim_enabled=0,version=version+1,updated_at=?
                WHERE tenant_id = ? AND provider_id = ? AND version = ?
                """,
                (utc_now_iso(), tenant_id, provider_id, expected_version),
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="retire_provider",
                resource_id=provider_id,
                metadata={"preserved_sync_events": cascaded_sync_events},
            )
            self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=f"sso_provider/{provider_id}",
                data={
                    "action": "provider_retired",
                    "provider_id": provider_id,
                    "previous_version": expected_version,
                    "preserved_sync_events": cascaded_sync_events,
                },
            )
            self.db.circuit_breaker.record_success(tenant_id)
            return {
                "deleted": False,
                "status": "retired",
                "version": current_version + 1,
                "provider_id": provider_id,
                "tenant_id": tenant_id,
                "previous_version": expected_version,
                "preserved_sync_events": cascaded_sync_events,
            }
