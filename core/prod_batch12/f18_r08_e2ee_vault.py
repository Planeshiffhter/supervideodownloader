"""Production Batch 12 Feature R13-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode."""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from typing import Any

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
    validate_dag_acyclic,
    verify_hmac_sha256,
)

F18_EVENT_TYPE = "com.aether.r13.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
F18_FEATURE_CODE = "R13-F18"
F18_EVENT_SOURCE = "/core/prod_batch12/f18_r08_e2ee_vault"

DEFAULT_CIPHER_SUITE = "MLS_128_DHKEMX25519_AES128GCM_SHA256"
ALLOWED_CIPHER_SUITES: frozenset[str] = frozenset(
    {
        "MLS_128_DHKEMX25519_AES128GCM_SHA256",
        "MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512",
    }
)
ALLOWED_VAULT_STATUSES: frozenset[str] = frozenset({"active", "sealed", "archived"})
GENESIS_LEDGER_HASH = "0" * 64


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _normalize_rebac_graph(
    rebac_graph: dict[str, list[str]] | None,
) -> dict[str, list[str]]:
    if rebac_graph is None:
        return {}
    if not isinstance(rebac_graph, dict):
        raise DomainValidationError(
            "rebac_graph must be a mapping of role -> list[str]"
        )
    normalized: dict[str, list[str]] = {}
    for role, parents in rebac_graph.items():
        if not isinstance(role, str) or not role.strip():
            raise DomainValidationError("rebac_graph keys must be non-empty strings")
        if not isinstance(parents, list) or not all(
            isinstance(p, str) and p.strip() for p in parents
        ):
            raise DomainValidationError(
                f"rebac_graph entry for '{role}' must be a list of non-empty strings"
            )
        normalized[role.strip()] = [p.strip() for p in parents]
    validate_dag_acyclic(normalized, context="rebac_graph")
    return normalized


def _enforce_e2ee_invariant(
    *, cipher_suite: str | None = None, allow_downgrade: bool | None = None
) -> None:
    if allow_downgrade is True:
        raise DomainValidationError(
            "E2EE downgrade is strictly forbidden",
            code="E2EE_DOWNGRADE_FORBIDDEN",
        )
    if cipher_suite is not None and cipher_suite not in ALLOWED_CIPHER_SUITES:
        raise DomainValidationError(
            f"Cipher suite '{cipher_suite}' is not permitted; E2EE downgrade is forbidden",
            code="E2EE_DOWNGRADE_FORBIDDEN",
        )


def _row_to_vault(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "vault_name": row["vault_name"],
        "cipher_suite": row["cipher_suite"],
        "allow_downgrade": bool(row["allow_downgrade"]),
        "key_salt_hex": row["key_salt_hex"],
        "kdf_iterations": int(row["kdf_iterations"]),
        "rebac_graph": json.loads(row["rebac_graph_json"]),
        "prev_ledger_hash": row["prev_ledger_hash"],
        "audit_checksum": row["audit_checksum"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_envelope(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "vault_id": row["vault_id"],
        "tenant_id": row["tenant_id"],
        "object_key": row["object_key"],
        "ciphertext_b64": row["ciphertext_b64"],
        "nonce_hex": row["nonce_hex"],
        "envelope_mac": row["envelope_mac"],
        "cipher_suite": row["cipher_suite"],
        "created_at": row["created_at"],
    }


class ZeroKnowledgeE2eeVaultService:
    """Zero-knowledge E2EE sensitive vault service backed by live SQLite WAL."""

    def __init__(
        self,
        db: Batch12SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = _require_non_empty(signing_secret, "signing_secret")
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()
        self._shared = Batch12SharedRepository(db, signing_secret=self._signing_secret)

    def _guard(self, tenant_id: str) -> str:
        tid = _require_non_empty(tenant_id, "tenant_id")
        self._circuit_breaker.assert_closed(tid)
        self._rate_limiter.consume(tid)
        return tid

    def _compute_vault_checksum(
        self,
        *,
        prev_ledger_hash: str,
        payload: dict[str, Any],
    ) -> str:
        return hmac_sha256_hex(
            self._signing_secret,
            f"{prev_ledger_hash}|{canonical_json(payload)}",
        )

    def record_upstream_failure(self, tenant_id: str) -> bool:
        tid = _require_non_empty(tenant_id, "tenant_id")
        return self._circuit_breaker.record_failure(tid)

    def create_vault(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        vault_name: str,
        cipher_suite: str = DEFAULT_CIPHER_SUITE,
        allow_downgrade: bool = False,
        kdf_iterations: int = 120000,
        rebac_graph: dict[str, list[str]] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        name = _require_non_empty(vault_name, "vault_name")
        _enforce_e2ee_invariant(
            cipher_suite=cipher_suite,
            allow_downgrade=allow_downgrade,
        )
        if not isinstance(kdf_iterations, int) or isinstance(kdf_iterations, bool):
            raise DomainValidationError("kdf_iterations must be an integer")
        if kdf_iterations < 100_000:
            raise DomainValidationError("kdf_iterations must be >= 100000")
        graph = _normalize_rebac_graph(rebac_graph)

        idem_payload = {
            "actor_id": actor,
            "vault_name": name,
            "cipher_suite": cipher_suite,
            "allow_downgrade": bool(allow_downgrade),
            "kdf_iterations": kdf_iterations,
            "rebac_graph": graph,
        }
        hit = self._shared.check_idempotency(
            tenant_id=tid,
            scope="f18.create_vault",
            idempotency_key=idempotency_key,
            payload=idem_payload,
        )
        if hit is not None:
            return hit.response

        vault_id = f"vlt_{secrets.token_hex(12)}"
        key_salt_hex = secrets.token_hex(16)
        now = utc_now_iso()

        with self._db.connect() as conn:
            prev_row = conn.execute(
                """
                SELECT audit_checksum
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1
                """,
                (tid,),
            ).fetchone()
            prev_ledger_hash = (
                str(prev_row["audit_checksum"])
                if prev_row is not None
                else GENESIS_LEDGER_HASH
            )
            checksum_payload = {
                "id": vault_id,
                "tenant_id": tid,
                "actor_id": actor,
                "vault_name": name,
                "cipher_suite": cipher_suite,
                "allow_downgrade": False,
                "key_salt_hex": key_salt_hex,
                "kdf_iterations": kdf_iterations,
                "rebac_graph": graph,
                "status": "active",
                "version": 1,
                "prev_ledger_hash": prev_ledger_hash,
                "created_at": now,
                "updated_at": now,
            }
            audit_checksum = self._compute_vault_checksum(
                prev_ledger_hash=prev_ledger_hash,
                payload=checksum_payload,
            )
            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_security_audit_ledger_f18 (
                        id, tenant_id, actor_id, vault_name, cipher_suite,
                        allow_downgrade, key_salt_hex, kdf_iterations,
                        rebac_graph_json, status, version, prev_ledger_hash,
                        audit_checksum, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, 'active', 1, ?, ?, ?, ?)
                    """,
                    (
                        vault_id,
                        tid,
                        actor,
                        name,
                        cipher_suite,
                        key_salt_hex,
                        kdf_iterations,
                        canonical_json(graph),
                        prev_ledger_hash,
                        audit_checksum,
                        now,
                        now,
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    f"Vault '{name}' already exists for tenant '{tid}'",
                    code="DUPLICATE_VAULT_NAME",
                ) from exc

        result = {
            "id": vault_id,
            "tenant_id": tid,
            "vault_name": name,
            "cipher_suite": cipher_suite,
            "allow_downgrade": False,
            "key_salt_hex": key_salt_hex,
            "kdf_iterations": kdf_iterations,
            "rebac_graph": graph,
            "prev_ledger_hash": prev_ledger_hash,
            "audit_checksum": audit_checksum,
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }
        self._shared.record_usage(
            tenant_id=tid,
            actor_id=actor,
            feature_code=F18_FEATURE_CODE,
            operation="create_vault",
            units=1.0,
            cost_micro_usd=500,
            metadata={"vault_id": vault_id, "cipher_suite": cipher_suite},
        )
        self._shared.emit_cloudevent(
            tenant_id=tid,
            event_type=F18_EVENT_TYPE,
            source=F18_EVENT_SOURCE,
            subject=f"vault/{vault_id}",
            data={
                "action": "vault.created",
                "vault_id": vault_id,
                "vault_name": name,
                "cipher_suite": cipher_suite,
                "prev_ledger_hash": prev_ledger_hash,
                "audit_checksum": audit_checksum,
                "version": 1,
            },
        )
        self._shared.save_idempotency(
            tenant_id=tid,
            scope="f18.create_vault",
            idempotency_key=idempotency_key,
            payload=idem_payload,
            response=result,
            status_code=201,
        )
        self._circuit_breaker.record_success(tid)
        return result

    def list_vaults(self, tenant_id: str) -> list[dict[str, Any]]:
        tid = self._guard(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (tid,),
            ).fetchall()
        self._circuit_breaker.record_success(tid)
        return [_row_to_vault(r) for r in rows]

    def get_vault(self, tenant_id: str, vault_id: str) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        vid = _require_non_empty(vault_id, "vault_id")
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Vault '{vid}' not found for tenant '{tid}'")
        self._circuit_breaker.record_success(tid)
        return _row_to_vault(row)

    def update_vault(
        self,
        tenant_id: str,
        actor_id: str,
        vault_id: str,
        *,
        expected_version: int,
        rebac_graph: dict[str, list[str]] | None = None,
        allow_downgrade: bool | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        vid = _require_non_empty(vault_id, "vault_id")
        _enforce_e2ee_invariant(allow_downgrade=allow_downgrade)
        normalized_graph = (
            _normalize_rebac_graph(rebac_graph) if rebac_graph is not None else None
        )
        if status is not None and status not in ALLOWED_VAULT_STATUSES:
            raise DomainValidationError(
                f"status must be one of {sorted(ALLOWED_VAULT_STATUSES)}"
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Vault '{vid}' not found for tenant '{tid}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for vault '{vid}': expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )

            new_graph = (
                normalized_graph
                if normalized_graph is not None
                else json.loads(row["rebac_graph_json"])
            )
            new_status = status if status is not None else str(row["status"])
            new_version = expected_version + 1
            prev_ledger_hash = str(row["audit_checksum"])
            checksum_payload = {
                "id": vid,
                "tenant_id": tid,
                "actor_id": actor,
                "vault_name": row["vault_name"],
                "cipher_suite": row["cipher_suite"],
                "allow_downgrade": False,
                "key_salt_hex": row["key_salt_hex"],
                "kdf_iterations": int(row["kdf_iterations"]),
                "rebac_graph": new_graph,
                "status": new_status,
                "version": new_version,
                "prev_ledger_hash": prev_ledger_hash,
                "created_at": row["created_at"],
                "updated_at": now,
            }
            new_checksum = self._compute_vault_checksum(
                prev_ledger_hash=prev_ledger_hash,
                payload=checksum_payload,
            )
            cur = conn.execute(
                """
                UPDATE supervideodownloader_security_audit_ledger_f18
                SET rebac_graph_json = ?,
                    status = ?,
                    version = ?,
                    prev_ledger_hash = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    canonical_json(new_graph),
                    new_status,
                    new_version,
                    prev_ledger_hash,
                    new_checksum,
                    now,
                    tid,
                    vid,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version
                    FROM supervideodownloader_security_audit_ledger_f18
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tid, vid),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict for vault '{vid}'",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )
            conn.commit()
            updated_row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()

        assert updated_row is not None
        result = _row_to_vault(updated_row)
        self._shared.record_usage(
            tenant_id=tid,
            actor_id=actor,
            feature_code=F18_FEATURE_CODE,
            operation="update_vault",
            units=1.0,
            cost_micro_usd=200,
            metadata={"vault_id": vid, "version": result["version"]},
        )
        self._shared.emit_cloudevent(
            tenant_id=tid,
            event_type=F18_EVENT_TYPE,
            source=F18_EVENT_SOURCE,
            subject=f"vault/{vid}",
            data={
                "action": "vault.updated",
                "vault_id": vid,
                "status": result["status"],
                "prev_ledger_hash": result["prev_ledger_hash"],
                "audit_checksum": result["audit_checksum"],
                "version": result["version"],
            },
        )
        self._circuit_breaker.record_success(tid)
        return result

    def delete_vault(
        self,
        tenant_id: str,
        actor_id: str,
        vault_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        vid = _require_non_empty(vault_id, "vault_id")

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT version
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Vault '{vid}' not found for tenant '{tid}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict for vault '{vid}': expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )
            env_count = int(
                conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM svd_b12_f18_vault_envelopes
                    WHERE tenant_id = ? AND vault_id = ?
                    """,
                    (tid, vid),
                ).fetchone()["cnt"]
            )
            cur = conn.execute(
                """
                DELETE FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (tid, vid, expected_version),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version
                    FROM supervideodownloader_security_audit_ledger_f18
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tid, vid),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict for vault '{vid}'",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )
            conn.commit()

        result = {
            "deleted": True,
            "id": vid,
            "tenant_id": tid,
            "deleted_envelopes": env_count,
        }
        self._shared.record_usage(
            tenant_id=tid,
            actor_id=actor,
            feature_code=F18_FEATURE_CODE,
            operation="delete_vault",
            units=1.0,
            cost_micro_usd=100,
            metadata={"vault_id": vid, "deleted_envelopes": env_count},
        )
        self._shared.emit_cloudevent(
            tenant_id=tid,
            event_type=F18_EVENT_TYPE,
            source=F18_EVENT_SOURCE,
            subject=f"vault/{vid}",
            data={
                "action": "vault.deleted",
                "vault_id": vid,
                "deleted_envelopes": env_count,
            },
        )
        self._circuit_breaker.record_success(tid)
        return result

    def seal_envelope(
        self,
        tenant_id: str,
        actor_id: str,
        vault_id: str,
        *,
        object_key: str,
        ciphertext_b64: str,
        nonce_hex: str,
        client_key_material: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        vid = _require_non_empty(vault_id, "vault_id")
        obj_key = _require_non_empty(object_key, "object_key")
        ciphertext = _require_non_empty(ciphertext_b64, "ciphertext_b64")
        nonce = _require_non_empty(nonce_hex, "nonce_hex")
        key_material = _require_non_empty(client_key_material, "client_key_material")
        try:
            bytes.fromhex(nonce)
        except ValueError as exc:
            raise DomainValidationError("nonce_hex must be valid hexadecimal") from exc

        idem_payload = {
            "actor_id": actor,
            "vault_id": vid,
            "object_key": obj_key,
            "ciphertext_b64": ciphertext,
            "nonce_hex": nonce,
            "key_material_sha256": sha256_hex(key_material.encode("utf-8")),
        }
        hit = self._shared.check_idempotency(
            tenant_id=tid,
            scope="f18.seal_envelope",
            idempotency_key=idempotency_key,
            payload=idem_payload,
        )
        if hit is not None:
            return hit.response

        with self._db.connect() as conn:
            vault_row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
        if vault_row is None:
            raise ResourceNotFoundError(f"Vault '{vid}' not found for tenant '{tid}'")

        derived_key = pbkdf2_sha256_hex(
            key_material,
            str(vault_row["key_salt_hex"]),
            iterations=int(vault_row["kdf_iterations"]),
        )
        envelope_mac = hmac_sha256_hex(
            derived_key,
            f"{vid}|{obj_key}|{nonce}|{ciphertext}",
        )
        envelope_id = f"env_{secrets.token_hex(12)}"
        now = utc_now_iso()
        cipher_suite = str(vault_row["cipher_suite"])

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b12_f18_vault_envelopes (
                    id, vault_id, tenant_id, actor_id, object_key,
                    ciphertext_b64, nonce_hex, envelope_mac, cipher_suite, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope_id,
                    vid,
                    tid,
                    actor,
                    obj_key,
                    ciphertext,
                    nonce,
                    envelope_mac,
                    cipher_suite,
                    now,
                ),
            )
            conn.commit()

        result = {
            "id": envelope_id,
            "vault_id": vid,
            "tenant_id": tid,
            "object_key": obj_key,
            "ciphertext_b64": ciphertext,
            "nonce_hex": nonce,
            "envelope_mac": envelope_mac,
            "cipher_suite": cipher_suite,
            "created_at": now,
        }
        self._shared.record_usage(
            tenant_id=tid,
            actor_id=actor,
            feature_code=F18_FEATURE_CODE,
            operation="seal_envelope",
            units=1.0,
            cost_micro_usd=250,
            metadata={"vault_id": vid, "envelope_id": envelope_id},
        )
        self._shared.emit_cloudevent(
            tenant_id=tid,
            event_type=F18_EVENT_TYPE,
            source=F18_EVENT_SOURCE,
            subject=f"vault/{vid}/envelope/{envelope_id}",
            data={
                "action": "envelope.sealed",
                "vault_id": vid,
                "envelope_id": envelope_id,
                "object_key": obj_key,
                "cipher_suite": cipher_suite,
                "envelope_mac": envelope_mac,
            },
        )
        self._shared.save_idempotency(
            tenant_id=tid,
            scope="f18.seal_envelope",
            idempotency_key=idempotency_key,
            payload=idem_payload,
            response=result,
            status_code=201,
        )
        self._circuit_breaker.record_success(tid)
        return result

    def verify_envelope(
        self,
        tenant_id: str,
        vault_id: str,
        envelope_id: str,
        *,
        client_key_material: str,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        vid = _require_non_empty(vault_id, "vault_id")
        eid = _require_non_empty(envelope_id, "envelope_id")
        key_material = _require_non_empty(client_key_material, "client_key_material")

        with self._db.connect() as conn:
            vault_row = conn.execute(
                """
                SELECT key_salt_hex, kdf_iterations
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
            if vault_row is None:
                raise ResourceNotFoundError(
                    f"Vault '{vid}' not found for tenant '{tid}'"
                )
            env_row = conn.execute(
                """
                SELECT object_key, nonce_hex, ciphertext_b64, envelope_mac
                FROM svd_b12_f18_vault_envelopes
                WHERE tenant_id = ? AND vault_id = ? AND id = ?
                """,
                (tid, vid, eid),
            ).fetchone()
        if env_row is None:
            raise ResourceNotFoundError(
                f"Envelope '{eid}' not found in vault '{vid}' for tenant '{tid}'"
            )

        derived_key = pbkdf2_sha256_hex(
            key_material,
            str(vault_row["key_salt_hex"]),
            iterations=int(vault_row["kdf_iterations"]),
        )
        message = (
            f"{vid}|{env_row['object_key']}|{env_row['nonce_hex']}|"
            f"{env_row['ciphertext_b64']}"
        )
        verified = verify_hmac_sha256(
            derived_key, message, str(env_row["envelope_mac"])
        )
        expected_mac = hmac_sha256_hex(derived_key, message)
        verified = verified and hmac.compare_digest(
            expected_mac, str(env_row["envelope_mac"])
        )
        self._circuit_breaker.record_success(tid)
        return {"verified": verified, "envelope_id": eid}

    def list_envelopes(self, tenant_id: str, vault_id: str) -> list[dict[str, Any]]:
        tid = self._guard(tenant_id)
        vid = _require_non_empty(vault_id, "vault_id")
        with self._db.connect() as conn:
            vault_exists = conn.execute(
                """
                SELECT 1
                FROM supervideodownloader_security_audit_ledger_f18
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, vid),
            ).fetchone()
            if vault_exists is None:
                raise ResourceNotFoundError(
                    f"Vault '{vid}' not found for tenant '{tid}'"
                )
            rows = conn.execute(
                """
                SELECT *
                FROM svd_b12_f18_vault_envelopes
                WHERE tenant_id = ? AND vault_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (tid, vid),
            ).fetchall()
        self._circuit_breaker.record_success(tid)
        return [_row_to_envelope(r) for r in rows]
