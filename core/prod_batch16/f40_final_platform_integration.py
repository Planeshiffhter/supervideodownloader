"""R13-F40: Final Platform Integration (HMAC-Attested Platform Certifications)."""

from __future__ import annotations

import secrets
from typing import Any

from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    verify_hmac_sha256,
)

FEATURE_CODE = "R13-F40"
CLOUDEVENT_TYPE = "com.aether.r13.final_platform_integration.v1"
TABLE_NAME = "supervideodownloader_platform_certifications_f40"


class FinalPlatformIntegrationService:
    """Live SQLite service for R13-F40 final platform integration certification."""

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_certification(row: Any) -> dict[str, Any]:
        return {
            "cert_id": row["cert_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "platform_version": row["platform_version"],
            "batches_verified": int(row["batches_verified"]),
            "features_verified": int(row["features_verified"]),
            "tests_passed": int(row["tests_passed"]),
            "manifest_sha256": row["manifest_sha256"],
            "attestation_hmac": row["attestation_hmac"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _attestation_message(
        *,
        cert_id: str,
        tenant_id: str,
        platform_version: str,
        batches_verified: int,
        features_verified: int,
        tests_passed: int,
        manifest_sha256: str,
    ) -> str:
        return (
            f"{cert_id}|{tenant_id}|{platform_version}|"
            f"{batches_verified}|{features_verified}|{tests_passed}|{manifest_sha256}"
        )

    def list_certifications(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_certification(r) for r in rows]

    def get_certification(self, tenant_id: str, cert_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND cert_id = ?
                """,
                (tenant_id, cert_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Certification '{cert_id}' not found for tenant '{tenant_id}'."
            )
        return self._row_to_certification(row)

    def certify_platform(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        platform_version: str,
        batches_verified: int = 16,
        features_verified: int = 80,
        tests_passed: int = 1,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        clean_version = platform_version.strip()
        if not clean_version:
            raise DomainValidationError("platform_version must be non-empty.")
        if batches_verified < 1:
            raise DomainValidationError("batches_verified must be >= 1.")
        if features_verified < 1:
            raise DomainValidationError("features_verified must be >= 1.")
        if tests_passed < 1:
            raise DomainValidationError("tests_passed must be >= 1.")

        manifest_payload = {
            "platform_version": clean_version,
            "batches_verified": int(batches_verified),
            "features_verified": int(features_verified),
            "tests_passed": int(tests_passed),
        }
        manifest_sha256 = sha256_hex(canonical_json(manifest_payload).encode("utf-8"))
        payload_fp = {
            **manifest_payload,
            "manifest_sha256": manifest_sha256,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        cert_id = f"crt_{secrets.token_hex(10)}"
        attestation_hmac = hmac_sha256_hex(
            self.db.signing_secret,
            self._attestation_message(
                cert_id=cert_id,
                tenant_id=tenant_id,
                platform_version=clean_version,
                batches_verified=int(batches_verified),
                features_verified=int(features_verified),
                tests_passed=int(tests_passed),
                manifest_sha256=manifest_sha256,
            ),
        )
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME} (
                        cert_id, tenant_id, actor_id, platform_version,
                        batches_verified, features_verified, tests_passed,
                        manifest_sha256, attestation_hmac, status,
                        version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'certified', 1, ?, ?)
                    """,
                    (
                        cert_id,
                        tenant_id,
                        actor_id,
                        clean_version,
                        int(batches_verified),
                        int(features_verified),
                        int(tests_passed),
                        manifest_sha256,
                        attestation_hmac,
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"platform_version '{clean_version}' is already certified for tenant '{tenant_id}'.",
                    code="DUPLICATE_CERTIFICATION",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="certify_platform",
            resource_id=cert_id,
            units=1.0,
            metadata={"platform_version": clean_version},
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=cert_id,
            data={
                "action": "platform.certified",
                "platform_version": clean_version,
                "batches_verified": int(batches_verified),
                "features_verified": int(features_verified),
                "tests_passed": int(tests_passed),
                "manifest_sha256": manifest_sha256,
            },
        )
        doc = self.get_certification(tenant_id, cert_id)
        doc["cloudevent"] = event
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
            status_code=201,
            response_payload=doc,
        )
        return 201, doc

    def verify_certification(self, tenant_id: str, cert_id: str) -> dict[str, Any]:
        cert = self.get_certification(tenant_id, cert_id)
        message = self._attestation_message(
            cert_id=cert["cert_id"],
            tenant_id=cert["tenant_id"],
            platform_version=cert["platform_version"],
            batches_verified=cert["batches_verified"],
            features_verified=cert["features_verified"],
            tests_passed=cert["tests_passed"],
            manifest_sha256=cert["manifest_sha256"],
        )
        verified = verify_hmac_sha256(
            self.db.signing_secret,
            message,
            cert["attestation_hmac"],
        )
        return {
            "cert_id": cert["cert_id"],
            "tenant_id": cert["tenant_id"],
            "platform_version": cert["platform_version"],
            "manifest_sha256": cert["manifest_sha256"],
            "verified": verified,
            "status": cert["status"],
        }

    def delete_certification(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cert_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                f"""
                SELECT version FROM {TABLE_NAME}
                WHERE tenant_id = ? AND cert_id = ?
                """,
                (tenant_id, cert_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Certification '{cert_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Certification version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                f"""
                DELETE FROM {TABLE_NAME}
                WHERE tenant_id = ? AND cert_id = ?
                """,
                (tenant_id, cert_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_certification",
            resource_id=cert_id,
            units=1.0,
        )
        return {"deleted": True, "cert_id": cert_id}
