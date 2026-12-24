"""R13-F40: local integration evidence review, never release certification."""

from __future__ import annotations

import re
import secrets
import sqlite3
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
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
FIELDS = ("platform_version", "batches_verified", "features_verified", "tests_passed")
SCHEMA = {
    "F01": "supervideodownloader_core_f01_state_f01",
    "F02": "supervideodownloader_core_f02_state_f02",
    "F36": "supervideodownloader_region_topology_f36",
    "F37": "supervideodownloader_federated_listings_f37",
    "F38": "supervideodownloader_web_app_profiles_f38",
    "F39": "supervideodownloader_desktop_builds_f39",
    "F40": TABLE_NAME,
}


def claims(platform_version, batches_verified, features_verified, tests_passed):
    if not isinstance(platform_version, str) or not VERSION.fullmatch(platform_version):
        raise DomainValidationError("Invalid platform version.")
    for value, bound in (
        (batches_verified, 16),
        (features_verified, 80),
        (tests_passed, 10_000_000),
    ):
        if type(value) is not int or not 0 <= value <= bound:
            raise DomainValidationError("Invalid reported evidence count.")
    return dict(
        platform_version=platform_version,
        batches_verified=batches_verified,
        features_verified=features_verified,
        tests_passed=tests_passed,
    )


def message(row):
    return canonical_json(
        {
            "kind": "local_review_receipt_v1",
            **{
                k: row[k]
                for k in (
                    "cert_id",
                    "tenant_id",
                    "actor_id",
                    "manifest_sha256",
                    *FIELDS,
                )
            },
        }
    )


class FinalPlatformIntegrationService:
    """Owner-scoped draft claims and independent local schema observations."""

    def __init__(self, db: Batch16SqliteDatabase):
        self.db = db

    @staticmethod
    def _find(conn, tenant, ident, actor=None):
        row = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? AND cert_id=?",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Review not found.")
        return row

    def _valid(self, row):
        if row["status"] != "review_pending":
            return False
        try:
            data = claims(*[row[k] for k in FIELDS])
            return row["manifest_sha256"] == sha256_hex(
                canonical_json(data).encode()
            ) and verify_hmac_sha256(
                self.db.signing_secret, message(row), row["attestation_hmac"]
            )
        except (DomainValidationError, TypeError, ValueError):
            return False

    def _document(self, row):
        valid = self._valid(row)
        doc = {
            k: row[k]
            for k in (
                "cert_id",
                "tenant_id",
                "actor_id",
                "platform_version",
                "version",
                "created_at",
                "updated_at",
            )
        }
        doc.update(
            status="review_pending" if valid else "legacy_unverified",
            metadata_integrity=valid,
            manifest_sha256=row["manifest_sha256"] if valid else None,
            reported_counts={
                "batches": row["batches_verified"],
                "features": row["features_verified"],
                "tests": row["tests_passed"],
            }
            if valid
            else None,
            verified=False,
            release_authorized=False,
            external_integration_verified=False,
        )
        return doc

    def list_certifications(self, tenant_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? ORDER BY created_at DESC,cert_id LIMIT 256",
                (tenant_id,),
            ).fetchall()
        return [self._document(row) for row in rows]

    def get_certification(self, tenant_id, cert_id, actor_id=None):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return self._document(self._find(conn, tenant_id, cert_id, actor_id))

    def _record(self, conn, tenant, actor, ident, operation):
        self.db.append_usage_ledger(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=ident,
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=ident,
            data={"action": operation, "release_authorized": False},
            connection=conn,
        )

    def certify_platform(
        self,
        *,
        tenant_id,
        actor_id,
        platform_version,
        batches_verified=0,
        features_verified=0,
        tests_passed=0,
        idempotency_key=None,
    ):
        """Compatibility method: stores a review draft only, not certification."""
        self.db.enforce_guards(tenant_id)
        data = claims(
            platform_version, batches_verified, features_verified, tests_passed
        )
        digest = sha256_hex(canonical_json(data).encode())
        fp = dict(operation="draft_review", actor_id=actor_id, **data)
        ident = "crt_" + secrets.token_hex(10)
        now = utc_now_iso()
        signature = hmac_sha256_hex(
            self.db.signing_secret,
            message(
                dict(
                    cert_id=ident,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    manifest_sha256=digest,
                    **data,
                )
            ),
        )
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                connection=conn,
            )
            if cached:
                row = self._find(conn, tenant_id, cached[1]["cert_id"], actor_id)
                if not self._valid(row):
                    raise DomainValidationError("Review metadata unverified.")
                return cached
            try:
                conn.execute(
                    f"INSERT INTO {TABLE_NAME} (cert_id,tenant_id,actor_id,platform_version,batches_verified,features_verified,tests_passed,manifest_sha256,attestation_hmac,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,'review_pending',1,?,?)",
                    (
                        ident,
                        tenant_id,
                        actor_id,
                        platform_version,
                        batches_verified,
                        features_verified,
                        tests_passed,
                        digest,
                        signature,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Platform version already registered."
                ) from exc
            self._record(conn, tenant_id, actor_id, ident, "review.created")
            doc = self._document(self._find(conn, tenant_id, ident, actor_id))
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return 201, doc

    def verify_certification(self, tenant_id, cert_id, actor_id=None):
        return self.get_certification(tenant_id, cert_id, actor_id)

    def local_review(self, *, tenant_id, actor_id, cert_id):
        """Independent read-only schema observation. Presence is not functionality."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            doc = self._document(self._find(conn, tenant_id, cert_id, actor_id))
            if not doc["metadata_integrity"]:
                raise DomainValidationError("Review metadata unverified.")
            found = {
                code: bool(
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (table,),
                    ).fetchone()
                )
                for code, table in SCHEMA.items()
            }
            return {
                "review": doc,
                "local_schema_present": found,
                "schema_is_functional_evidence": False,
                "mode": "standalone_local",
                "peer_requests_made": 0,
                "cross_repo_verified": False,
                "release_authorized": False,
            }

    def delete_certification(self, *, tenant_id, actor_id, cert_id, expected_version):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, cert_id, actor_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Version mismatch.", current_version=row["version"]
                )
            conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE tenant_id=? AND cert_id=?",
                (tenant_id, cert_id),
            )
            self._record(conn, tenant_id, actor_id, cert_id, "review.deleted")
        return {"deleted": True, "cert_id": cert_id}
