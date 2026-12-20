"""R13-F37: Cross-Org Federated Sharing & Data Marketplace (HMAC-Signed Grants + Cascade Revoke)."""

from __future__ import annotations

import secrets
from typing import Any

from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F37"
CLOUDEVENT_TYPE = "com.aether.r13.cross_org_federated_sharing_data_marketplace.v1"
VALID_SCOPES = frozenset({"read", "download", "derive"})


class FederatedSharingMarketplaceService:
    """Live SQLite service for R13-F37 cross-org federated data marketplace sharing."""

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_listing(row: Any) -> dict[str, Any]:
        return {
            "listing_id": row["listing_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "dataset_slug": row["dataset_slug"],
            "title": row["title"],
            "price_usd": float(row["price_usd"]),
            "license_code": row["license_code"],
            "manifest_sha256": row["manifest_sha256"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_listings(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_federated_listings_f37
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_listing(r) for r in rows]

    def get_listing(self, tenant_id: str, listing_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_federated_listings_f37
                WHERE tenant_id = ? AND listing_id = ?
                """,
                (tenant_id, listing_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Listing '{listing_id}' not found for tenant '{tenant_id}'."
                )
            grants = conn.execute(
                """
                SELECT * FROM supervideodownloader_federated_grants_f37
                WHERE tenant_id = ? AND listing_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, listing_id),
            ).fetchall()
        doc = self._row_to_listing(row)
        doc["grants"] = [dict(g) for g in grants]
        return doc

    def create_listing(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        dataset_slug: str,
        title: str,
        price_usd: float = 0.0,
        license_code: str = "MIT",
        manifest_text: str = "{}",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        slug = dataset_slug.strip()
        clean_title = title.strip()
        if not slug or not clean_title:
            raise DomainValidationError("dataset_slug and title must be non-empty.")
        if price_usd < 0.0:
            raise DomainValidationError("price_usd must be non-negative.")

        manifest_sha256 = sha256_hex(manifest_text.encode("utf-8"))
        payload_fp = {
            "dataset_slug": slug,
            "title": clean_title,
            "price_usd": float(price_usd),
            "license_code": license_code.strip(),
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

        listing_id = f"lst_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_federated_listings_f37 (
                        listing_id, tenant_id, actor_id, dataset_slug, title,
                        price_usd, license_code, manifest_sha256, status,
                        version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'published', 1, ?, ?)
                    """,
                    (
                        listing_id,
                        tenant_id,
                        actor_id,
                        slug,
                        clean_title,
                        float(price_usd),
                        license_code.strip(),
                        manifest_sha256,
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"dataset_slug '{slug}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_LISTING",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_listing",
            resource_id=listing_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=listing_id,
            data={"action": "listing.created", "dataset_slug": slug},
        )
        doc = self.get_listing(tenant_id, listing_id)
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

    def grant_access(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        listing_id: str,
        grantee_org: str,
        scope: str = "read",
        expires_at: str = "2027-12-31T23:59:59Z",
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        self.get_listing(tenant_id, listing_id)
        org = grantee_org.strip()
        if not org:
            raise DomainValidationError("grantee_org must be non-empty.")
        if scope not in VALID_SCOPES:
            raise DomainValidationError(f"scope must be one of {sorted(VALID_SCOPES)}.")
        grant_id = f"grt_{secrets.token_hex(10)}"
        sig = hmac_sha256_hex(
            self.db.signing_secret,
            f"{grant_id}|{listing_id}|{tenant_id}|{org}|{scope}|{expires_at}",
        )
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_federated_grants_f37 (
                    grant_id, listing_id, tenant_id, actor_id, grantee_org,
                    scope, grant_signature_hmac, status, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
                """,
                (
                    grant_id,
                    listing_id,
                    tenant_id,
                    actor_id,
                    org,
                    scope,
                    sig,
                    expires_at,
                    utc_now_iso(),
                ),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="grant_access",
            resource_id=grant_id,
            units=1.0,
        )
        return {
            "grant_id": grant_id,
            "listing_id": listing_id,
            "grantee_org": org,
            "scope": scope,
            "grant_signature_hmac": sig,
            "status": "active",
            "expires_at": expires_at,
        }

    def delete_listing(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        listing_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_federated_listings_f37
                WHERE tenant_id = ? AND listing_id = ?
                """,
                (tenant_id, listing_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Listing '{listing_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Listing version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_federated_listings_f37
                WHERE tenant_id = ? AND listing_id = ?
                """,
                (tenant_id, listing_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_listing",
            resource_id=listing_id,
            units=1.0,
        )
        return {"deleted": True, "listing_id": listing_id}
