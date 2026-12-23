"""R13-F37: private marketplace drafts and grant review; no external access."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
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
)

FEATURE_CODE = "R13-F37"
CLOUDEVENT_TYPE = "com.aether.r13.cross_org_federated_sharing_data_marketplace.v1"
VALID_SCOPES = frozenset({"read", "download", "derive"})
IDENT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field.")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError("Invalid constant.")


def manifest_digest(value):
    if not isinstance(value, str) or len(value) > 16384:
        raise DomainValidationError("Manifest exceeds local limit.")
    try:
        raw = value.encode("utf-8")
        doc = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
        if len(raw) > 16384 or not isinstance(doc, dict):
            raise ValueError("Manifest must be an object.")
        return sha256_hex(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DomainValidationError("Invalid manifest.") from exc


def price(value):
    if type(value) not in {int, float}:
        raise DomainValidationError("Invalid advisory price.")
    try:
        d = Decimal(str(value))
        if (
            not d.is_finite()
            or not 0 <= d <= 1_000_000
            or d != d.quantize(Decimal("0.01"))
        ):
            raise ValueError("Price outside bounded currency range.")
        return float(d)
    except (InvalidOperation, ValueError) as exc:
        raise DomainValidationError("Invalid advisory price.") from exc


def expiry(value):
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError()
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
            raise ValueError()
        return timestamp.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise DomainValidationError("UTC expiry required.") from exc


class FederatedSharingMarketplaceService:
    """Local owner-scoped metadata review. Never publishes data or grants access."""

    def __init__(self, db: Batch16SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_listing(row: Any) -> dict[str, Any]:
        doc = {
            k: row[k]
            for k in (
                "listing_id",
                "tenant_id",
                "actor_id",
                "dataset_slug",
                "title",
                "price_usd",
                "license_code",
                "manifest_sha256",
                "version",
                "created_at",
                "updated_at",
            )
        }
        doc["status"] = (
            row["status"]
            if row["status"] in {"draft", "retired"}
            else "legacy_unverified"
        )
        if doc["status"] == "legacy_unverified":
            doc["price_usd"] = None
        doc.update(published=False, manifest_verified=False, payment_processed=False)
        return doc

    @staticmethod
    def _grant(row):
        doc = {
            k: row[k]
            for k in ("grant_id", "listing_id", "grantee_org", "scope", "expires_at")
        }
        status = row["status"]
        if status == "pending_review":
            try:
                if expiry(row["expires_at"]) <= datetime.now(UTC):
                    status = "expired"
            except DomainValidationError:
                status = "legacy_unverified"
        elif status != "revoked":
            status = "legacy_unverified"
        doc.update(status=status, access_granted=False)
        return doc

    @staticmethod
    def _find(conn, tenant, ident, actor=None):
        row = conn.execute(
            "SELECT * FROM supervideodownloader_federated_listings_f37 WHERE tenant_id=? AND listing_id=?",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Listing not found.")
        return row

    def _document(self, conn, row):
        doc = self._row_to_listing(row)
        rows = conn.execute(
            "SELECT * FROM supervideodownloader_federated_grants_f37 WHERE tenant_id=? AND listing_id=? ORDER BY created_at DESC,grant_id LIMIT 100",
            (row["tenant_id"], row["listing_id"]),
        ).fetchall()
        doc["grants"] = [self._grant(r) for r in rows]
        return doc

    def list_listings(self, tenant_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_federated_listings_f37 WHERE tenant_id=? ORDER BY created_at DESC LIMIT 256",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_listing(r) for r in rows]

    def get_listing(self, tenant_id, listing_id, actor_id=None):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._document(
                conn, self._find(conn, tenant_id, listing_id, actor_id)
            )

    def _record(self, conn, tenant, actor, ident, operation):
        self.db.append_usage_ledger(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=ident,
            units=1.0,
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=ident,
            data={"action": operation, "access_granted": False},
            connection=conn,
        )

    def create_listing(
        self,
        *,
        tenant_id,
        actor_id,
        dataset_slug,
        title,
        price_usd=0.0,
        license_code="MIT",
        manifest_text="{}",
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        if not isinstance(dataset_slug, str) or not IDENT.fullmatch(dataset_slug):
            raise DomainValidationError("Invalid dataset slug.")
        if (
            not isinstance(title, str)
            or not 1 <= len(title.strip()) <= 160
            or any(not c.isprintable() for c in title)
        ):
            raise DomainValidationError("Invalid title.")
        if not isinstance(license_code, str) or not LICENSE.fullmatch(license_code):
            raise DomainValidationError("Invalid license label.")
        amount = price(price_usd)
        digest = manifest_digest(manifest_text)
        fp = dict(
            operation="create_draft",
            actor_id=actor_id,
            dataset_slug=dataset_slug,
            title=title.strip(),
            price_usd=amount,
            license_code=license_code,
            manifest_sha256=digest,
        )
        ident = "lst_" + secrets.token_hex(10)
        now = utc_now_iso()
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                connection=conn,
            )
            if cached:
                row = self._find(conn, tenant_id, cached[1]["listing_id"], actor_id)
                if row["status"] != "draft":
                    raise DomainValidationError("Draft no longer available.")
                return cached
            try:
                conn.execute(
                    "INSERT INTO supervideodownloader_federated_listings_f37 (listing_id,tenant_id,actor_id,dataset_slug,title,price_usd,license_code,manifest_sha256,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,'draft',1,?,?)",
                    (
                        ident,
                        tenant_id,
                        actor_id,
                        dataset_slug,
                        title.strip(),
                        amount,
                        license_code,
                        digest,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError("Listing slug already exists.") from exc
            self._record(conn, tenant_id, actor_id, ident, "listing.draft_created")
            doc = self._document(conn, self._find(conn, tenant_id, ident, actor_id))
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

    def grant_access(
        self,
        *,
        tenant_id,
        actor_id,
        listing_id,
        grantee_org,
        scope="read",
        expires_at=None,
        idempotency_key=None,
    ):
        """Record a pending proposal only, not a usable grant or a commercial transaction."""
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(grantee_org, str)
            or not IDENT.fullmatch(grantee_org)
            or grantee_org == tenant_id
        ):
            raise DomainValidationError("Invalid outside organization label.")
        if not isinstance(scope, str) or scope not in VALID_SCOPES:
            raise DomainValidationError("Invalid scope.")
        when = expiry(expires_at)
        now = datetime.now(UTC)
        if not now < when <= now + timedelta(days=30):
            raise DomainValidationError("Expiry must be within the next 30 days.")
        normalized = when.isoformat()
        fp = dict(
            operation="grant_proposal",
            actor_id=actor_id,
            listing_id=listing_id,
            grantee_org=grantee_org,
            scope=scope,
            expires_at=normalized,
        )
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, listing_id, actor_id)
            if row["status"] != "draft":
                raise DomainValidationError("Listing is not an available local draft.")
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                connection=conn,
            )
            if cached:
                old = conn.execute(
                    "SELECT * FROM supervideodownloader_federated_grants_f37 WHERE tenant_id=? AND listing_id=? AND grant_id=?",
                    (tenant_id, listing_id, cached[1]["grant_id"]),
                ).fetchone()
                if old is None or self._grant(old)["status"] != "pending_review":
                    raise DomainValidationError("Proposal no longer available.")
                return self._grant(old)
            count = conn.execute(
                "SELECT count(*) FROM supervideodownloader_federated_grants_f37 WHERE tenant_id=? AND listing_id=?",
                (tenant_id, listing_id),
            ).fetchone()[0]
            if count >= 100:
                raise DomainValidationError("Proposal history limit reached.")
            ident = "grt_" + secrets.token_hex(10)
            signature = hmac_sha256_hex(
                self.db.signing_secret,
                canonical_json(
                    {
                        "kind": "local_review_receipt",
                        "tenant": tenant_id,
                        "id": ident,
                        "proposal": fp,
                    }
                ),
            )
            conn.execute(
                "INSERT INTO supervideodownloader_federated_grants_f37 (grant_id,listing_id,tenant_id,actor_id,grantee_org,scope,grant_signature_hmac,status,expires_at,created_at) VALUES (?,?,?,?,?,?,?,'pending_review',?,?)",
                (
                    ident,
                    listing_id,
                    tenant_id,
                    actor_id,
                    grantee_org,
                    scope,
                    signature,
                    normalized,
                    utc_now_iso(),
                ),
            )
            self._record(conn, tenant_id, actor_id, ident, "grant.proposed")
            doc = self._grant(
                conn.execute(
                    "SELECT * FROM supervideodownloader_federated_grants_f37 WHERE grant_id=?",
                    (ident,),
                ).fetchone()
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return doc

    def delete_listing(self, *, tenant_id, actor_id, listing_id, expected_version):
        """Retire metadata and revoke all proposals without removing the review history."""
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, listing_id, actor_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Listing version mismatch.", current_version=row["version"]
                )
            if row["status"] == "retired":
                raise DomainValidationError("Already retired.")
            conn.execute(
                "UPDATE supervideodownloader_federated_listings_f37 SET status='retired',version=version+1,updated_at=? WHERE tenant_id=? AND listing_id=?",
                (utc_now_iso(), tenant_id, listing_id),
            )
            conn.execute(
                "UPDATE supervideodownloader_federated_grants_f37 SET status='revoked' WHERE tenant_id=? AND listing_id=?",
                (tenant_id, listing_id),
            )
            self._record(conn, tenant_id, actor_id, listing_id, "listing.retired")
            return {
                "deleted": False,
                "retired": True,
                "listing_id": listing_id,
                "version": expected_version + 1,
            }
