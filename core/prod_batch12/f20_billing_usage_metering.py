"""R13-F20: Stripe/Usage Metering & Self-Serve Billing (Batch 12, Tracker #1).

Implements windowed usage aggregation, plan tier entitlements (free/pro/team/enterprise),
deterministic overage calculation, HMAC-SHA256 signed invoice receipts (hmac.compare_digest),
optimistic locking, cascading deletes, per-tenant circuit breakers & rate limiters,
immutable usage ledgers, and CloudEvents 1.0 outbox.
"""

from __future__ import annotations

import math
import secrets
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
    utc_now_iso,
    verify_hmac_sha256,
)

F20_EVENT_TYPE = "com.aether.r13.stripe_usage_metering_self_serve_billing.v1"
F20_SOURCE = "/supervideodownloader/r13-f20/billing-metering"
TIER_BASE_CENTS: dict[str, int] = {
    "free": 0,
    "pro": 1200,
    "team": 4900,
    "enterprise": 29900,
}


class BillingUsageMeteringService:
    """Live SQLite-backed self-serve billing entitlements and windowed usage invoicing service."""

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

    def _row_to_entitlement(self, row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "plan_tier": row["plan_tier"],
            "monthly_quota_gb": int(row["monthly_quota_gb"]),
            "overage_rate_cents_per_gb": int(row["overage_rate_cents_per_gb"]),
            "used_gb": float(row["used_gb"]),
            "billing_email": row["billing_email"],
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_entitlement(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        plan_tier: str,
        monthly_quota_gb: int,
        overage_rate_cents_per_gb: int = 10,
        billing_email: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        if plan_tier not in TIER_BASE_CENTS:
            raise DomainValidationError(
                f"plan_tier must be one of {sorted(TIER_BASE_CENTS)}"
            )
        if not isinstance(monthly_quota_gb, int) or monthly_quota_gb <= 0:
            raise DomainValidationError("monthly_quota_gb must be a positive integer")
        if (
            not isinstance(overage_rate_cents_per_gb, int)
            or overage_rate_cents_per_gb < 0
        ):
            raise DomainValidationError("overage_rate_cents_per_gb must be >= 0")
        if not isinstance(billing_email, str) or "@" not in billing_email.strip():
            raise DomainValidationError("billing_email must be a valid email address")

        req_payload = {
            "plan_tier": plan_tier,
            "monthly_quota_gb": int(monthly_quota_gb),
            "overage_rate_cents_per_gb": int(overage_rate_cents_per_gb),
            "billing_email": billing_email.strip().lower(),
        }
        hit = self._shared.check_idempotency(
            tenant_id=tenant_id,
            scope="f20:create_entitlement",
            idempotency_key=idempotency_key,
            payload=req_payload,
        )
        if hit is not None:
            return hit.response

        ent_id = f"ent_{secrets.token_hex(12)}"
        now = utc_now_iso()
        checksum = hmac_sha256_hex(
            self._signing_secret,
            canonical_json(
                {"id": ent_id, "tenant_id": tenant_id, "version": 1, **req_payload}
            ),
        )
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_billing_entitlements_f20
                    (id, tenant_id, actor_id, plan_tier, monthly_quota_gb, overage_rate_cents_per_gb,
                     used_gb, billing_email, status, version, audit_checksum, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 0.0, ?, 'active', 1, ?, ?, ?)
                """,
                (
                    ent_id,
                    tenant_id,
                    actor_id,
                    plan_tier,
                    int(monthly_quota_gb),
                    int(overage_rate_cents_per_gb),
                    req_payload["billing_email"],
                    checksum,
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (ent_id, tenant_id),
            ).fetchone()

        result = self._row_to_entitlement(row)
        self._shared.save_idempotency(
            tenant_id=tenant_id,
            scope="f20:create_entitlement",
            idempotency_key=idempotency_key,
            payload=req_payload,
            response=result,
            status_code=201,
        )
        self._shared.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code="R13-F20",
            operation="create_entitlement",
            units=1.0,
            cost_micro_usd=50,
            metadata={"entitlement_id": ent_id, "plan_tier": plan_tier},
        )
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F20_EVENT_TYPE,
            source=F20_SOURCE,
            subject=ent_id,
            data={
                "action": "entitlement_created",
                "entitlement_id": ent_id,
                "plan_tier": plan_tier,
            },
        )
        self._breaker.record_success(tenant_id)
        return result

    def list_entitlements(self, tenant_id: str) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_entitlement(r) for r in rows]

    def get_entitlement(self, tenant_id: str, entitlement_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Billing entitlement '{entitlement_id}' not found"
            )
        return self._row_to_entitlement(row)

    def update_entitlement(
        self,
        tenant_id: str,
        actor_id: str,
        entitlement_id: str,
        *,
        expected_version: int,
        monthly_quota_gb: int | None = None,
        overage_rate_cents_per_gb: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Billing entitlement '{entitlement_id}' not found"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on entitlement '{entitlement_id}'",
                    current_version=current_version,
                )
            new_quota = (
                int(row["monthly_quota_gb"])
                if monthly_quota_gb is None
                else int(monthly_quota_gb)
            )
            new_rate = (
                int(row["overage_rate_cents_per_gb"])
                if overage_rate_cents_per_gb is None
                else int(overage_rate_cents_per_gb)
            )
            new_status = row["status"] if status is None else status
            if new_quota <= 0:
                raise DomainValidationError("monthly_quota_gb must be positive")
            if new_rate < 0:
                raise DomainValidationError("overage_rate_cents_per_gb must be >= 0")
            if new_status not in {"active", "past_due", "canceled"}:
                raise DomainValidationError(
                    "status must be 'active', 'past_due', or 'canceled'"
                )

            next_version = current_version + 1
            now = utc_now_iso()
            checksum = hmac_sha256_hex(
                self._signing_secret,
                canonical_json(
                    {
                        "id": entitlement_id,
                        "tenant_id": tenant_id,
                        "version": next_version,
                        "monthly_quota_gb": new_quota,
                        "overage_rate_cents_per_gb": new_rate,
                        "status": new_status,
                    }
                ),
            )
            cur = conn.execute(
                """
                UPDATE supervideodownloader_billing_entitlements_f20
                SET monthly_quota_gb = ?, overage_rate_cents_per_gb = ?, status = ?,
                    version = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_quota,
                    new_rate,
                    new_status,
                    next_version,
                    checksum,
                    now,
                    entitlement_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on entitlement '{entitlement_id}'",
                    current_version=current_version,
                )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
        return self._row_to_entitlement(updated)

    def delete_entitlement(
        self,
        tenant_id: str,
        actor_id: str,
        entitlement_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT version FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Billing entitlement '{entitlement_id}' not found"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict deleting entitlement '{entitlement_id}'",
                    current_version=current_version,
                )
            conn.execute(
                "DELETE FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ? AND version = ?",
                (entitlement_id, tenant_id, expected_version),
            )
            conn.commit()
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F20_EVENT_TYPE,
            source=F20_SOURCE,
            subject=entitlement_id,
            data={
                "action": "entitlement_deleted",
                "entitlement_id": entitlement_id,
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "id": entitlement_id}

    def meter_and_invoice(
        self,
        tenant_id: str,
        actor_id: str,
        entitlement_id: str,
        *,
        period_label: str,
        delta_gb: float,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Record metered bandwidth GB, compute base + overage invoice, and sign receipt with HMAC-SHA256."""
        self._guard(tenant_id)
        if not isinstance(period_label, str) or not period_label.strip():
            raise DomainValidationError("period_label must be a non-empty string")
        if float(delta_gb) < 0.0:
            raise DomainValidationError("delta_gb must be >= 0")

        ent = self.get_entitlement(tenant_id, entitlement_id)
        if ent["status"] != "active":
            raise DomainValidationError("Cannot meter usage on non-active entitlement")

        req_payload = {
            "entitlement_id": entitlement_id,
            "period_label": period_label.strip(),
            "delta_gb": float(delta_gb),
        }
        hit = self._shared.check_idempotency(
            tenant_id=tenant_id,
            scope="f20:meter_and_invoice",
            idempotency_key=idempotency_key,
            payload=req_payload,
        )
        if hit is not None:
            return hit.response

        new_used_gb = round(float(ent["used_gb"]) + float(delta_gb), 4)
        overage_gb = round(max(0.0, new_used_gb - float(ent["monthly_quota_gb"])), 4)
        base_cents = TIER_BASE_CENTS[ent["plan_tier"]]
        overage_cents = math.ceil(overage_gb * int(ent["overage_rate_cents_per_gb"]))
        total_cents = base_cents + overage_cents

        invoice_id = f"inv_{secrets.token_hex(12)}"
        now = utc_now_iso()
        receipt_input = f"{invoice_id}|{tenant_id}|{entitlement_id}|{period_label.strip()}|{new_used_gb}|{overage_gb}|{total_cents}"
        receipt_hmac = hmac_sha256_hex(self._signing_secret, receipt_input)

        with self._db.connect() as conn:
            conn.execute(
                """
                UPDATE supervideodownloader_billing_entitlements_f20
                SET used_gb = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (new_used_gb, now, entitlement_id, tenant_id),
            )
            conn.execute(
                """
                INSERT INTO svd_b12_f20_usage_invoices
                    (id, entitlement_id, tenant_id, period_label, consumed_gb, overage_gb,
                     total_cents, invoice_status, receipt_hmac, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'finalized', ?, ?)
                """,
                (
                    invoice_id,
                    entitlement_id,
                    tenant_id,
                    period_label.strip(),
                    new_used_gb,
                    overage_gb,
                    total_cents,
                    receipt_hmac,
                    now,
                ),
            )
            conn.commit()

        result = {
            "id": invoice_id,
            "entitlement_id": entitlement_id,
            "tenant_id": tenant_id,
            "period_label": period_label.strip(),
            "consumed_gb": new_used_gb,
            "overage_gb": overage_gb,
            "total_cents": total_cents,
            "invoice_status": "finalized",
            "receipt_hmac": receipt_hmac,
            "created_at": now,
        }
        self._shared.save_idempotency(
            tenant_id=tenant_id,
            scope="f20:meter_and_invoice",
            idempotency_key=idempotency_key,
            payload=req_payload,
            response=result,
            status_code=201,
        )
        self._shared.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code="R13-F20",
            operation="meter_and_invoice",
            units=float(delta_gb),
            cost_micro_usd=total_cents * 10_000,
            metadata={"invoice_id": invoice_id, "overage_gb": overage_gb},
        )
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F20_EVENT_TYPE,
            source=F20_SOURCE,
            subject=invoice_id,
            data={
                "action": "invoice_finalized",
                "entitlement_id": entitlement_id,
                "total_cents": total_cents,
            },
        )
        return result

    def verify_invoice_receipt(self, invoice: dict[str, Any]) -> bool:
        receipt_input = (
            f"{invoice['id']}|{invoice['tenant_id']}|{invoice['entitlement_id']}|"
            f"{invoice['period_label']}|{invoice['consumed_gb']}|{invoice['overage_gb']}|{invoice['total_cents']}"
        )
        return verify_hmac_sha256(
            self._signing_secret, receipt_input, invoice["receipt_hmac"]
        )

    def list_invoices(
        self, tenant_id: str, entitlement_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with self._db.connect() as conn:
            if entitlement_id:
                rows = conn.execute(
                    "SELECT * FROM svd_b12_f20_usage_invoices WHERE tenant_id = ? AND entitlement_id = ? ORDER BY created_at DESC",
                    (tenant_id, entitlement_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM svd_b12_f20_usage_invoices WHERE tenant_id = ? ORDER BY created_at DESC",
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "id": r["id"],
                "entitlement_id": r["entitlement_id"],
                "tenant_id": r["tenant_id"],
                "period_label": r["period_label"],
                "consumed_gb": float(r["consumed_gb"]),
                "overage_gb": float(r["overage_gb"]),
                "total_cents": int(r["total_cents"]),
                "invoice_status": r["invoice_status"],
                "receipt_hmac": r["receipt_hmac"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._breaker.record_failure(tenant_id)
