"""R13-F20: Stripe/Usage Metering & Self-Serve Billing (Batch 12, Tracker #1).

Implements windowed usage aggregation, plan tier entitlements (free/pro/team/enterprise),
deterministic overage calculation, HMAC-SHA256 signed invoice receipts (hmac.compare_digest),
optimistic locking, cascading deletes, per-tenant circuit breakers & rate limiters,
immutable usage ledgers, and CloudEvents 1.0 outbox.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from contextlib import closing
from datetime import date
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


UNITS_PER_GB = 10_000
MAX_GB = 10**9
MAX_RATE_CENTS = 10**6


def _integer_bound(value, field, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise DomainValidationError(
            f"{field} must be an integer within the supported bounds."
        )
    return value


def _usage_units(value):
    if type(value) not in (int, float):
        raise DomainValidationError("delta_gb must be a finite number.")
    try:
        exact = Decimal(str(value))
        if not exact.is_finite() or not 0 <= exact <= MAX_GB:
            raise DomainValidationError("delta_gb outside supported bounds.")
        units = exact * UNITS_PER_GB
        if units != units.to_integral_value():
            raise DomainValidationError(
                "delta_gb requires at most four decimal places."
            )
        return int(units)
    except InvalidOperation as error:
        raise DomainValidationError("Invalid usage amount.") from error


def _draft_material(invoice):
    return canonical_json(
        {
            k: invoice[k]
            for k in (
                "id",
                "tenant_id",
                "entitlement_id",
                "period_label",
                "consumed_gb",
                "overage_gb",
                "total_cents",
                "invoice_status",
                "billing_authoritative",
                "created_at",
            )
        }
    )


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
        _integer_bound(monthly_quota_gb, "monthly_quota_gb", 1, MAX_GB)
        _integer_bound(
            overage_rate_cents_per_gb, "overage_rate_cents_per_gb", 0, MAX_RATE_CENTS
        )
        if not isinstance(billing_email, str) or "@" not in billing_email.strip():
            raise DomainValidationError("billing_email must be a valid email address")

        req_payload = {
            "plan_tier": plan_tier,
            "monthly_quota_gb": int(monthly_quota_gb),
            "overage_rate_cents_per_gb": int(overage_rate_cents_per_gb),
            "billing_email": billing_email.strip().lower(),
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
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
            row = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (ent_id, tenant_id),
            ).fetchone()

            result = self._row_to_entitlement(row)
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f20:create_entitlement",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F20",
                operation="create_entitlement",
                units=1.0,
                cost_micro_usd=50,
                metadata={"entitlement_id": ent_id, "plan_tier": plan_tier},
            )
            self._shared.emit_cloudevent(
                connection=conn,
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
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_entitlement(r) for r in rows]

    def get_entitlement(self, tenant_id: str, entitlement_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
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
        with closing(self._db.connect()) as conn, conn:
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
                else _integer_bound(monthly_quota_gb, "monthly_quota_gb", 1, MAX_GB)
            )
            new_rate = (
                int(row["overage_rate_cents_per_gb"])
                if overage_rate_cents_per_gb is None
                else _integer_bound(
                    overage_rate_cents_per_gb,
                    "overage_rate_cents_per_gb",
                    0,
                    MAX_RATE_CENTS,
                )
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
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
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
            if conn.execute(
                "SELECT 1 FROM svd_b12_f20_usage_invoices WHERE tenant_id=? AND entitlement_id=? LIMIT 1",
                (tenant_id, entitlement_id),
            ).fetchone():
                raise DomainValidationError(
                    "Billing receipts require a separate retention workflow."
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
        """Record a caller-declared usage delta and a non-billable incremental draft."""
        self._guard(tenant_id)
        if (
            not isinstance(period_label, str)
            or not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", period_label)
            or period_label.startswith("0000")
        ):
            raise DomainValidationError("Use a YYYY-MM UTC billing period.")
        delta_units = _usage_units(delta_gb)
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise DomainValidationError("Metering requires a stable idempotency key.")
        req_payload = {
            "entitlement_id": entitlement_id,
            "period_label": period_label,
            "delta_units": delta_units,
            "actor_id": actor_id,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            ent = conn.execute(
                "SELECT * FROM supervideodownloader_billing_entitlements_f20 WHERE tenant_id=? AND id=?",
                (tenant_id, entitlement_id),
            ).fetchone()
            if ent is None:
                raise ResourceNotFoundError("Entitlement not found.")
            if conn.execute(
                """SELECT 1 FROM svd_b12_f20_usage_invoices WHERE tenant_id=? AND entitlement_id=?
                   AND invoice_status!='draft' LIMIT 1""",
                (tenant_id, entitlement_id),
            ).fetchone():
                raise DomainValidationError(
                    "Legacy billing records require reconciliation before new drafts."
                )
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f20:meter_draft_v2",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response
            if ent["status"] != "active":
                raise DomainValidationError(
                    "Cannot meter usage on non-active entitlement."
                )
            window = conn.execute(
                """SELECT * FROM svd_b12_f20_billing_periods
                   WHERE entitlement_id=? AND tenant_id=? AND period_label=?""",
                (entitlement_id, tenant_id, period_label),
            ).fetchone()
            if window is None:
                if (
                    ent["used_gb"]
                    and not conn.execute(
                        "SELECT 1 FROM svd_b12_f20_billing_periods WHERE tenant_id=? AND entitlement_id=? LIMIT 1",
                        (tenant_id, entitlement_id),
                    ).fetchone()
                ):
                    raise DomainValidationError(
                        "Legacy usage requires reconciliation before new drafts."
                    )
                quota = _integer_bound(ent["monthly_quota_gb"], "quota", 1, MAX_GB)
                rate = _integer_bound(
                    ent["overage_rate_cents_per_gb"], "rate", 0, MAX_RATE_CENTS
                )
                base = TIER_BASE_CENTS[ent["plan_tier"]]
                previous_units = previous_quote = 0
            else:
                quota, rate, base = (
                    window["quota_gb"],
                    window["rate_cents_per_gb"],
                    window["base_cents"],
                )
                previous_units, previous_quote = (
                    window["consumed_units"],
                    window["quoted_total_cents"],
                )
            consumed = previous_units + delta_units
            if consumed > MAX_GB * UNITS_PER_GB:
                raise DomainValidationError(
                    "Billing period exceeds supported usage bounds."
                )
            overage = max(0, consumed - quota * UNITS_PER_GB)
            quote = base + (overage * rate + UNITS_PER_GB - 1) // UNITS_PER_GB
            incremental = quote - previous_quote
            if incremental < 0:
                raise DomainValidationError(
                    "Billing period is inconsistent; reconciliation required."
                )
            if window is None:
                conn.execute(
                    """INSERT INTO svd_b12_f20_billing_periods
                       (entitlement_id,tenant_id,period_label,consumed_units,quota_gb,rate_cents_per_gb,base_cents,quoted_total_cents)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (
                        entitlement_id,
                        tenant_id,
                        period_label,
                        consumed,
                        quota,
                        rate,
                        base,
                        quote,
                    ),
                )
            else:
                conn.execute(
                    """UPDATE svd_b12_f20_billing_periods SET consumed_units=?,quoted_total_cents=?
                       WHERE entitlement_id=? AND tenant_id=? AND period_label=?""",
                    (consumed, quote, entitlement_id, tenant_id, period_label),
                )
            lifetime = conn.execute(
                "SELECT sum(consumed_units) FROM svd_b12_f20_billing_periods WHERE tenant_id=? AND entitlement_id=?",
                (tenant_id, entitlement_id),
            ).fetchone()[0]
            now = utc_now_iso()
            result = {
                "id": f"inv_{secrets.token_hex(12)}",
                "entitlement_id": entitlement_id,
                "tenant_id": tenant_id,
                "period_label": period_label,
                "consumed_gb": consumed / UNITS_PER_GB,
                "overage_gb": overage / UNITS_PER_GB,
                "total_cents": incremental,
                "invoice_status": "draft",
                "billing_authoritative": False,
                "created_at": now,
            }
            result["receipt_hmac"] = hmac_sha256_hex(
                self._signing_secret, _draft_material(result)
            )
            conn.execute(
                """UPDATE supervideodownloader_billing_entitlements_f20 SET used_gb=?,updated_at=?
                   WHERE id=? AND tenant_id=?""",
                (lifetime / UNITS_PER_GB, now, entitlement_id, tenant_id),
            )
            conn.execute(
                """INSERT INTO svd_b12_f20_usage_invoices
                   (id,entitlement_id,tenant_id,period_label,consumed_gb,overage_gb,total_cents,invoice_status,receipt_hmac,created_at)
                   VALUES (?,?,?,?,?,?,?,'draft',?,?)""",
                (
                    result["id"],
                    entitlement_id,
                    tenant_id,
                    period_label,
                    result["consumed_gb"],
                    result["overage_gb"],
                    incremental,
                    result["receipt_hmac"],
                    now,
                ),
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f20:meter_draft_v2",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F20",
                operation="meter_draft",
                units=delta_units / UNITS_PER_GB,
                cost_micro_usd=0,
                metadata={
                    "invoice_id": result["id"],
                    "period_label": period_label,
                    "billing_authoritative": False,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F20_EVENT_TYPE,
                source=F20_SOURCE,
                subject=result["id"],
                data={
                    "action": "invoice_draft_recorded",
                    "entitlement_id": entitlement_id,
                    "incremental_quote_cents": incremental,
                    "billing_authoritative": False,
                },
            )
            return result

    @staticmethod
    def _period_bounds(period_label: str) -> tuple[str, str]:
        if not isinstance(period_label, str) or not re.fullmatch(
            r"[0-9]{4}-(0[1-9]|1[0-2])", period_label
        ):
            raise DomainValidationError("Use YYYY-MM UTC period.")
        try:
            start = date.fromisoformat(period_label + "-01")
            end = date(
                start.year + (start.month == 12),
                1 if start.month == 12 else start.month + 1,
                1,
            )
        except ValueError as error:
            raise DomainValidationError("Invalid billing period.") from error
        return start.isoformat(), end.isoformat()

    def preview_transfer_bytes(self, tenant_id: str, period_label: str):
        """Read separate F02 checkpoints and F01 verified held sizes, not charges."""
        self._guard(tenant_id)
        start, end = self._period_bounds(period_label)
        totals = {}
        with closing(self._db.connect()) as conn:
            conn.execute("BEGIN")
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='svd_b9_usage_ledger'"
            ).fetchone():
                raise DomainValidationError("Transfer usage source is unavailable.")
            for feature, operation, max_bytes in (
                ("R13-F02", "checkpoint_chunk", 8 * 1024**2),
                ("R13-F01", "verified_held_artifact", 256 * 1024**2),
            ):
                total = entries = 0
                for row in conn.execute(
                    """SELECT units FROM svd_b9_usage_ledger WHERE tenant_id=?
                       AND feature_id=? AND operation=? AND unit_kind='bytes'
                       AND created_at>=? AND created_at<?""",
                    (tenant_id, feature, operation, start, end),
                ):
                    value = row["units"]
                    if (
                        not isinstance(value, (int, float))
                        or not math.isfinite(value)
                        or not 1 <= value <= max_bytes
                        or int(value) != value
                    ):
                        raise DomainValidationError(
                            "Invalid transfer usage source record."
                        )
                    total += int(value)
                    entries += 1
                totals[feature] = total, entries
        return {
            "period_label": period_label,
            "source_feature": "R13-F02",
            "checkpoint_bytes": totals["R13-F02"][0],
            "entries": totals["R13-F02"][1],
            "held_artifacts": {
                "source_feature": "R13-F01",
                "verified_bytes": totals["R13-F01"][0],
                "entries": totals["R13-F01"][1],
            },
            "billing_authoritative": False,
            "invoice_created": False,
        }

    def period_summary(self, tenant_id: str, entitlement_id: str, period_label: str):
        """Read the advisory period total; no new usage or charge is created."""
        self._guard(tenant_id)
        self._period_bounds(period_label)
        with closing(self._db.connect()) as conn:
            row = conn.execute(
                """SELECT * FROM svd_b12_f20_billing_periods
                   WHERE tenant_id=? AND entitlement_id=? AND period_label=?""",
                (tenant_id, entitlement_id, period_label),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError("Billing period not found.")
            return {
                "period_label": period_label,
                "consumed_gb": row["consumed_units"] / UNITS_PER_GB,
                "quoted_total_cents": row["quoted_total_cents"],
                "quota_gb": row["quota_gb"],
                "rate_cents_per_gb": row["rate_cents_per_gb"],
                "billing_authoritative": False,
            }

    def verify_invoice_receipt(self, invoice: dict[str, Any]) -> bool:
        """Verify a local non-billable draft; legacy receipts need reconciliation."""
        try:
            return (
                invoice.get("invoice_status") == "draft"
                and invoice.get("billing_authoritative", False) is False
                and verify_hmac_sha256(
                    self._signing_secret,
                    _draft_material(invoice),
                    invoice["receipt_hmac"],
                )
            )
        except (KeyError, TypeError, ValueError):
            return False

    def list_invoices(
        self, tenant_id: str, entitlement_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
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
                "billing_authoritative": False,
                "receipt_hmac": r["receipt_hmac"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._breaker.record_failure(tenant_id)
