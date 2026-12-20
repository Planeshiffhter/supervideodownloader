"""R13-F72: Per-Project Cost Chargeback Billing.

Provides R07 usage-tag chargeback accounting with automatic `default-pool`
fallback when project tags are missing, R38 budget-overrun alerting, and
Stripe-compatible metered invoices sealed with HMAC-SHA256 for tax/audit.
"""

from __future__ import annotations

import secrets
from typing import Any

from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    utc_now_iso,
)


class CostChargebackService:
    """Live SQLite-backed Per-Project Cost Chargeback Billing service (R13-F72)."""

    def __init__(self, db: Batch7SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "account_id": row["account_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "stripe_customer_ref": row["stripe_customer_ref"],
            "rate_per_gb_usd": float(row["rate_per_gb_usd"]),
            "tax_rate_pct": float(row["tax_rate_pct"]),
            "monthly_budget_usd": float(row["monthly_budget_usd"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_account(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        stripe_customer_ref: str,
        rate_per_gb_usd: float = 0.04,
        tax_rate_pct: float = 8.0,
        monthly_budget_usd: float = 500.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        cust_ref = stripe_customer_ref.strip()
        if not cleaned_name:
            raise DomainValidationError("Account name must not be empty.")
        if not cust_ref.startswith("cus_"):
            raise DomainValidationError("stripe_customer_ref must start with 'cus_'.")
        if rate_per_gb_usd <= 0 or tax_rate_pct < 0 or tax_rate_pct > 50:
            raise DomainValidationError(
                "rate_per_gb_usd must be > 0 and tax_rate_pct in [0, 50]."
            )
        if monthly_budget_usd <= 0:
            raise DomainValidationError("monthly_budget_usd must be > 0.")

        req_payload = {
            "name": cleaned_name,
            "stripe_customer_ref": cust_ref,
            "rate_per_gb_usd": rate_per_gb_usd,
            "tax_rate_pct": tax_rate_pct,
            "monthly_budget_usd": monthly_budget_usd,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f72.create_account",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        account_id = f"cb_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_chargeback_accounts
                (account_id, tenant_id, owner_actor_id, name, stripe_customer_ref,
                 rate_per_gb_usd, tax_rate_pct, monthly_budget_usd, status, version,
                 created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    account_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    cust_ref,
                    float(rate_per_gb_usd),
                    float(tax_rate_pct),
                    float(monthly_budget_usd),
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_chargeback_accounts WHERE account_id = ?",
                (account_id,),
            ).fetchone()

        result = self._row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F72",
            resource_id=account_id,
            operation="create_account",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f72.chargeback_account.created",
            source="/supervideodownloader/r13-f72",
            subject=account_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"account_id": account_id, "stripe_customer_ref": cust_ref},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f72.create_account",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_accounts(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_chargeback_accounts
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_account(self, *, tenant_id: str, account_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b7_chargeback_accounts
                WHERE tenant_id = ? AND account_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, account_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Chargeback account '{account_id}' not found.")
        return self._row_to_dict(row)

    def update_account(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        account_id: str,
        expected_version: int,
        name: str | None = None,
        monthly_budget_usd: float | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_account(tenant_id=tenant_id, account_id=account_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on chargeback account '{account_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Account name must not be empty.")
        new_budget = (
            float(monthly_budget_usd)
            if monthly_budget_usd is not None
            else current["monthly_budget_usd"]
        )
        if new_budget <= 0:
            raise DomainValidationError("monthly_budget_usd must be > 0.")
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")
        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b7_chargeback_accounts
                SET name = ?, monthly_budget_usd = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND account_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_budget,
                    new_status,
                    now,
                    tenant_id,
                    account_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on chargeback account '{account_id}'.",
                    current_version=current["version"],
                )
        return self.get_account(tenant_id=tenant_id, account_id=account_id)

    def delete_account(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        account_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_account(tenant_id=tenant_id, account_id=account_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting chargeback account '{account_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b7_chargeback_events WHERE tenant_id = ? AND account_id = ?",
                (tenant_id, account_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b7_chargeback_accounts
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND account_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, account_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on chargeback account '{account_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f72.chargeback_account.deleted",
            source="/supervideodownloader/r13-f72",
            subject=account_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"account_id": account_id},
        )
        return {"deleted": True, "account_id": account_id}

    def record_project_usage(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        account_id: str,
        transfer_gb: float,
        project_tag: str | None = None,
    ) -> dict[str, Any]:
        """Record R07 project-tagged transfer GB with default-pool fallback & budget alert."""
        self._db.rate_limiter.consume(tenant_id)
        if transfer_gb <= 0:
            raise DomainValidationError("transfer_gb must be > 0.")
        acct = self.get_account(tenant_id=tenant_id, account_id=account_id)
        resolved_tag = (
            project_tag.strip()
            if isinstance(project_tag, str) and project_tag.strip()
            else "default-pool"
        )
        subtotal = round(transfer_gb * acct["rate_per_gb_usd"], 4)
        tax = round(subtotal * (acct["tax_rate_pct"] / 100.0), 4)
        total = round(subtotal + tax, 4)

        event_id = f"cbe_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_chargeback_events
                (event_id, account_id, tenant_id, project_tag, transfer_gb,
                 subtotal_usd, tax_usd, total_usd, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    account_id,
                    tenant_id,
                    resolved_tag,
                    float(transfer_gb),
                    subtotal,
                    tax,
                    total,
                    now,
                ),
            )
            cum_total = float(
                conn.execute(
                    "SELECT COALESCE(SUM(total_usd), 0.0) FROM svd_b7_chargeback_events WHERE account_id = ?",
                    (account_id,),
                ).fetchone()[0]
            )

        budget_overrun = cum_total > acct["monthly_budget_usd"]
        if budget_overrun:
            self._db.emit_cloudevent(
                event_type="svd.r13_f72.budget_overrun.alert",
                source="/supervideodownloader/r13-f72",
                subject=account_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "account_id": account_id,
                    "project_tag": resolved_tag,
                    "cumulative_usd": round(cum_total, 4),
                    "monthly_budget_usd": acct["monthly_budget_usd"],
                },
            )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F72",
            resource_id=account_id,
            operation="record_project_usage",
            units=float(transfer_gb),
            unit_kind="gb",
            cost_usd=total,
            metadata={"project_tag": resolved_tag},
        )
        return {
            "event_id": event_id,
            "account_id": account_id,
            "project_tag": resolved_tag,
            "transfer_gb": float(transfer_gb),
            "subtotal_usd": subtotal,
            "tax_usd": tax,
            "total_usd": total,
            "cumulative_usd": round(cum_total, 4),
            "budget_overrun_alert": budget_overrun,
            "created_at": now,
        }

    def generate_invoice(
        self, *, tenant_id: str, actor_id: str, account_id: str
    ) -> dict[str, Any]:
        """Generate HMAC-sealed Stripe-compatible metered invoice grouped by project_tag."""
        self._db.rate_limiter.consume(tenant_id)
        acct = self.get_account(tenant_id=tenant_id, account_id=account_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT project_tag,
                       SUM(transfer_gb) AS total_gb,
                       SUM(subtotal_usd) AS subtotal_usd,
                       SUM(tax_usd) AS tax_usd,
                       SUM(total_usd) AS total_usd,
                       COUNT(*) AS event_count
                FROM svd_b7_chargeback_events
                WHERE tenant_id = ? AND account_id = ?
                GROUP BY project_tag
                ORDER BY project_tag ASC
                """,
                (tenant_id, account_id),
            ).fetchall()

        line_items = [
            {
                "project_tag": r["project_tag"],
                "total_gb": round(float(r["total_gb"]), 4),
                "subtotal_usd": round(float(r["subtotal_usd"]), 4),
                "tax_usd": round(float(r["tax_usd"]), 4),
                "total_usd": round(float(r["total_usd"]), 4),
                "event_count": int(r["event_count"]),
            }
            for r in rows
        ]
        grand_subtotal = round(sum(i["subtotal_usd"] for i in line_items), 4)
        grand_tax = round(sum(i["tax_usd"] for i in line_items), 4)
        grand_total = round(sum(i["total_usd"] for i in line_items), 4)
        issued_at = utc_now_iso()
        invoice_body = {
            "account_id": account_id,
            "stripe_customer_ref": acct["stripe_customer_ref"],
            "currency": "usd",
            "line_items": line_items,
            "subtotal_usd": grand_subtotal,
            "tax_usd": grand_tax,
            "total_usd": grand_total,
            "issued_at": issued_at,
        }
        invoice_hmac = hmac_sha256_hex(
            self._db.signing_secret, canonical_json(invoice_body)
        )
        return {**invoice_body, "invoice_hmac": invoice_hmac}
