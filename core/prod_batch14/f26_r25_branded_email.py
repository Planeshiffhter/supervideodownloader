"""R13-F26: R25 Branded Email Edge & Inbound Reply Pipe (Signed DKIM/MTA-STS + Verified Inbound Replies)."""

from __future__ import annotations

import hmac
import re
import secrets
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F26"
CLOUDEVENT_TYPE = "com.aether.r13.r25_branded_email_edge_inbound_reply_pipe.v1"
DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]+\.[a-z]{2,}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class BrandedEmailEdgeService:
    """Live SQLite service for R13-F26 branded DKIM/MTA-STS email edge and verified inbound replies."""

    def __init__(self, db: Batch14SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_domain(row: Any) -> dict[str, Any]:
        return {
            "domain_id": row["domain_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "domain_name": row["domain_name"],
            "dkim_selector": row["dkim_selector"],
            "mta_sts_mode": row["mta_sts_mode"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_delivery(row: Any) -> dict[str, Any]:
        return {
            "delivery_id": row["delivery_id"],
            "domain_id": row["domain_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "direction": row["direction"],
            "from_addr": row["from_addr"],
            "to_addr": row["to_addr"],
            "subject": row["subject"],
            "body_sha256": row["body_sha256"],
            "dkim_signature_hmac": row["dkim_signature_hmac"],
            "thread_id": row["thread_id"],
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def list_domains(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_domain(r) for r in rows]

    def get_domain(self, tenant_id: str, domain_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (tenant_id, domain_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Email domain '{domain_id}' not found for tenant '{tenant_id}'."
                )
            deliveries = conn.execute(
                """
                SELECT * FROM supervideodownloader_comms_delivery_log_f26
                WHERE tenant_id = ? AND domain_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, domain_id),
            ).fetchall()
        doc = self._row_to_domain(row)
        doc["deliveries"] = [self._row_to_delivery(d) for d in deliveries]
        return doc

    def create_domain(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        domain_name: str,
        dkim_selector: str = "svd2026",
        mta_sts_mode: str = "enforce",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        dom = domain_name.strip().lower()
        if not DOMAIN_RE.match(dom):
            raise DomainValidationError("domain_name must be a valid DNS domain.")
        if mta_sts_mode not in {"enforce", "testing", "none"}:
            raise DomainValidationError(
                "mta_sts_mode must be 'enforce', 'testing', or 'none'."
            )
        selector = dkim_selector.strip()
        if not selector:
            raise DomainValidationError("dkim_selector must be non-empty.")

        payload_fp = {
            "domain_name": dom,
            "dkim_selector": selector,
            "mta_sts_mode": mta_sts_mode,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        domain_id = f"dom_{secrets.token_hex(10)}"
        webhook_secret = f"whsec_{secrets.token_hex(16)}"
        secret_hash = sha256_hex(webhook_secret.encode("utf-8"))
        now = utc_now_iso()

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_email_domains_f26 (
                        domain_id, tenant_id, actor_id, domain_name, dkim_selector,
                        mta_sts_mode, reply_webhook_secret_sha256, status, version,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'verified', 1, ?, ?)
                    """,
                    (
                        domain_id,
                        tenant_id,
                        actor_id,
                        dom,
                        selector,
                        mta_sts_mode,
                        secret_hash,
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"Domain '{dom}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_DOMAIN",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_domain",
            resource_id=domain_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=domain_id,
            data={"action": "domain.created", "domain_name": dom},
        )
        doc = self.get_domain(tenant_id, domain_id)
        doc["reply_webhook_secret"] = webhook_secret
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

    def dispatch_outbound(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        domain_id: str,
        from_addr: str,
        to_addr: str,
        subject: str,
        body_text: str,
        thread_id: str | None = None,
        expected_version: int,
    ) -> dict[str, Any]:
        """Sign outbound email with HMAC-SHA256 DKIM envelope and log delivery."""
        self.db.enforce_guards(tenant_id)
        if not EMAIL_RE.match(from_addr.strip()) or not EMAIL_RE.match(to_addr.strip()):
            raise DomainValidationError("from_addr and to_addr must be valid emails.")
        if not subject.strip():
            raise DomainValidationError("subject must be non-empty.")

        now = utc_now_iso()
        body_hash = sha256_hex(body_text.encode("utf-8"))
        tid = (thread_id or f"thr_{secrets.token_hex(8)}").strip()

        with self.db.connect() as conn:
            dom = conn.execute(
                """
                SELECT * FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (tenant_id, domain_id),
            ).fetchone()
            if dom is None:
                raise ResourceNotFoundError(
                    f"Email domain '{domain_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(dom["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Domain version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            dkim_sig = hmac_sha256_hex(
                self.db.signing_secret,
                f"v=1;a=hmac-sha256;d={dom['domain_name']};s={dom['dkim_selector']};bh={body_hash};from={from_addr.strip()};to={to_addr.strip()}",
            )
            delivery_id = f"dlv_{secrets.token_hex(10)}"
            conn.execute(
                """
                INSERT INTO supervideodownloader_comms_delivery_log_f26 (
                    delivery_id, domain_id, tenant_id, actor_id, direction,
                    from_addr, to_addr, subject, body_sha256,
                    dkim_signature_hmac, thread_id, status, created_at
                ) VALUES (?, ?, ?, ?, 'outbound', ?, ?, ?, ?, ?, ?, 'enqueued', ?)
                """,
                (
                    delivery_id,
                    domain_id,
                    tenant_id,
                    actor_id,
                    from_addr.strip(),
                    to_addr.strip(),
                    subject.strip(),
                    body_hash,
                    dkim_sig,
                    tid,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE supervideodownloader_email_domains_f26
                SET version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (now, tenant_id, domain_id),
            )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="dispatch_outbound",
            resource_id=delivery_id,
            units=1.0,
        )
        return {
            "delivery_id": delivery_id,
            "domain_id": domain_id,
            "direction": "outbound",
            "thread_id": tid,
            "body_sha256": body_hash,
            "dkim_signature_hmac": dkim_sig,
            "status": "enqueued",
            "version": cur_ver + 1,
        }

    def ingest_inbound_reply(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        domain_id: str,
        from_addr: str,
        to_addr: str,
        subject: str,
        body_text: str,
        thread_id: str,
        webhook_secret: str,
        signature_hmac: str,
    ) -> dict[str, Any]:
        """Verify inbound reply webhook secret hash and HMAC-SHA256 payload signature."""
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            dom = conn.execute(
                """
                SELECT * FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (tenant_id, domain_id),
            ).fetchone()
            if dom is None:
                raise ResourceNotFoundError(
                    f"Email domain '{domain_id}' not found for tenant '{tenant_id}'."
                )
            presented_hash = sha256_hex(webhook_secret.encode("utf-8"))
            if not hmac.compare_digest(
                presented_hash, dom["reply_webhook_secret_sha256"]
            ):
                raise DomainValidationError(
                    "Invalid inbound reply webhook secret.",
                    code="INVALID_WEBHOOK_SIGNATURE",
                )
            body_hash = sha256_hex(body_text.encode("utf-8"))
            expected_sig = hmac_sha256_hex(
                webhook_secret, f"{thread_id}|{from_addr.strip()}|{body_hash}"
            )
            if not hmac.compare_digest(expected_sig, signature_hmac):
                raise DomainValidationError(
                    "Invalid inbound reply HMAC-SHA256 signature.",
                    code="INVALID_WEBHOOK_SIGNATURE",
                )
            delivery_id = f"inb_{secrets.token_hex(10)}"
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO supervideodownloader_comms_delivery_log_f26 (
                    delivery_id, domain_id, tenant_id, actor_id, direction,
                    from_addr, to_addr, subject, body_sha256,
                    dkim_signature_hmac, thread_id, status, created_at
                ) VALUES (?, ?, ?, ?, 'inbound', ?, ?, ?, ?, ?, ?, 'routed', ?)
                """,
                (
                    delivery_id,
                    domain_id,
                    tenant_id,
                    actor_id,
                    from_addr.strip(),
                    to_addr.strip(),
                    subject.strip(),
                    body_hash,
                    signature_hmac,
                    thread_id.strip(),
                    now,
                ),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="ingest_inbound_reply",
            resource_id=delivery_id,
            units=1.0,
        )
        return {
            "delivery_id": delivery_id,
            "direction": "inbound",
            "thread_id": thread_id.strip(),
            "status": "routed",
        }

    def delete_domain(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        domain_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (tenant_id, domain_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Email domain '{domain_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Domain version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_email_domains_f26
                WHERE tenant_id = ? AND domain_id = ?
                """,
                (tenant_id, domain_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_domain",
            resource_id=domain_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=domain_id,
            data={"action": "domain.deleted", "domain_id": domain_id},
        )
        return {"deleted": True, "domain_id": domain_id, "cloudevent": event}
