"""R13-F26 local comms metadata and held reply receipts.

No DNS verification, DKIM signing, SMTP transport or live provider is
implemented by this service. A local envelope receipt is not sender proof.
"""

from __future__ import annotations

import hmac
import re
import secrets
import sqlite3

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F26"
CLOUDEVENT_TYPE = "com.aether.r13.r25_branded_email_edge_inbound_reply_pipe.v1"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
LOCAL = re.compile(r"[A-Za-z0-9_+.!#$%&'*=/^~-]{1,64}")
OPAQUE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def _domain(value):
    if not isinstance(value, str) or len(value) > 253:
        raise DomainValidationError("Invalid DNS domain.")
    value = value.strip().lower()
    labels = value.split(".")
    if (
        len(labels) < 2
        or not all(LABEL.fullmatch(label) for label in labels)
        or not labels[-1].isalpha()
    ):
        raise DomainValidationError("Invalid DNS domain.")
    return value


def _address(value):
    if (
        not isinstance(value, str)
        or len(value) > 254
        or value.count("@") != 1
        or any(c.isspace() for c in value)
    ):
        raise DomainValidationError("Invalid mailbox address.")
    local, dom = value.split("@")
    if (
        not LOCAL.fullmatch(local)
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise DomainValidationError("Invalid mailbox address.")
    return local + "@" + _domain(dom)


def _id(value):
    if not isinstance(value, str) or not OPAQUE.fullmatch(value):
        raise DomainValidationError("Invalid receipt identifier.")
    return value


def _message(subject, body):
    if (
        not isinstance(subject, str)
        or not subject.strip()
        or len(subject) > 256
        or not subject.isprintable()
    ):
        raise DomainValidationError("Invalid message subject.")
    if not isinstance(body, str):
        raise DomainValidationError("Invalid message body.")
    try:
        data = body.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DomainValidationError("Invalid message body.") from exc
    if len(data) > 65536:
        raise DomainValidationError("Oversized message body.")
    return subject, sha256_hex(data)


class BrandedEmailEdgeService:
    def __init__(self, db: Batch14SqliteDatabase):
        self.db = db

    @staticmethod
    def _row_to_domain(row):
        return {
            "domain_id": row["domain_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "domain_name": row["domain_name"],
            "dkim_selector": row["dkim_selector"],
            "mta_sts_mode": row["mta_sts_mode"],
            "status": "pending_verification",
            "dns_verified": False,
            "dkim_verified": False,
            "mta_sts_verified": False,
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_delivery(row):
        status = (
            row["status"]
            if row["status"] in ("draft_metadata", "held_review")
            else "legacy_unverified"
        )
        return {
            k: row[k]
            for k in (
                "delivery_id",
                "domain_id",
                "tenant_id",
                "actor_id",
                "direction",
                "from_addr",
                "to_addr",
                "subject",
                "body_sha256",
                "thread_id",
                "created_at",
            )
        } | {
            "status": status,
            "sent": False,
            "dkim_verified": False,
            "provider_verified": False,
        }

    @staticmethod
    def _fetch(conn, tenant_id, domain_id):
        row = conn.execute(
            "SELECT * FROM supervideodownloader_email_domains_f26 WHERE tenant_id=? AND domain_id=?",
            (tenant_id, domain_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Email domain not found.")
        return row

    def _event(self, conn, tenant_id, actor_id, resource_id, operation):
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=resource_id,
            connection=conn,
        )
        return self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=resource_id,
            data={
                "action": operation,
                "resource_id": resource_id,
                "provider_verified": False,
            },
            connection=conn,
        )

    def list_domains(self, tenant_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_email_domains_f26 WHERE tenant_id=? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_domain(row) for row in rows]

    def get_domain(self, tenant_id, domain_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            doc = self._row_to_domain(self._fetch(conn, tenant_id, domain_id))
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_comms_delivery_log_f26 WHERE tenant_id=? AND domain_id=? ORDER BY created_at DESC",
                (tenant_id, domain_id),
            ).fetchall()
            doc["deliveries"] = [self._row_to_delivery(row) for row in rows]
            return doc

    def review_overview(self, tenant_id):
        """Metadata counts only, no message content or credentials."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            domains = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_email_domains_f26 WHERE tenant_id=?",
                (tenant_id,),
            ).fetchone()[0]
            counts = conn.execute(
                """SELECT
                COUNT(CASE WHEN direction='outbound' AND status='draft_metadata' THEN 1 END) AS drafts,
                COUNT(CASE WHEN direction='inbound' AND status='held_review' THEN 1 END) AS held_replies,
                COUNT(CASE WHEN status NOT IN ('draft_metadata','held_review') THEN 1 END) AS legacy_unverified
                FROM supervideodownloader_comms_delivery_log_f26 WHERE tenant_id=?""",
                (tenant_id,),
            ).fetchone()
            return {
                "pending_domains": domains,
                **dict(counts),
                "provider_verified": False,
                "external_delivery_enabled": False,
            }

    def create_domain(
        self,
        *,
        tenant_id,
        actor_id,
        domain_name,
        dkim_selector="svd2026",
        mta_sts_mode="enforce",
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        dom = _domain(domain_name)
        if not isinstance(dkim_selector, str) or not LABEL.fullmatch(
            dkim_selector.lower()
        ):
            raise DomainValidationError("Invalid DKIM selector metadata.")
        if not isinstance(mta_sts_mode, str) or mta_sts_mode not in (
            "enforce",
            "testing",
            "none",
        ):
            raise DomainValidationError("Invalid MTA-STS mode.")
        fingerprint = {
            "operation": "domain.create",
            "actor_id": actor_id,
            "domain_name": dom,
            "dkim_selector": dkim_selector,
            "mta_sts_mode": mta_sts_mode,
        }
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fingerprint,
                connection=conn,
            )
            if cached is not None:
                self._fetch(conn, tenant_id, cached[1]["domain_id"])
                return cached[0], {
                    k: v for k, v in cached[1].items() if k != "reply_webhook_secret"
                }
            domain_id = f"dom_{secrets.token_hex(10)}"
            secret = f"whsec_{secrets.token_hex(32)}"
            now = utc_now_iso()
            try:
                conn.execute(
                    """INSERT INTO supervideodownloader_email_domains_f26
                (domain_id,tenant_id,actor_id,domain_name,dkim_selector,mta_sts_mode,reply_webhook_secret_sha256,status,version,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,'pending_verification',1,?,?)""",
                    (
                        domain_id,
                        tenant_id,
                        actor_id,
                        dom,
                        dkim_selector,
                        mta_sts_mode,
                        sha256_hex(secret.encode()),
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Domain already registered in tenant."
                ) from exc
            doc = self._row_to_domain(self._fetch(conn, tenant_id, domain_id))
            doc["deliveries"] = []
            doc["cloudevent"] = self._event(
                conn, tenant_id, actor_id, domain_id, "domain.register_pending"
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fingerprint,
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return 201, doc | {"reply_webhook_secret": secret}

    def dispatch_outbound(
        self,
        *,
        tenant_id,
        actor_id,
        domain_id,
        from_addr,
        to_addr,
        subject,
        body_text,
        thread_id=None,
        expected_version,
    ):
        """Record local draft metadata; no SMTP queue, transport or DKIM signature."""
        self.db.enforce_guards(tenant_id)
        sender, recipient = _address(from_addr), _address(to_addr)
        subject, body_hash = _message(subject, body_text)
        tid = (
            _id(thread_id) if thread_id is not None else f"thr_{secrets.token_hex(10)}"
        )
        with self.db.transaction() as conn:
            dom = self._fetch(conn, tenant_id, domain_id)
            if sender.rsplit("@", 1)[1] != dom["domain_name"]:
                raise DomainValidationError(
                    "Draft sender must match the configured domain."
                )
            version = int(dom["version"])
            if type(expected_version) is not int or expected_version != version:
                raise OptimisticLockError(
                    "Domain version conflict.", current_version=version
                )
            if conn.execute(
                "SELECT 1 FROM supervideodownloader_comms_delivery_log_f26 WHERE tenant_id=? AND domain_id=? AND thread_id=? AND direction='outbound'",
                (tenant_id, domain_id, tid),
            ).fetchone():
                raise DomainValidationError("Draft thread already exists.")
            now = utc_now_iso()
            delivery_id = f"dlv_{secrets.token_hex(10)}"
            conn.execute(
                """INSERT INTO supervideodownloader_comms_delivery_log_f26
            (delivery_id,domain_id,tenant_id,actor_id,direction,from_addr,to_addr,subject,body_sha256,dkim_signature_hmac,thread_id,status,created_at)
            VALUES(?,?,?,?,'outbound',?,?,?,?,? ,?,'draft_metadata',?)""",
                (
                    delivery_id,
                    domain_id,
                    tenant_id,
                    actor_id,
                    sender,
                    recipient,
                    subject,
                    body_hash,
                    "",
                    tid,
                    now,
                ),
            )
            conn.execute(
                "UPDATE supervideodownloader_email_domains_f26 SET version=version+1,updated_at=? WHERE tenant_id=? AND domain_id=?",
                (now, tenant_id, domain_id),
            )
            self._event(conn, tenant_id, actor_id, delivery_id, "draft.recorded")
            return {
                "delivery_id": delivery_id,
                "domain_id": domain_id,
                "direction": "outbound",
                "thread_id": tid,
                "body_sha256": body_hash,
                "status": "draft_metadata",
                "version": version + 1,
                "sent": False,
                "dkim_verified": False,
            }

    def ingest_inbound_reply(
        self,
        *,
        tenant_id,
        actor_id,
        domain_id,
        from_addr,
        to_addr,
        subject,
        body_text,
        thread_id,
        webhook_secret,
        signature_hmac,
        event_id=None,
    ):
        """Authenticate an isolated local envelope, retain metadata for review only."""
        self.db.enforce_guards(tenant_id)
        sender, recipient = _address(from_addr), _address(to_addr)
        subject, body_hash = _message(subject, body_text)
        tid, eid = _id(thread_id), _id(event_id)
        if (
            not isinstance(webhook_secret, str)
            or not 1 <= len(webhook_secret) <= 128
            or not isinstance(signature_hmac, str)
            or not re.fullmatch(r"[0-9a-f]{64}", signature_hmac)
        ):
            raise DomainValidationError("Invalid local envelope credentials.")
        envelope = {
            "version": 2,
            "tenant_id": tenant_id,
            "domain_id": domain_id,
            "event_id": eid,
            "thread_id": tid,
            "from_addr": sender,
            "to_addr": recipient,
            "subject": subject,
            "body_sha256": body_hash,
        }
        fingerprint = {
            "operation": "reply.hold",
            "actor_id": actor_id,
            "envelope": envelope,
        }
        with self.db.transaction() as conn:
            dom = self._fetch(conn, tenant_id, domain_id)
            if not hmac.compare_digest(
                sha256_hex(webhook_secret.encode()), dom["reply_webhook_secret_sha256"]
            ) or not hmac.compare_digest(
                hmac_sha256_hex(webhook_secret, canonical_json(envelope)),
                signature_hmac,
            ):
                raise DomainValidationError("Invalid local envelope credentials.")
            if not conn.execute(
                """SELECT 1 FROM supervideodownloader_comms_delivery_log_f26
            WHERE tenant_id=? AND domain_id=? AND direction='outbound' AND status='draft_metadata' AND thread_id=? AND from_addr=? AND to_addr=?""",
                (tenant_id, domain_id, tid, recipient, sender),
            ).fetchone():
                raise DomainValidationError(
                    "Reply does not match a local draft thread."
                )
            scope = f"reply:{domain_id}:{eid}"
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=scope,
                request_payload=fingerprint,
                connection=conn,
            )
            if cached is not None:
                if not conn.execute(
                    "SELECT 1 FROM supervideodownloader_comms_delivery_log_f26 WHERE tenant_id=? AND domain_id=? AND delivery_id=?",
                    (tenant_id, domain_id, cached[1]["delivery_id"]),
                ).fetchone():
                    raise ResourceNotFoundError("Reply receipt no longer exists.")
                return cached[1]
            delivery_id = f"inb_{secrets.token_hex(10)}"
            conn.execute(
                """INSERT INTO supervideodownloader_comms_delivery_log_f26
            (delivery_id,domain_id,tenant_id,actor_id,direction,from_addr,to_addr,subject,body_sha256,dkim_signature_hmac,thread_id,status,created_at)
            VALUES(?,?,?,?,'inbound',?,?,?,?,?,?,'held_review',?)""",
                (
                    delivery_id,
                    domain_id,
                    tenant_id,
                    actor_id,
                    sender,
                    recipient,
                    subject,
                    body_hash,
                    "",
                    tid,
                    utc_now_iso(),
                ),
            )
            self._event(conn, tenant_id, actor_id, delivery_id, "reply.held")
            result = {
                "delivery_id": delivery_id,
                "direction": "inbound",
                "thread_id": tid,
                "status": "held_review",
                "provider_verified": False,
                "automatically_routed": False,
            }
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=scope,
                request_payload=fingerprint,
                status_code=201,
                response_payload=result,
                connection=conn,
            )
            return result

    def delete_domain(self, *, tenant_id, actor_id, domain_id, expected_version):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            dom = self._fetch(conn, tenant_id, domain_id)
            version = int(dom["version"])
            if type(expected_version) is not int or expected_version != version:
                raise OptimisticLockError(
                    "Domain version conflict.", current_version=version
                )
            conn.execute(
                "DELETE FROM supervideodownloader_email_domains_f26 WHERE tenant_id=? AND domain_id=?",
                (tenant_id, domain_id),
            )
            event = self._event(conn, tenant_id, actor_id, domain_id, "domain.deleted")
            return {"deleted": True, "domain_id": domain_id, "cloudevent": event}
