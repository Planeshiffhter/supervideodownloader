"""F34 local preference sync and held notification drafts; no external push."""

from __future__ import annotations

import re
import secrets
import sqlite3

from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_CODE = "R13-F34"
CLOUDEVENT_TYPE = "com.aether.r13.offline_first_responsive_pwa_push_alerts.v1"
CURSORS = "supervideodownloader_mobile_sync_cursors_f34"
ALERTS = "supervideodownloader_pwa_push_alerts_f34"
PREFS = "svd_b15_f34_local_preferences"
ALLOWED = {
    "set_density": ("density", {"compact", "comfortable"}),
    "set_sort": ("sort", {"recent", "name"}),
}
MAX_SEQ = 2**53 - 1


def _operations(operations):
    if not isinstance(operations, list) or not 1 <= len(operations) <= 32:
        raise DomainValidationError("Expected 1–32 preference operations.")
    result = []
    for item in operations:
        if (
            not isinstance(item, dict)
            or set(item) != {"op", "value"}
            or not isinstance(item["op"], str)
            or item["op"] not in ALLOWED
            or not isinstance(item["value"], str)
            or item["value"] not in ALLOWED[item["op"]][1]
        ):
            raise DomainValidationError(
                "Only bounded local preference operations are supported."
            )
        result.append(dict(item))
    return result


def _token(scope, key):
    if key is None:
        return None
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise DomainValidationError("Invalid idempotency key.")
    return scope + ":" + key


def _alert(row):
    doc = {
        k: row[k]
        for k in (
            "alert_id",
            "cursor_id",
            "tenant_id",
            "actor_id",
            "title",
            "body",
            "created_at",
        )
    }
    doc["status"] = (
        "local_draft" if row["status"] == "local_draft" else "legacy_unverified"
    )
    doc["push_delivered"] = False
    return doc


class OfflinePwaPushService:
    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch15SqliteDatabase):
        self.db = db

    def _get(self, conn, tenant_id, cursor_id):
        row = conn.execute(
            f"SELECT * FROM {CURSORS} WHERE tenant_id=? AND cursor_id=?",
            (tenant_id, cursor_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Cursor not found.")
        doc = {
            k: row[k]
            for k in (
                "cursor_id",
                "tenant_id",
                "actor_id",
                "device_id",
                "last_seq",
                "version",
                "created_at",
                "updated_at",
            )
        }
        prefs = conn.execute(
            f"SELECT density,sort_order FROM {PREFS} WHERE tenant_id=? AND cursor_id=? AND actor_id=?",
            (tenant_id, cursor_id, row["actor_id"]),
        ).fetchone()
        valid = (
            prefs is not None
            and row["status"] in ("local_ready", "local_synced")
            and prefs["density"] in ALLOWED["set_density"][1]
            and prefs["sort_order"] in ALLOWED["set_sort"][1]
        )
        doc.update(
            {
                "push_endpoint_url": None,
                "push_subscription_verified": False,
                "pending_ops": [],
                "status": row["status"] if valid else "legacy_unverified",
                "preferences": {
                    "density": prefs["density"],
                    "sort": prefs["sort_order"],
                }
                if valid
                else None,
            }
        )
        doc["alerts"] = [
            _alert(a)
            for a in conn.execute(
                f"SELECT * FROM {ALERTS} WHERE tenant_id=? AND cursor_id=? AND actor_id=? ORDER BY created_at DESC,alert_id LIMIT 100",
                (tenant_id, cursor_id, row["actor_id"]),
            )
        ]
        return doc

    def _owned(self, conn, tenant_id, actor_id, cursor_id):
        doc = self._get(conn, tenant_id, cursor_id)
        if doc["actor_id"] != actor_id:
            raise ResourceNotFoundError("Cursor not found.")
        return doc

    def _version(self, doc, expected_version):
        if type(expected_version) is not int or doc["version"] != expected_version:
            raise OptimisticLockError(
                "Cursor version mismatch.", current_version=doc["version"]
            )

    def _event(self, conn, tenant_id, actor_id, operation, resource_id, data):
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=resource_id,
            unit_type="local_metadata_operation",
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=resource_id,
            data={"action": operation, **data},
            connection=conn,
        )

    def list_cursors(self, tenant_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            return [
                self._get(conn, tenant_id, r["cursor_id"])
                for r in conn.execute(
                    f"SELECT cursor_id FROM {CURSORS} WHERE tenant_id=? ORDER BY updated_at DESC,cursor_id LIMIT 256",
                    (tenant_id,),
                )
            ]

    def get_cursor(self, tenant_id: str, cursor_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._get(conn, tenant_id, cursor_id)

    def register_device(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        device_id: str,
        push_endpoint_url: str | None = None,
        idempotency_key: str | None = None,
    ):
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(actor_id, str)
            or not actor_id.strip()
            or len(actor_id) > 128
            or not isinstance(device_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", device_id)
        ):
            raise DomainValidationError("Invalid local device identity.")
        # A legacy declaration is accepted as metadata only. Never persist the endpoint
        # (which may itself be a credential), resolve its host, or request it.
        declared = None
        if push_endpoint_url is not None and not isinstance(push_endpoint_url, str):
            raise DomainValidationError("Invalid declared endpoint.")
        if push_endpoint_url:
            if not isinstance(push_endpoint_url, str) or len(push_endpoint_url) > 2048:
                raise DomainValidationError("Invalid declared endpoint.")
            try:
                declared = sha256_hex(
                    validate_public_https_url(
                        push_endpoint_url, field_name="push_endpoint_url"
                    ).encode()
                )
            except ValueError as exc:
                raise DomainValidationError("Invalid declared endpoint.") from exc
        key = _token("register", idempotency_key)
        payload = {
            "actor_id": actor_id,
            "device_id": device_id,
            "declared_endpoint_digest": declared,
        }
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                return cached[0], self._owned(
                    conn, tenant_id, actor_id, cached[1]["cursor_id"]
                )
            cursor_id = "cur_" + secrets.token_hex(10)
            now = utc_now_iso()
            try:
                conn.execute(
                    f"""INSERT INTO {CURSORS} (cursor_id,tenant_id,actor_id,device_id,push_endpoint_url,last_seq,pending_ops_json,status,version,created_at,updated_at)
                VALUES (?,?,?,?,'',0,'[]','local_ready',1,?,?)""",
                    (cursor_id, tenant_id, actor_id, device_id, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError("Device already registered.") from exc
            conn.execute(
                f"INSERT INTO {PREFS}(cursor_id,tenant_id,actor_id,density,sort_order) VALUES (?,?,?,'comfortable','recent')",
                (cursor_id, tenant_id, actor_id),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "register_device",
                cursor_id,
                {"status": "local_ready"},
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=201,
                response_payload={"cursor_id": cursor_id},
                connection=conn,
            )
            return 201, self._get(conn, tenant_id, cursor_id)

    def sync_mutations(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cursor_id: str,
        client_seq: int,
        operations: list[dict],
        expected_version: int,
        idempotency_key: str | None = None,
    ):
        self.db.enforce_guards(tenant_id)
        ops = _operations(operations)
        if (
            type(client_seq) is not int
            or not 0 <= client_seq <= MAX_SEQ - len(ops)
            or type(expected_version) is not int
            or expected_version < 1
        ):
            raise DomainValidationError("Invalid sequence or version.")
        key = _token("sync", idempotency_key)
        payload = {
            "actor_id": actor_id,
            "cursor_id": cursor_id,
            "client_seq": client_seq,
            "operations": ops,
            "version": expected_version,
        }
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, cursor_id)
            if doc["preferences"] is None:
                raise DomainValidationError(
                    "Legacy cursor must be registered for local preference sync."
                )
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                if cached[1]["version"] != doc["version"]:
                    raise OptimisticLockError(
                        "Receipt superseded by later sync.",
                        current_version=doc["version"],
                    )
                return doc
            self._version(doc, expected_version)
            if client_seq != doc["last_seq"]:
                raise DomainValidationError(
                    "Sync must start at the exact acknowledged sequence."
                )
            prefs = dict(doc["preferences"])
            for op in ops:
                prefs[ALLOWED[op["op"]][0]] = op["value"]
            conn.execute(
                f"UPDATE {PREFS} SET density=?,sort_order=? WHERE tenant_id=? AND cursor_id=? AND actor_id=?",
                (prefs["density"], prefs["sort"], tenant_id, cursor_id, actor_id),
            )
            conn.execute(
                f"UPDATE {CURSORS} SET last_seq=?,pending_ops_json='[]',status='local_synced',version=version+1,updated_at=? WHERE tenant_id=? AND cursor_id=?",
                (client_seq + len(ops), utc_now_iso(), tenant_id, cursor_id),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "sync_mutations",
                cursor_id,
                {
                    "last_seq": client_seq + len(ops),
                    "operation_count": len(ops),
                    "version": expected_version + 1,
                },
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=200,
                response_payload={"version": expected_version + 1},
                connection=conn,
            )
            return self._get(conn, tenant_id, cursor_id)

    def dispatch_push_alert(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        cursor_id: str,
        title: str,
        body: str,
        idempotency_key: str | None = None,
    ):
        """Record a local draft, never deliver a push or contact a provider."""
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(title, str)
            or not isinstance(body, str)
            or not 1 <= len(title.strip()) <= 120
            or not 1 <= len(body.strip()) <= 1024
            or any(ord(c) < 32 and c not in "\n\t" for c in title + body)
        ):
            raise DomainValidationError("Invalid local alert draft.")
        title, body = title.strip(), body.strip()
        key = _token("draft", idempotency_key)
        payload = {
            "actor_id": actor_id,
            "cursor_id": cursor_id,
            "title": title,
            "body": body,
        }
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, cursor_id)
            if doc["preferences"] is None:
                raise DomainValidationError("Legacy cursor not eligible for draft.")
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                row = conn.execute(
                    f"SELECT * FROM {ALERTS} WHERE tenant_id=? AND cursor_id=? AND alert_id=? AND actor_id=?",
                    (tenant_id, cursor_id, cached[1]["alert_id"], actor_id),
                ).fetchone()
                if row is None:
                    raise ResourceNotFoundError("Draft not found.")
                return _alert(row)
            if len(doc["alerts"]) >= 100:
                raise DomainValidationError("Local alert draft budget exceeded.")
            alert_id = "alt_" + secrets.token_hex(10)
            now = utc_now_iso()
            signature = hmac_sha256_hex(
                self.db.signing_secret,
                canonical_json(
                    {
                        "purpose": "local-alert-draft-v1",
                        "tenant_id": tenant_id,
                        "cursor_id": cursor_id,
                        "actor_id": actor_id,
                        "alert_id": alert_id,
                        "title": title,
                        "body": body,
                        "created_at": now,
                    }
                ),
            )
            conn.execute(
                f"""INSERT INTO {ALERTS}(alert_id,cursor_id,tenant_id,actor_id,title,body,signature_hmac,status,created_at)
            VALUES (?,?,?,?,?,?,?,'local_draft',?)""",
                (alert_id, cursor_id, tenant_id, actor_id, title, body, signature, now),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "local_alert_draft",
                alert_id,
                {"cursor_id": cursor_id, "status": "local_draft"},
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=201,
                response_payload={"alert_id": alert_id},
                connection=conn,
            )
            return _alert(
                conn.execute(
                    f"SELECT * FROM {ALERTS} WHERE alert_id=?", (alert_id,)
                ).fetchone()
            )

    def delete_cursor(
        self, *, tenant_id: str, actor_id: str, cursor_id: str, expected_version: int
    ):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, cursor_id)
            self._version(doc, expected_version)
            deleted = conn.execute(
                f"DELETE FROM {ALERTS} WHERE tenant_id=? AND cursor_id=?",
                (tenant_id, cursor_id),
            ).rowcount
            conn.execute(
                f"DELETE FROM {CURSORS} WHERE tenant_id=? AND cursor_id=?",
                (tenant_id, cursor_id),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "delete_cursor",
                cursor_id,
                {"deleted_alerts": deleted},
            )
            return {"deleted": True, "cursor_id": cursor_id, "deleted_alerts": deleted}
