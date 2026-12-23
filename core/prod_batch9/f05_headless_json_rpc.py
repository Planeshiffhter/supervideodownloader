"""R13-F05: Headless JSON-RPC Daemon SDK (DAG policy rule evaluator, fail-closed JSON-RPC 2.0 dispatcher, tamper-evident SHA-256 + HMAC-SHA256 audit chain)."""

from __future__ import annotations

import hmac
import json
import secrets
from contextlib import closing
from typing import Any

from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    topological_sort_dag,
    utc_now_iso,
)

FEATURE_ID = "R13-F05"
EVENT_TYPE = "com.aether.r13.headless_json_rpc_daemon_sdk.v1"
EVENT_SOURCE = "/supervideodownloader/r13-f05/headless-json-rpc-daemon-sdk"

SUPPORTED_RPC_METHODS: tuple[str, ...] = (
    "svd.enqueue",
    "svd.status",
    "svd.pause",
    "svd.resume",
    "svd.verify",
)
GENESIS_HASH = "0" * 64


def _validate_methods(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or any(
            not isinstance(method, str) or method not in SUPPORTED_RPC_METHODS
            for method in value
        )
    ):
        raise DomainValidationError(
            "allowed_methods must be a non-empty list of supported methods."
        )
    return list(dict.fromkeys(value))


class HeadlessJsonRpcDaemonService:
    """Live SQLite service for R13-F05 Headless JSON-RPC Daemon SDK."""

    def __init__(self, db: Batch9SqliteDatabase) -> None:
        self.db = db

    def create_daemon(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        daemon_name: str,
        policy_nodes: list[str] | None = None,
        policy_edges: list[list[str] | tuple[str, str]] | None = None,
        allowed_methods: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        cleaned_name = daemon_name.strip() if isinstance(daemon_name, str) else ""
        if not cleaned_name or len(cleaned_name) > 128:
            raise DomainValidationError("daemon_name must be a non-empty string.")

        nodes = (
            policy_nodes
            if policy_nodes is not None
            else [
                "auth_check",
                "quota_check",
                "dispatch_rpc",
                "append_audit",
            ]
        )
        edges = (
            [list(e) for e in policy_edges]
            if policy_edges is not None
            else [
                ["auth_check", "quota_check"],
                ["quota_check", "dispatch_rpc"],
                ["dispatch_rpc", "append_audit"],
            ]
        )
        policy_order = topological_sort_dag(nodes, edges)

        methods = _validate_methods(
            list(SUPPORTED_RPC_METHODS) if allowed_methods is None else allowed_methods
        )

        req_payload = {
            "actor_id": actor_id,
            "daemon_name": cleaned_name,
            "policy_nodes": nodes,
            "policy_edges": edges,
            "allowed_methods": methods,
        }
        now = utc_now_iso()
        daemon_id = f"f05_rpc_{secrets.token_hex(8)}"
        audit_checksum = sha256_hex(
            f"{daemon_id}|{tenant_id}|{cleaned_name}|{canonical_json(policy_order)}|{canonical_json(methods)}".encode()
        )
        payload_obj = {"jsonrpc_version": "2.0", "fail_closed": True}

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                scope="f05:create_daemon",
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                connection=conn,
            )
            if cached is not None:
                if not conn.execute(
                    "SELECT 1 FROM supervideodownloader_core_f05_state_f05 WHERE id=? AND tenant_id=?",
                    (cached[1]["id"], tenant_id),
                ).fetchone():
                    raise ResourceNotFoundError("Daemon no longer exists.")
                return cached
            conn.execute(
                """
                INSERT INTO supervideodownloader_core_f05_state_f05
                (id, tenant_id, idempotency_key, daemon_name, policy_nodes_json,
                 policy_edges_json, policy_order_json, allowed_methods_json,
                 status, payload_json, audit_checksum, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    daemon_id,
                    tenant_id,
                    idempotency_key,
                    cleaned_name,
                    canonical_json(nodes),
                    canonical_json(edges),
                    canonical_json(policy_order),
                    canonical_json(methods),
                    canonical_json(payload_obj),
                    audit_checksum,
                    now,
                    now,
                ),
            )

            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=daemon_id,
                operation="create_daemon",
                metadata={"allowed_methods": methods},
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=daemon_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "id": daemon_id,
                    "daemon_name": cleaned_name,
                    "policy_order": policy_order,
                    "audit_checksum": audit_checksum,
                },
            )
            result = self._serialize_row(
                conn.execute(
                    "SELECT * FROM supervideodownloader_core_f05_state_f05 WHERE id=? AND tenant_id=?",
                    (daemon_id, tenant_id),
                ).fetchone()
            )
            result["audit_chain"] = []
            result["cloudevent_id"] = event["id"]
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f05:create_daemon",
                idempotency_key=idempotency_key,
                request_payload=req_payload,
                status_code=201,
                response_payload=result,
            )
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def list_daemons(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f05_state_f05
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_row(r) for r in rows]

    def get_daemon(self, *, tenant_id: str, daemon_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f05_state_f05
                WHERE id = ? AND tenant_id = ?
                """,
                (daemon_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"JSON-RPC daemon '{daemon_id}' not found.")
            chain = conn.execute(
                """
                SELECT * FROM svd_b9_f05_rpc_audit_chain
                WHERE daemon_id = ? AND tenant_id = ?
                ORDER BY rowid ASC
                """,
                (daemon_id, tenant_id),
            ).fetchall()
        item = self._serialize_row(row)
        item["audit_chain"] = [dict(c) for c in chain]
        return item

    def update_daemon(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        daemon_id: str,
        expected_version: int,
        allowed_methods: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        now = utc_now_iso()
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f05_state_f05
                WHERE id = ? AND tenant_id = ?
                """,
                (daemon_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"JSON-RPC daemon '{daemon_id}' not found.")
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for daemon '{daemon_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            new_methods = _validate_methods(
                json.loads(row["allowed_methods_json"])
                if allowed_methods is None
                else allowed_methods
            )
            new_status = status if status is not None else str(row["status"])
            if not isinstance(new_status, str) or new_status not in (
                "active",
                "paused",
                "drained",
            ):
                raise DomainValidationError(
                    "status must be active, paused, or drained."
                )
            new_checksum = sha256_hex(
                f"{daemon_id}|{tenant_id}|{row['audit_checksum']}|{new_status}|{canonical_json(new_methods)}|{current_ver + 1}".encode()
            )
            conn.execute(
                """
                UPDATE supervideodownloader_core_f05_state_f05
                SET allowed_methods_json = ?, status = ?, audit_checksum = ?,
                    version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    canonical_json(new_methods),
                    new_status,
                    new_checksum,
                    now,
                    daemon_id,
                    tenant_id,
                    expected_version,
                ),
            )

            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=daemon_id,
                operation="update_daemon",
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=daemon_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "id": daemon_id,
                    "status": new_status,
                    "allowed_methods": new_methods,
                },
            )
            result = self._serialize_row(
                conn.execute(
                    "SELECT * FROM supervideodownloader_core_f05_state_f05 WHERE id=? AND tenant_id=?",
                    (daemon_id, tenant_id),
                ).fetchone()
            )
            result["audit_chain"] = [
                dict(c)
                for c in conn.execute(
                    "SELECT * FROM svd_b9_f05_rpc_audit_chain WHERE daemon_id=? AND tenant_id=? ORDER BY rowid",
                    (daemon_id, tenant_id),
                )
            ]
            return result

    def dispatch_rpc(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        daemon_id: str,
        jsonrpc: str,
        method: str,
        params: dict[str, Any] | None,
        request_id: str,
    ) -> dict[str, Any]:
        """Fail-closed JSON-RPC 2.0 dispatcher appending a tamper-evident hash-chained audit record."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        if jsonrpc != "2.0":
            raise DomainValidationError(
                "jsonrpc field must be '2.0'.", code="INVALID_JSONRPC_VERSION"
            )
        if (
            not isinstance(request_id, str)
            or not request_id.strip()
            or len(request_id) > 128
        ):
            raise DomainValidationError("request_id must be a non-empty string.")
        if not isinstance(method, str) or not method.strip():
            raise DomainValidationError("method must be a non-empty string.")
        if params is not None and not isinstance(params, dict):
            raise DomainValidationError("params must be a JSON object or null.")
        rpc_params = {} if params is None else params
        try:
            json.dumps(rpc_params, allow_nan=False)
            encoded_params = canonical_json(rpc_params).encode()
        except (TypeError, ValueError, RecursionError) as error:
            raise DomainValidationError(
                "params must be a valid JSON object."
            ) from error

        now = utc_now_iso()
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_core_f05_state_f05
                WHERE id = ? AND tenant_id = ?
                """,
                (daemon_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"JSON-RPC daemon '{daemon_id}' not found.")
            if row["status"] != "active":
                raise DomainValidationError(
                    f"Daemon '{daemon_id}' is '{row['status']}' (fail-closed).",
                    code="DAEMON_NOT_ACTIVE",
                )
            allowed = set(_validate_methods(json.loads(row["allowed_methods_json"])))
            if method not in allowed:
                raise DomainValidationError(
                    f"Method '{method}' is denied by daemon policy (fail-closed).",
                    code="RPC_METHOD_DENIED",
                )

            scope = f"f05:rpc:{daemon_id}"
            fingerprint = {"actor_id": actor_id, "method": method, "params": rpc_params}
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                scope=scope,
                idempotency_key=request_id,
                request_payload=fingerprint,
                connection=conn,
            )
            if cached is not None:
                return cached[1]
            if conn.execute(
                "SELECT 1 FROM svd_b9_f05_rpc_audit_chain WHERE tenant_id=? AND daemon_id=? AND request_id=?",
                (tenant_id, daemon_id, request_id),
            ).fetchone():
                raise DomainValidationError(
                    "Legacy RPC receipt cannot be safely replayed."
                )

            last = conn.execute(
                """
                SELECT entry_hash FROM svd_b9_f05_rpc_audit_chain
                WHERE daemon_id = ? AND tenant_id = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (daemon_id, tenant_id),
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last is not None else GENESIS_HASH

            entry_id = f"f05_aud_{secrets.token_hex(8)}"
            params_sha256 = sha256_hex(encoded_params)
            entry_hash = sha256_hex(
                f"{prev_hash}|{entry_id}|{daemon_id}|{tenant_id}|{actor_id}|{method}|{request_id}|{params_sha256}|{now}".encode()
            )
            sig = hmac_sha256_hex(
                self.db.signing_secret, f"{entry_id}|{entry_hash}|{tenant_id}"
            )
            conn.execute(
                """
                INSERT INTO svd_b9_f05_rpc_audit_chain
                (entry_id, daemon_id, tenant_id, actor_id, rpc_method, request_id,
                 params_sha256, prev_hash, entry_hash, signature_hmac, outcome, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'accepted', ?)
                """,
                (
                    entry_id,
                    daemon_id,
                    tenant_id,
                    actor_id,
                    method,
                    request_id,
                    params_sha256,
                    prev_hash,
                    entry_hash,
                    sig,
                    now,
                ),
            )

            self.db.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_id=FEATURE_ID,
                resource_id=daemon_id,
                operation=f"rpc:{method}",
                metadata={"request_id": request_id, "entry_hash": entry_hash},
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=EVENT_TYPE,
                source=EVENT_SOURCE,
                subject=daemon_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                data={
                    "daemon_id": daemon_id,
                    "method": method,
                    "request_id": request_id,
                    "entry_hash": entry_hash,
                },
            )
            response = {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "accepted": True,
                    "executed": method == "svd.status",
                    **(
                        {
                            "daemon_status": row["status"],
                            "daemon_version": row["version"],
                        }
                        if method == "svd.status"
                        else {}
                    ),
                    "method": method,
                    "audit_entry_id": entry_id,
                    "prev_hash": prev_hash,
                    "entry_hash": entry_hash,
                    "signature_hmac": sig,
                },
            }
            self.db.save_idempotency(
                tenant_id=tenant_id,
                scope=scope,
                idempotency_key=request_id,
                request_payload=fingerprint,
                status_code=200,
                response_payload=response,
                connection=conn,
            )
            return response

    def verify_audit_chain(self, *, tenant_id: str, daemon_id: str) -> dict[str, Any]:
        """Verify 100% tamper-evident hash chain and HMAC signatures for a daemon."""
        daemon = self.get_daemon(tenant_id=tenant_id, daemon_id=daemon_id)
        prev = GENESIS_HASH
        entries = daemon["audit_chain"]
        for entry in entries:
            if not hmac.compare_digest(entry["prev_hash"], prev):
                return {
                    "valid": False,
                    "checked_entries": len(entries),
                    "broken_at": entry["entry_id"],
                }
            expected_hash = sha256_hex(
                f"{prev}|{entry['entry_id']}|{daemon_id}|{tenant_id}|{entry['actor_id']}|{entry['rpc_method']}|{entry['request_id']}|{entry['params_sha256']}|{entry['created_at']}".encode()
            )
            if not hmac.compare_digest(entry["entry_hash"], expected_hash):
                return {
                    "valid": False,
                    "checked_entries": len(entries),
                    "broken_at": entry["entry_id"],
                }
            expected_sig = hmac_sha256_hex(
                self.db.signing_secret,
                f"{entry['entry_id']}|{entry['entry_hash']}|{tenant_id}",
            )
            if not hmac.compare_digest(entry["signature_hmac"], expected_sig):
                return {
                    "valid": False,
                    "checked_entries": len(entries),
                    "broken_at": entry["entry_id"],
                }
            prev = entry["entry_hash"]
        return {"valid": True, "checked_entries": len(entries), "head_hash": prev}

    def delete_daemon(
        self, *, tenant_id: str, actor_id: str, daemon_id: str
    ) -> dict[str, Any]:
        """Hard cascading delete preventing resurrection."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            cur = conn.execute(
                """
                DELETE FROM supervideodownloader_core_f05_state_f05
                WHERE id = ? AND tenant_id = ?
                """,
                (daemon_id, tenant_id),
            )
            if cur.rowcount == 0:
                raise ResourceNotFoundError(f"JSON-RPC daemon '{daemon_id}' not found.")
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=daemon_id,
            operation="delete_daemon",
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=daemon_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"id": daemon_id, "deleted": True},
        )
        return {"deleted": True, "id": daemon_id}

    @staticmethod
    def _serialize_row(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "daemon_name": row["daemon_name"],
            "policy_nodes": json.loads(row["policy_nodes_json"]),
            "policy_edges": json.loads(row["policy_edges_json"]),
            "policy_order": json.loads(row["policy_order_json"]),
            "allowed_methods": json.loads(row["allowed_methods_json"]),
            "status": row["status"],
            "payload": json.loads(row["payload_json"]),
            "audit_checksum": row["audit_checksum"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
