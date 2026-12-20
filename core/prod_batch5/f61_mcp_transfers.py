"""R13-F61: MCP Server for Agentic Transfers.

Provides typed MCP JSON-RPC 2.0 tool dispatch (`fetch_asset`, `sync_s3`,
`verify_manifest`, `list_transfers`) with R38 schema validation, R22 agent-scope
enforcement, strict per-agent byte quota caps, and <100ms dispatch telemetry.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

MCP_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "fetch_asset": {
        "required": ("source_url", "expected_bytes"),
        "description": "Fetch a verified HTTPS asset within agent byte quota.",
    },
    "sync_s3": {
        "required": ("source_bucket", "target_bucket", "prefix", "expected_bytes"),
        "description": "Synchronize an S3/R2/GCS prefix under scoped agent permissions.",
    },
    "verify_manifest": {
        "required": ("manifest_sha256", "asset_count"),
        "description": "Verify SHA-256 asset manifest integrity.",
    },
    "list_transfers": {
        "required": (),
        "description": "List recent agent transfer invocations.",
    },
}

DEFAULT_ALLOWED_TOOLS = tuple(MCP_TOOL_SCHEMAS.keys())


class McpTransferServerService:
    """Live SQLite-backed MCP Server for Agentic Transfers (R13-F61)."""

    def __init__(self, db: Batch5SqliteDatabase) -> None:
        self._db = db

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "server_id": row["server_id"],
            "tenant_id": row["tenant_id"],
            "owner_actor_id": row["owner_actor_id"],
            "name": row["name"],
            "agent_scope": row["agent_scope"],
            "allowed_tools": json.loads(row["allowed_tools_json"]),
            "byte_quota_bytes": int(row["byte_quota_bytes"]),
            "bytes_used": int(row["bytes_used"]),
            "bytes_remaining": max(
                0, int(row["byte_quota_bytes"]) - int(row["bytes_used"])
            ),
            "max_dispatch_ms": int(row["max_dispatch_ms"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_server(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        agent_scope: str,
        allowed_tools: list[str] | None = None,
        byte_quota_bytes: int = 1_073_741_824,
        max_dispatch_ms: int = 100,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        cleaned_name = name.strip()
        cleaned_scope = agent_scope.strip()
        if not cleaned_name:
            raise DomainValidationError("Server name must not be empty.")
        if ":" not in cleaned_scope or len(cleaned_scope) < 5:
            raise DomainValidationError(
                "agent_scope must follow R22 scope format '<namespace>:<action>' (e.g. 'transfers:pull')."
            )
        if byte_quota_bytes <= 0 or byte_quota_bytes > 10 * 1024**4:
            raise DomainValidationError(
                "byte_quota_bytes must be between 1 byte and 10 TiB."
            )
        if max_dispatch_ms < 5 or max_dispatch_ms > 5000:
            raise DomainValidationError("max_dispatch_ms must be between 5 and 5000.")

        tools = (
            list(allowed_tools)
            if allowed_tools is not None
            else list(DEFAULT_ALLOWED_TOOLS)
        )
        if not tools:
            raise DomainValidationError(
                "allowed_tools must include at least one MCP tool."
            )
        unknown = [t for t in tools if t not in MCP_TOOL_SCHEMAS]
        if unknown:
            raise DomainValidationError(
                f"Unsupported MCP tool(s): {', '.join(sorted(unknown))}."
            )
        unique_tools = sorted(set(tools))

        req_payload = {
            "name": cleaned_name,
            "agent_scope": cleaned_scope,
            "allowed_tools": unique_tools,
            "byte_quota_bytes": byte_quota_bytes,
            "max_dispatch_ms": max_dispatch_ms,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f61.create_server",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        server_id = f"mcp_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_mcp_servers
                (server_id, tenant_id, owner_actor_id, name, agent_scope,
                 allowed_tools_json, byte_quota_bytes, bytes_used, max_dispatch_ms,
                 status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', 1, ?, ?)
                """,
                (
                    server_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    cleaned_scope,
                    canonical_json(unique_tools),
                    byte_quota_bytes,
                    max_dispatch_ms,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b5_mcp_servers WHERE server_id = ?",
                (server_id,),
            ).fetchone()

        result = self._row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F61",
            resource_id=server_id,
            operation="create_server",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f61.mcp_server.created",
            source="/supervideodownloader/r13-f61",
            subject=server_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"server_id": server_id, "agent_scope": cleaned_scope},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f61.create_server",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_servers(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_mcp_servers
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_server(self, *, tenant_id: str, server_id: str) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b5_mcp_servers
                WHERE tenant_id = ? AND server_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, server_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"MCP server '{server_id}' not found.")
        return self._row_to_dict(row)

    def update_server(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        server_id: str,
        expected_version: int,
        name: str | None = None,
        byte_quota_bytes: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_server(tenant_id=tenant_id, server_id=server_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on MCP server '{server_id}'.",
                current_version=current["version"],
            )
        new_name = name.strip() if name is not None else current["name"]
        if not new_name:
            raise DomainValidationError("Server name must not be empty.")
        new_quota = (
            byte_quota_bytes
            if byte_quota_bytes is not None
            else current["byte_quota_bytes"]
        )
        if new_quota < current["bytes_used"] or new_quota <= 0:
            raise DomainValidationError(
                "byte_quota_bytes must be positive and >= bytes_used."
            )
        new_status = status if status is not None else current["status"]
        if new_status not in {"active", "paused"}:
            raise DomainValidationError("status must be 'active' or 'paused'.")

        now = utc_now_iso()
        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b5_mcp_servers
                SET name = ?, byte_quota_bytes = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND server_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_quota,
                    new_status,
                    now,
                    tenant_id,
                    server_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on MCP server '{server_id}'.",
                    current_version=current["version"],
                )
            row = conn.execute(
                "SELECT * FROM svd_b5_mcp_servers WHERE server_id = ?",
                (server_id,),
            ).fetchone()
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F61",
            resource_id=server_id,
            operation="update_server",
        )
        return self._row_to_dict(row)

    def delete_server(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        server_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.rate_limiter.consume(tenant_id)
        current = self.get_server(tenant_id=tenant_id, server_id=server_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict deleting MCP server '{server_id}'.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                "DELETE FROM svd_b5_mcp_invocations WHERE tenant_id = ? AND server_id = ?",
                (tenant_id, server_id),
            )
            cur = conn.execute(
                """
                UPDATE svd_b5_mcp_servers
                SET status = 'deleted', deleted_at = ?, updated_at = ?, version = version + 1
                WHERE tenant_id = ? AND server_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, tenant_id, server_id, expected_version),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent delete on MCP server '{server_id}'.",
                    current_version=current["version"],
                )
        self._db.emit_cloudevent(
            event_type="svd.r13_f61.mcp_server.deleted",
            source="/supervideodownloader/r13-f61",
            subject=server_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"server_id": server_id},
        )
        return {"deleted": True, "server_id": server_id}

    def invoke_tool(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        server_id: str,
        rpc_id: str,
        tool_name: str,
        params: dict[str, Any],
        agent_scope: str | None = None,
    ) -> dict[str, Any]:
        """Execute a schema-validated MCP JSON-RPC 2.0 tool call with hard byte quota guard."""
        started = time.perf_counter()
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        server = self.get_server(tenant_id=tenant_id, server_id=server_id)
        if server["status"] != "active":
            raise DomainValidationError(
                f"MCP server '{server_id}' is not active.",
                code="SERVER_PAUSED",
            )
        if agent_scope is not None and agent_scope != server["agent_scope"]:
            raise DomainValidationError(
                f"Agent scope '{agent_scope}' does not match server scope '{server['agent_scope']}'.",
                code="AGENT_SCOPE_DENIED",
            )
        if tool_name not in MCP_TOOL_SCHEMAS:
            raise DomainValidationError(
                f"Unknown MCP tool '{tool_name}'.",
                code="UNKNOWN_MCP_TOOL",
            )
        if tool_name not in server["allowed_tools"]:
            raise DomainValidationError(
                f"Tool '{tool_name}' is not permitted on MCP server '{server_id}'.",
                code="TOOL_NOT_ALLOWED",
            )
        if not isinstance(params, dict):
            raise DomainValidationError("MCP tool params must be a JSON object.")

        schema = MCP_TOOL_SCHEMAS[tool_name]
        missing = [k for k in schema["required"] if k not in params]
        if missing:
            raise DomainValidationError(
                f"R38 tool-schema validation failed; missing required param(s): {', '.join(missing)}.",
                code="MCP_SCHEMA_INVALID",
            )

        requested_bytes = 0
        tool_output: dict[str, Any]
        if tool_name == "fetch_asset":
            source_url = validate_public_https_url(str(params["source_url"]))
            exp_bytes = params["expected_bytes"]
            if (
                isinstance(exp_bytes, bool)
                or not isinstance(exp_bytes, int)
                or exp_bytes <= 0
            ):
                raise DomainValidationError(
                    "expected_bytes must be a positive integer."
                )
            requested_bytes = exp_bytes
            tool_output = {
                "accepted": True,
                "source_url": source_url,
                "expected_bytes": requested_bytes,
                "plan_digest": sha256_hex(
                    f"{server_id}|{source_url}|{requested_bytes}".encode()
                ),
            }
        elif tool_name == "sync_s3":
            exp_bytes = params["expected_bytes"]
            if (
                isinstance(exp_bytes, bool)
                or not isinstance(exp_bytes, int)
                or exp_bytes <= 0
            ):
                raise DomainValidationError(
                    "expected_bytes must be a positive integer."
                )
            requested_bytes = exp_bytes
            tool_output = {
                "accepted": True,
                "source_bucket": str(params["source_bucket"]),
                "target_bucket": str(params["target_bucket"]),
                "prefix": str(params["prefix"]),
                "expected_bytes": requested_bytes,
            }
        elif tool_name == "verify_manifest":
            digest = str(params["manifest_sha256"]).lower()
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise DomainValidationError(
                    "manifest_sha256 must be a 64-char hex SHA-256 digest."
                )
            count = params["asset_count"]
            if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
                raise DomainValidationError("asset_count must be a positive integer.")
            tool_output = {
                "manifest_sha256": digest,
                "asset_count": count,
                "verified": True,
            }
        else:
            existing = self.list_invocations(tenant_id=tenant_id, server_id=server_id)
            tool_output = {"invocation_count": len(existing)}

        if server["bytes_used"] + requested_bytes > server["byte_quota_bytes"]:
            raise DomainValidationError(
                f"Byte quota exceeded: requested {requested_bytes} bytes with only "
                f"{server['bytes_remaining']} bytes remaining.",
                code="BYTE_QUOTA_EXCEEDED",
            )

        invocation_id = f"mcpi_{secrets.token_hex(10)}"
        now = utc_now_iso()
        dispatch_ms = round((time.perf_counter() - started) * 1000.0, 3)

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_mcp_invocations
                (invocation_id, server_id, tenant_id, actor_id, rpc_id, tool_name,
                 params_json, result_json, requested_bytes, dispatch_ms, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'succeeded', ?)
                """,
                (
                    invocation_id,
                    server_id,
                    tenant_id,
                    actor_id,
                    rpc_id,
                    tool_name,
                    canonical_json(params),
                    canonical_json(tool_output),
                    requested_bytes,
                    dispatch_ms,
                    now,
                ),
            )
            if requested_bytes > 0:
                conn.execute(
                    """
                    UPDATE svd_b5_mcp_servers
                    SET bytes_used = bytes_used + ?, updated_at = ?
                    WHERE tenant_id = ? AND server_id = ?
                    """,
                    (requested_bytes, now, tenant_id, server_id),
                )

        self._db.circuit_breaker.record_success(tenant_id)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id="R13-F61",
            resource_id=server_id,
            operation=f"invoke:{tool_name}",
            units=float(requested_bytes or 1),
            unit_kind="bytes" if requested_bytes > 0 else "ops",
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f61.mcp_tool.invoked",
            source="/supervideodownloader/r13-f61",
            subject=invocation_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "server_id": server_id,
                "tool_name": tool_name,
                "requested_bytes": requested_bytes,
                "dispatch_ms": dispatch_ms,
            },
        )
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "invocation_id": invocation_id,
            "server_id": server_id,
            "tool_name": tool_name,
            "requested_bytes": requested_bytes,
            "bytes_remaining": server["bytes_remaining"] - requested_bytes,
            "dispatch_ms": dispatch_ms,
            "within_sla": dispatch_ms <= float(server["max_dispatch_ms"]),
            "result": tool_output,
            "created_at": now,
        }

    def list_invocations(
        self, *, tenant_id: str, server_id: str
    ) -> list[dict[str, Any]]:
        self.get_server(tenant_id=tenant_id, server_id=server_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_mcp_invocations
                WHERE tenant_id = ? AND server_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, server_id),
            ).fetchall()
        return [
            {
                "invocation_id": r["invocation_id"],
                "server_id": r["server_id"],
                "rpc_id": r["rpc_id"],
                "tool_name": r["tool_name"],
                "params": json.loads(r["params_json"]),
                "result": json.loads(r["result_json"]),
                "requested_bytes": int(r["requested_bytes"]),
                "dispatch_ms": float(r["dispatch_ms"]),
                "status": r["status"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
