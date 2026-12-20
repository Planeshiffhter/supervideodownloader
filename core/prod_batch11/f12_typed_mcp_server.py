"""Production Batch 11 Feature R13-F12: Typed MCP Server & Tool-Schema Contract."""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from typing import Any

from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_dag_acyclic,
)

F12_EVENT_TYPE = "com.aether.r13.typed_mcp_server_tool_schema_contract.v1"
F12_FEATURE_CODE = "R13-F12"
F12_EVENT_SOURCE = "/r13/f12/typed-mcp-server"

_ALLOWED_SCHEMA_TYPES = {
    "string",
    "integer",
    "number",
    "boolean",
    "object",
    "array",
}
_ALLOWED_APPROVAL_DECISIONS = {"approved", "rejected"}


def _require_non_empty(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _validate_input_schema(input_schema: dict[str, Any]) -> None:
    if not isinstance(input_schema, dict):
        raise DomainValidationError(
            "input_schema must be a JSON object", code="INVALID_TOOL_SCHEMA"
        )
    properties = input_schema.get("properties")
    if not isinstance(properties, dict):
        raise DomainValidationError(
            "input_schema must include a 'properties' object",
            code="INVALID_TOOL_SCHEMA",
        )
    for prop_name, prop_spec in properties.items():
        if not isinstance(prop_name, str) or not prop_name.strip():
            raise DomainValidationError(
                "input_schema property names must be non-empty strings",
                code="INVALID_TOOL_SCHEMA",
            )
        if not isinstance(prop_spec, dict):
            raise DomainValidationError(
                f"input_schema property '{prop_name}' spec must be an object",
                code="INVALID_TOOL_SCHEMA",
            )
        prop_type = prop_spec.get("type")
        if prop_type is not None and prop_type not in _ALLOWED_SCHEMA_TYPES:
            raise DomainValidationError(
                f"input_schema property '{prop_name}' has unsupported type '{prop_type}'",
                code="INVALID_TOOL_SCHEMA",
            )
    if "required" in input_schema:
        required = input_schema["required"]
        if not isinstance(required, list) or not all(
            isinstance(item, str) for item in required
        ):
            raise DomainValidationError(
                "input_schema 'required' must be a list of strings",
                code="INVALID_TOOL_SCHEMA",
            )
    if "additionalProperties" in input_schema and not isinstance(
        input_schema["additionalProperties"], bool
    ):
        raise DomainValidationError(
            "input_schema 'additionalProperties' must be a boolean",
            code="INVALID_TOOL_SCHEMA",
        )


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    return False


def _validate_arguments(
    input_schema: dict[str, Any], arguments: dict[str, Any]
) -> None:
    if not isinstance(arguments, dict):
        raise DomainValidationError(
            "arguments must be a JSON object", code="SCHEMA_VALIDATION_ERROR"
        )
    properties = input_schema["properties"]
    required = input_schema.get("required", [])
    for field in required:
        if field not in arguments:
            raise DomainValidationError(
                f"Missing required argument '{field}'",
                code="SCHEMA_VALIDATION_ERROR",
            )
    if input_schema.get("additionalProperties") is False:
        unknown = sorted(set(arguments.keys()) - set(properties.keys()))
        if unknown:
            raise DomainValidationError(
                f"Unknown argument(s) not allowed: {', '.join(unknown)}",
                code="SCHEMA_VALIDATION_ERROR",
            )
    for key, value in arguments.items():
        if key not in properties:
            continue
        expected_type = properties[key].get("type")
        if expected_type is not None and not _matches_json_type(value, expected_type):
            raise DomainValidationError(
                f"Argument '{key}' must be of type '{expected_type}'",
                code="SCHEMA_VALIDATION_ERROR",
            )


class TypedMcpServerService:
    """Tenant-scoped typed MCP server with schema contracts, capability tokens, DAG checks, and HITL approvals."""

    def __init__(
        self,
        db: Batch11SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = _require_non_empty(signing_secret, "signing_secret")
        self._shared = Batch11SharedRepository(db, signing_secret=self._signing_secret)
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> str:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        self._circuit_breaker.assert_closed(clean_tenant)
        self._rate_limiter.consume(clean_tenant)
        return clean_tenant

    def mint_capability_token(self, tenant_id: str, capability: str) -> str:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_cap = _require_non_empty(capability, "capability")
        return f"cap_{hmac_sha256_hex(self._signing_secret, f'{clean_tenant}|{clean_cap}')}"

    def record_upstream_failure(self, tenant_id: str) -> bool:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        return self._circuit_breaker.record_failure(clean_tenant)

    def _row_to_schema(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "tool_name": row["tool_name"],
            "schema_version": row["schema_version"],
            "input_schema": json.loads(row["input_schema_json"]),
            "required_capability": row["required_capability"],
            "requires_hitl": bool(row["requires_hitl"]),
            "depends_on": json.loads(row["depends_on_json"]),
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _row_to_invocation(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tool_schema_id": row["tool_schema_id"],
            "tenant_id": row["tenant_id"],
            "tool_name": row["tool_name"],
            "arguments": json.loads(row["arguments_json"]),
            "approval_status": row["approval_status"],
            "approved_by": row["approved_by"],
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "result": json.loads(row["result_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _compute_schema_checksum(
        self,
        *,
        schema_id: str,
        tenant_id: str,
        tool_name: str,
        schema_version: str,
        input_schema: dict[str, Any],
        required_capability: str,
        requires_hitl: bool,
        depends_on: list[str],
        status: str,
        version: int,
        updated_at: str,
    ) -> str:
        payload = canonical_json(
            {
                "id": schema_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "schema_version": schema_version,
                "input_schema": input_schema,
                "required_capability": required_capability,
                "requires_hitl": requires_hitl,
                "depends_on": depends_on,
                "status": status,
                "version": version,
                "updated_at": updated_at,
            }
        )
        return hmac_sha256_hex(self._signing_secret, payload)

    def _compute_invocation_checksum(
        self,
        *,
        invocation_id: str,
        tool_schema_id: str,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        capability_token_hash: str,
        approval_status: str,
        approved_by: str | None,
        status: str,
        version: int,
        result: dict[str, Any],
        updated_at: str,
    ) -> str:
        payload = canonical_json(
            {
                "id": invocation_id,
                "tool_schema_id": tool_schema_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "capability_token_hash": capability_token_hash,
                "approval_status": approval_status,
                "approved_by": approved_by,
                "status": status,
                "version": version,
                "result": result,
                "updated_at": updated_at,
            }
        )
        return hmac_sha256_hex(self._signing_secret, payload)

    def _check_dag_acyclic(
        self,
        tenant_id: str,
        tool_name: str,
        depends_on: list[str],
        *,
        exclude_schema_id: str | None = None,
    ) -> list[str]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tool_name, depends_on_json
                FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchall()
        edges: dict[str, list[str]] = {}
        for row in rows:
            if exclude_schema_id and row["id"] == exclude_schema_id:
                continue
            edges[row["tool_name"]] = json.loads(row["depends_on_json"])
        edges[tool_name] = list(depends_on)
        return validate_dag_acyclic(edges, context="mcp_tool_schema")

    def register_tool_schema(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        tool_name: str,
        schema_version: str,
        input_schema: dict[str, Any],
        required_capability: str,
        requires_hitl: bool = False,
        depends_on: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_tool = _require_non_empty(tool_name, "tool_name")
        clean_version = _require_non_empty(schema_version, "schema_version")
        clean_capability = _require_non_empty(
            required_capability, "required_capability"
        )
        _validate_input_schema(input_schema)
        if depends_on is None:
            clean_deps: list[str] = []
        elif isinstance(depends_on, list):
            clean_deps = [_require_non_empty(dep, "depends_on[]") for dep in depends_on]
        else:
            raise DomainValidationError("depends_on must be a list of strings")

        idem_payload = {
            "tool_name": clean_tool,
            "schema_version": clean_version,
            "input_schema": input_schema,
            "required_capability": clean_capability,
            "requires_hitl": bool(requires_hitl),
            "depends_on": clean_deps,
        }
        hit = self._shared.check_idempotency(
            tenant_id=clean_tenant,
            scope="f12.register_tool_schema",
            idempotency_key=idempotency_key,
            payload=idem_payload,
        )
        if hit is not None:
            return hit.response

        self._check_dag_acyclic(clean_tenant, clean_tool, clean_deps)

        schema_id = f"mcp_sch_{secrets.token_hex(12)}"
        now = utc_now_iso()
        status = "active"
        version = 1
        checksum = self._compute_schema_checksum(
            schema_id=schema_id,
            tenant_id=clean_tenant,
            tool_name=clean_tool,
            schema_version=clean_version,
            input_schema=input_schema,
            required_capability=clean_capability,
            requires_hitl=bool(requires_hitl),
            depends_on=clean_deps,
            status=status,
            version=version,
            updated_at=now,
        )

        try:
            with self._db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO svd_b11_f12_tool_schemas (
                        id, tenant_id, actor_id, tool_name, schema_version,
                        input_schema_json, required_capability, requires_hitl,
                        depends_on_json, status, version, audit_checksum,
                        created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        schema_id,
                        clean_tenant,
                        clean_actor,
                        clean_tool,
                        clean_version,
                        canonical_json(input_schema),
                        clean_capability,
                        1 if requires_hitl else 0,
                        canonical_json(clean_deps),
                        status,
                        version,
                        checksum,
                        now,
                        now,
                    ),
                )
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Tool schema '{clean_tool}' version '{clean_version}' already exists for tenant",
                code="DUPLICATE_TOOL_SCHEMA",
            ) from exc

        result = {
            "id": schema_id,
            "tenant_id": clean_tenant,
            "tool_name": clean_tool,
            "schema_version": clean_version,
            "input_schema": input_schema,
            "required_capability": clean_capability,
            "requires_hitl": bool(requires_hitl),
            "depends_on": clean_deps,
            "status": status,
            "version": version,
            "audit_checksum": checksum,
            "created_at": now,
            "updated_at": now,
        }
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F12_FEATURE_CODE,
            operation="register_tool_schema",
            units=1.0,
            metadata={"schema_id": schema_id, "tool_name": clean_tool},
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F12_EVENT_TYPE,
            source=F12_EVENT_SOURCE,
            subject=schema_id,
            data={
                "action": "tool_schema.registered",
                "schema_id": schema_id,
                "tool_name": clean_tool,
                "schema_version": clean_version,
                "requires_hitl": bool(requires_hitl),
            },
        )
        self._shared.save_idempotency(
            tenant_id=clean_tenant,
            scope="f12.register_tool_schema",
            idempotency_key=idempotency_key,
            payload=idem_payload,
            response=result,
            status_code=201,
        )
        return result

    def list_tool_schemas(self, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (clean_tenant,),
            ).fetchall()
        return [self._row_to_schema(row) for row in rows]

    def get_tool_schema(self, tenant_id: str, schema_id: str) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_id = _require_non_empty(schema_id, "schema_id")
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Tool schema '{clean_id}' not found for tenant '{clean_tenant}'"
            )
        return self._row_to_schema(row)

    def update_tool_schema(
        self,
        tenant_id: str,
        actor_id: str,
        schema_id: str,
        *,
        expected_version: int,
        required_capability: str | None = None,
        requires_hitl: bool | None = None,
        depends_on: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_id = _require_non_empty(schema_id, "schema_id")

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Tool schema '{clean_id}' not found for tenant '{clean_tenant}'"
            )
        current_version = int(row["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Tool schema '{clean_id}' version conflict: expected {expected_version}, got {current_version}",
                current_version=current_version,
            )

        new_cap = (
            _require_non_empty(required_capability, "required_capability")
            if required_capability is not None
            else row["required_capability"]
        )
        new_hitl = (
            bool(requires_hitl)
            if requires_hitl is not None
            else bool(row["requires_hitl"])
        )
        if depends_on is not None:
            if not isinstance(depends_on, list):
                raise DomainValidationError("depends_on must be a list of strings")
            new_deps = [_require_non_empty(dep, "depends_on[]") for dep in depends_on]
            self._check_dag_acyclic(
                clean_tenant,
                row["tool_name"],
                new_deps,
                exclude_schema_id=clean_id,
            )
        else:
            new_deps = json.loads(row["depends_on_json"])
        new_status = (
            _require_non_empty(status, "status")
            if status is not None
            else row["status"]
        )

        input_schema = json.loads(row["input_schema_json"])
        new_version = expected_version + 1
        now = utc_now_iso()
        new_checksum = self._compute_schema_checksum(
            schema_id=clean_id,
            tenant_id=clean_tenant,
            tool_name=row["tool_name"],
            schema_version=row["schema_version"],
            input_schema=input_schema,
            required_capability=new_cap,
            requires_hitl=new_hitl,
            depends_on=new_deps,
            status=new_status,
            version=new_version,
            updated_at=now,
        )

        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b11_f12_tool_schemas
                SET required_capability = ?,
                    requires_hitl = ?,
                    depends_on_json = ?,
                    status = ?,
                    version = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_cap,
                    1 if new_hitl else 0,
                    canonical_json(new_deps),
                    new_status,
                    new_version,
                    new_checksum,
                    now,
                    clean_id,
                    clean_tenant,
                    expected_version,
                ),
            )
            conn.commit()
            if cur.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM svd_b11_f12_tool_schemas WHERE id = ? AND tenant_id = ?",
                    (clean_id, clean_tenant),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else expected_version
                raise OptimisticLockError(
                    f"Tool schema '{clean_id}' version conflict during update",
                    current_version=latest_version,
                )

        result = {
            "id": clean_id,
            "tenant_id": clean_tenant,
            "tool_name": row["tool_name"],
            "schema_version": row["schema_version"],
            "input_schema": input_schema,
            "required_capability": new_cap,
            "requires_hitl": new_hitl,
            "depends_on": new_deps,
            "status": new_status,
            "version": new_version,
            "audit_checksum": new_checksum,
            "created_at": row["created_at"],
            "updated_at": now,
        }
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F12_FEATURE_CODE,
            operation="update_tool_schema",
            units=1.0,
            metadata={"schema_id": clean_id, "version": new_version},
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F12_EVENT_TYPE,
            source=F12_EVENT_SOURCE,
            subject=clean_id,
            data={
                "action": "tool_schema.updated",
                "schema_id": clean_id,
                "version": new_version,
                "status": new_status,
            },
        )
        return result

    def delete_tool_schema(
        self,
        tenant_id: str,
        actor_id: str,
        schema_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_id = _require_non_empty(schema_id, "schema_id")

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT id, version FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Tool schema '{clean_id}' not found for tenant '{clean_tenant}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Tool schema '{clean_id}' version conflict: expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )
            cur = conn.execute(
                """
                DELETE FROM svd_b11_f12_tool_schemas
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (clean_id, clean_tenant, expected_version),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Tool schema '{clean_id}' version conflict during delete",
                    current_version=current_version,
                )

        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F12_FEATURE_CODE,
            operation="delete_tool_schema",
            units=1.0,
            metadata={"schema_id": clean_id},
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F12_EVENT_TYPE,
            source=F12_EVENT_SOURCE,
            subject=clean_id,
            data={"action": "tool_schema.deleted", "schema_id": clean_id},
        )
        return {
            "id": clean_id,
            "tenant_id": clean_tenant,
            "deleted": True,
            "version": expected_version,
        }

    def invoke_tool(
        self,
        tenant_id: str,
        actor_id: str,
        schema_id: str,
        *,
        arguments: dict[str, Any],
        capability_token: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_schema_id = _require_non_empty(schema_id, "schema_id")
        if not isinstance(capability_token, str):
            raise DomainValidationError(
                "Capability token denied", code="CAPABILITY_DENIED"
            )

        with self._db.connect() as conn:
            schema_row = conn.execute(
                """
                SELECT * FROM svd_b11_f12_tool_schemas
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_schema_id),
            ).fetchone()
        if schema_row is None:
            raise ResourceNotFoundError(
                f"Tool schema '{clean_schema_id}' not found for tenant '{clean_tenant}'"
            )

        input_schema = json.loads(schema_row["input_schema_json"])
        _validate_arguments(input_schema, arguments)

        expected_token = self.mint_capability_token(
            clean_tenant, schema_row["required_capability"]
        )
        if not hmac.compare_digest(expected_token, capability_token):
            raise DomainValidationError(
                f"Capability token denied for capability '{schema_row['required_capability']}'",
                code="CAPABILITY_DENIED",
            )

        token_hash = sha256_hex(capability_token.encode("utf-8"))
        idem_payload = {
            "schema_id": clean_schema_id,
            "arguments": arguments,
            "capability_token_hash": token_hash,
        }
        hit = self._shared.check_idempotency(
            tenant_id=clean_tenant,
            scope="f12.invoke_tool",
            idempotency_key=idempotency_key,
            payload=idem_payload,
        )
        if hit is not None:
            return hit.response

        tool_name = schema_row["tool_name"]
        requires_hitl = bool(schema_row["requires_hitl"])
        if requires_hitl:
            approval_status = "pending_approval"
            status = "pending_approval"
            result_obj: dict[str, Any] = {
                "status": "awaiting_hitl_approval",
                "tool_name": tool_name,
            }
        else:
            approval_status = "auto_approved"
            status = "executed"
            result_obj = {
                "status": "executed",
                "tool_name": tool_name,
                "echo": arguments,
            }

        invocation_id = f"mcp_inv_{secrets.token_hex(12)}"
        now = utc_now_iso()
        version = 1
        checksum = self._compute_invocation_checksum(
            invocation_id=invocation_id,
            tool_schema_id=clean_schema_id,
            tenant_id=clean_tenant,
            tool_name=tool_name,
            arguments=arguments,
            capability_token_hash=token_hash,
            approval_status=approval_status,
            approved_by=None,
            status=status,
            version=version,
            result=result_obj,
            updated_at=now,
        )

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_mcp_tool_invocations_f12 (
                    id, tool_schema_id, tenant_id, actor_id, tool_name,
                    arguments_json, capability_token_hash, approval_status,
                    approved_by, result_json, status, version, audit_checksum,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    invocation_id,
                    clean_schema_id,
                    clean_tenant,
                    clean_actor,
                    tool_name,
                    canonical_json(arguments),
                    token_hash,
                    approval_status,
                    None,
                    canonical_json(result_obj),
                    status,
                    version,
                    checksum,
                    now,
                    now,
                ),
            )
            conn.commit()

        response = {
            "id": invocation_id,
            "tool_schema_id": clean_schema_id,
            "tenant_id": clean_tenant,
            "tool_name": tool_name,
            "arguments": arguments,
            "approval_status": approval_status,
            "approved_by": None,
            "status": status,
            "version": version,
            "audit_checksum": checksum,
            "result": result_obj,
            "created_at": now,
            "updated_at": now,
        }
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F12_FEATURE_CODE,
            operation="invoke_tool",
            units=1.0,
            metadata={
                "invocation_id": invocation_id,
                "schema_id": clean_schema_id,
                "tool_name": tool_name,
                "approval_status": approval_status,
            },
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F12_EVENT_TYPE,
            source=F12_EVENT_SOURCE,
            subject=invocation_id,
            data={
                "action": "tool_invocation.created",
                "invocation_id": invocation_id,
                "schema_id": clean_schema_id,
                "tool_name": tool_name,
                "approval_status": approval_status,
                "status": status,
            },
        )
        self._shared.save_idempotency(
            tenant_id=clean_tenant,
            scope="f12.invoke_tool",
            idempotency_key=idempotency_key,
            payload=idem_payload,
            response=response,
            status_code=201,
        )
        return response

    def approve_invocation(
        self,
        tenant_id: str,
        actor_id: str,
        invocation_id: str,
        *,
        expected_version: int,
        decision: str,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_inv_id = _require_non_empty(invocation_id, "invocation_id")
        clean_decision = _require_non_empty(decision, "decision").lower()
        if clean_decision not in _ALLOWED_APPROVAL_DECISIONS:
            raise DomainValidationError(
                "decision must be 'approved' or 'rejected'",
                code="INVALID_DECISION",
            )

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_mcp_tool_invocations_f12
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_inv_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Tool invocation '{clean_inv_id}' not found for tenant '{clean_tenant}'"
            )

        current_version = int(row["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Tool invocation '{clean_inv_id}' version conflict: expected {expected_version}, got {current_version}",
                current_version=current_version,
            )
        if row["approval_status"] != "pending_approval":
            raise DomainValidationError(
                f"Invocation '{clean_inv_id}' cannot transition from '{row['approval_status']}'",
                code="INVALID_STATE_TRANSITION",
            )

        arguments = json.loads(row["arguments_json"])
        tool_name = row["tool_name"]
        new_status = "executed" if clean_decision == "approved" else "rejected"
        if clean_decision == "approved":
            new_result: dict[str, Any] = {
                "status": "executed",
                "tool_name": tool_name,
                "echo": arguments,
            }
        else:
            new_result = {
                "status": "rejected",
                "tool_name": tool_name,
            }

        new_version = expected_version + 1
        now = utc_now_iso()
        new_checksum = self._compute_invocation_checksum(
            invocation_id=clean_inv_id,
            tool_schema_id=row["tool_schema_id"],
            tenant_id=clean_tenant,
            tool_name=tool_name,
            arguments=arguments,
            capability_token_hash=row["capability_token_hash"],
            approval_status=clean_decision,
            approved_by=clean_actor,
            status=new_status,
            version=new_version,
            result=new_result,
            updated_at=now,
        )

        with self._db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE supervideodownloader_mcp_tool_invocations_f12
                SET approval_status = ?,
                    approved_by = ?,
                    result_json = ?,
                    status = ?,
                    version = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    clean_decision,
                    clean_actor,
                    canonical_json(new_result),
                    new_status,
                    new_version,
                    new_checksum,
                    now,
                    clean_inv_id,
                    clean_tenant,
                    expected_version,
                ),
            )
            conn.commit()
            if cur.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM supervideodownloader_mcp_tool_invocations_f12 WHERE id = ? AND tenant_id = ?",
                    (clean_inv_id, clean_tenant),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else expected_version
                raise OptimisticLockError(
                    f"Tool invocation '{clean_inv_id}' version conflict during approval",
                    current_version=latest_version,
                )

        response = {
            "id": clean_inv_id,
            "tool_schema_id": row["tool_schema_id"],
            "tenant_id": clean_tenant,
            "tool_name": tool_name,
            "arguments": arguments,
            "approval_status": clean_decision,
            "approved_by": clean_actor,
            "status": new_status,
            "version": new_version,
            "audit_checksum": new_checksum,
            "result": new_result,
            "created_at": row["created_at"],
            "updated_at": now,
        }
        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F12_FEATURE_CODE,
            operation="approve_invocation",
            units=1.0,
            metadata={
                "invocation_id": clean_inv_id,
                "decision": clean_decision,
                "version": new_version,
            },
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F12_EVENT_TYPE,
            source=F12_EVENT_SOURCE,
            subject=clean_inv_id,
            data={
                "action": f"tool_invocation.{clean_decision}",
                "invocation_id": clean_inv_id,
                "decision": clean_decision,
                "status": new_status,
                "version": new_version,
            },
        )
        return response

    def list_invocations(
        self, tenant_id: str, schema_id: str | None = None
    ) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self._db.connect() as conn:
            if schema_id is not None:
                clean_schema_id = _require_non_empty(schema_id, "schema_id")
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_mcp_tool_invocations_f12
                    WHERE tenant_id = ? AND tool_schema_id = ?
                    ORDER BY created_at DESC
                    """,
                    (clean_tenant, clean_schema_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_mcp_tool_invocations_f12
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (clean_tenant,),
                ).fetchall()
        return [self._row_to_invocation(row) for row in rows]
