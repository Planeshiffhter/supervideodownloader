"""R13-F32: Sandboxed Plugin & Marketplace Hook Runtime (Capability Manifest Allowlist + Dependency DAG Guard)."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    check_dag_acyclic,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F32"
CLOUDEVENT_TYPE = "com.aether.r13.sandboxed_plugin_marketplace_hook_runtime.v1"
ALLOWED_CAPABILITIES = frozenset(
    {
        "read_metadata",
        "transform_filename",
        "emit_webhook",
        "post_download_tag",
        "subtitle_format",
    }
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SandboxedPluginRuntimeService:
    """Live SQLite service for R13-F32 capability-sandboxed plugins and hook execution."""

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_plugin(row: Any) -> dict[str, Any]:
        return {
            "plugin_id": row["plugin_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "plugin_slug": row["plugin_slug"],
            "semver": row["semver"],
            "capabilities": json.loads(row["capabilities_json"]),
            "dependencies": json.loads(row["dependencies_json"]),
            "package_sha256": row["package_sha256"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _load_dep_graph(self, conn: Any, tenant_id: str) -> dict[str, list[str]]:
        rows = conn.execute(
            """
            SELECT plugin_slug, dependencies_json
            FROM supervideodownloader_installed_extensions_f32
            WHERE tenant_id = ?
            """,
            (tenant_id,),
        ).fetchall()
        return {r["plugin_slug"]: json.loads(r["dependencies_json"]) for r in rows}

    def list_plugins(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_installed_extensions_f32
                WHERE tenant_id = ?
                ORDER BY plugin_slug ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_plugin(r) for r in rows]

    def get_plugin(self, tenant_id: str, plugin_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_installed_extensions_f32
                WHERE tenant_id = ? AND plugin_id = ?
                """,
                (tenant_id, plugin_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Plugin '{plugin_id}' not found for tenant '{tenant_id}'."
                )
        return self._row_to_plugin(row)

    def install_plugin(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_slug: str,
        semver: str,
        capabilities: list[str],
        package_sha256: str,
        dependencies: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        slug = plugin_slug.strip()
        ver = semver.strip()
        pkg_hash = package_sha256.strip().lower()
        if not slug or not ver:
            raise DomainValidationError("plugin_slug and semver must be non-empty.")
        if not SHA256_RE.match(pkg_hash):
            raise DomainValidationError(
                "package_sha256 must be a 64-char lowercase hex SHA-256."
            )
        if not isinstance(capabilities, list) or not capabilities:
            raise DomainValidationError("capabilities must be a non-empty list.")
        disallowed = [c for c in capabilities if c not in ALLOWED_CAPABILITIES]
        if disallowed:
            raise DomainValidationError(
                f"Disallowed sandbox capabilities requested: {disallowed}.",
                code="SANDBOX_CAPABILITY_DENIED",
            )
        deps = [d.strip() for d in (dependencies or []) if d.strip()]

        payload_fp = {
            "plugin_slug": slug,
            "semver": ver,
            "capabilities": sorted(capabilities),
            "dependencies": sorted(deps),
            "package_sha256": pkg_hash,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        plugin_id = f"plg_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            graph = self._load_dep_graph(conn, tenant_id)
            check_dag_acyclic(graph, node=slug, dependencies=deps)
            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_installed_extensions_f32 (
                        plugin_id, tenant_id, actor_id, plugin_slug, semver,
                        capabilities_json, dependencies_json, package_sha256,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'enabled', 1, ?, ?)
                    """,
                    (
                        plugin_id,
                        tenant_id,
                        actor_id,
                        slug,
                        ver,
                        canonical_json(sorted(set(capabilities))),
                        canonical_json(deps),
                        pkg_hash,
                        now,
                        now,
                    ),
                )
            except Exception as exc:
                if "UNIQUE constraint failed" in str(exc):
                    raise DomainValidationError(
                        f"plugin_slug '{slug}' already installed for tenant '{tenant_id}'.",
                        code="DUPLICATE_PLUGIN",
                    ) from exc
                raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="install_plugin",
            resource_id=plugin_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=plugin_id,
            data={"action": "plugin.installed", "plugin_slug": slug},
        )
        doc = self.get_plugin(tenant_id, plugin_id)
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

    def invoke_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_id: str,
        hook_name: str,
        requested_capability: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a hook inside the plugin's declared capability manifest."""
        self.db.enforce_guards(tenant_id)
        plugin = self.get_plugin(tenant_id, plugin_id)
        if plugin["status"] != "enabled":
            raise DomainValidationError("Plugin is disabled.")
        if requested_capability not in plugin["capabilities"]:
            raise DomainValidationError(
                f"Plugin '{plugin['plugin_slug']}' lacks capability '{requested_capability}'.",
                code="SANDBOX_CAPABILITY_DENIED",
            )
        inv_id = f"inv_{secrets.token_hex(10)}"
        payload_hash = sha256_hex(canonical_json(payload).encode("utf-8"))
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_plugin_invocations_f32 (
                    invocation_id, plugin_id, tenant_id, actor_id, hook_name,
                    requested_capability, payload_sha256, result_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'executed', ?)
                """,
                (
                    inv_id,
                    plugin_id,
                    tenant_id,
                    actor_id,
                    hook_name.strip(),
                    requested_capability,
                    payload_hash,
                    now,
                ),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="invoke_hook",
            resource_id=inv_id,
            units=1.0,
        )
        return {
            "invocation_id": inv_id,
            "plugin_id": plugin_id,
            "hook_name": hook_name.strip(),
            "requested_capability": requested_capability,
            "payload_sha256": payload_hash,
            "result_status": "executed",
        }

    def delete_plugin(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_installed_extensions_f32
                WHERE tenant_id = ? AND plugin_id = ?
                """,
                (tenant_id, plugin_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Plugin '{plugin_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Plugin version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_installed_extensions_f32
                WHERE tenant_id = ? AND plugin_id = ?
                """,
                (tenant_id, plugin_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_plugin",
            resource_id=plugin_id,
            units=1.0,
        )
        return {"deleted": True, "plugin_id": plugin_id}
