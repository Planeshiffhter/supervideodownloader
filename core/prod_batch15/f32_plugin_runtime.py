"""F32 explicitly-reviewed declarative filename preview; no plugin code execution."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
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
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
SEMVER = re.compile(
    r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?"
)
SHA256_RE = re.compile(r"[0-9a-f]{64}")
HOOK = "filename_preview"
CAPABILITY = "transform_filename"


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate field")
        result[k] = v
    return result


def _names(values, *, pattern=None, allowed=None, limit=32):
    if (
        not isinstance(values, list)
        or len(values) > limit
        or any(not isinstance(v, str) for v in values)
        or len(set(values)) != len(values)
    ):
        raise DomainValidationError("Invalid or duplicate manifest list.")
    if pattern is not None and any(not pattern.fullmatch(v) for v in values):
        raise DomainValidationError("Invalid manifest identifier.")
    if allowed is not None and any(v not in allowed for v in values):
        raise DomainValidationError("Unsupported capability.")
    return sorted(values)


def _manifest(doc, raw):
    if (
        not isinstance(raw, bytes)
        or not 1 <= len(raw) <= 4096
        or sha256_hex(raw) != doc["package_sha256"]
    ):
        raise DomainValidationError("Manifest bytes do not match reviewed digest.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DomainValidationError("Invalid declarative manifest.") from exc
    expected = {
        "schema_version": 1,
        "plugin_slug": doc["plugin_slug"],
        "semver": doc["semver"],
        "capabilities": [CAPABILITY],
        "dependencies": [],
        "hooks": {HOOK: "normalize_filename"},
    }
    if (
        not isinstance(value, dict)
        or type(value.get("schema_version")) is not int
        or value != expected
        or doc["capabilities"] != [CAPABILITY]
        or doc["dependencies"]
    ):
        raise DomainValidationError(
            "Only the dependency-free built-in filename preview manifest is supported."
        )
    return raw.decode("utf-8")


def filename_preview(payload):
    if not isinstance(payload, dict) or set(payload) != {"filename"}:
        raise DomainValidationError("Expected one filename field.")
    name = payload["filename"]
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,119}", name)
        or name.endswith((".", " "))
        or ".." in name
    ):
        raise DomainValidationError("Expected a bounded plain filename, not a path.")
    output = re.sub(r"[ _-]+", "-", name.lower())
    if re.fullmatch(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])", output.split(".")[0]):
        raise DomainValidationError("Reserved filename.")
    return output


def _key(scope, key):
    if key is None:
        return None
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise DomainValidationError("Invalid idempotency key.")
    return scope + ":" + key


class SandboxedPluginRuntimeService:
    """Catalog requests and explicit, built-in, inert filename previews."""

    def __init__(self, db: Batch15SqliteDatabase):
        self.db = db

    @staticmethod
    def _row_to_plugin(row):
        doc = dict(row)
        doc["capabilities"] = json.loads(doc.pop("capabilities_json"))
        doc["dependencies"] = json.loads(doc.pop("dependencies_json"))
        if doc["status"] not in ("review_required", "preview_enabled", "disabled"):
            doc["status"] = "review_required"
        doc["plugin_code_executed"] = False
        doc["external_capabilities_granted"] = False
        return doc

    def _get(self, conn, tenant_id, plugin_id):
        row = conn.execute(
            "SELECT * FROM supervideodownloader_installed_extensions_f32 WHERE tenant_id=? AND plugin_id=?",
            (tenant_id, plugin_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Plugin not found.")
        return self._row_to_plugin(row)

    def list_plugins(self, tenant_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return [
                self._row_to_plugin(row)
                for row in conn.execute(
                    "SELECT * FROM supervideodownloader_installed_extensions_f32 WHERE tenant_id=? ORDER BY plugin_slug",
                    (tenant_id,),
                )
            ]

    def get_plugin(self, tenant_id: str, plugin_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return self._get(conn, tenant_id, plugin_id)

    def _graph(self, conn, tenant_id):
        rows = conn.execute(
            "SELECT plugin_slug,dependencies_json FROM supervideodownloader_installed_extensions_f32 WHERE tenant_id=? LIMIT 257",
            (tenant_id,),
        ).fetchall()
        if len(rows) > 256:
            raise DomainValidationError("Plugin catalog is over budget.")
        return {
            row["plugin_slug"]: _names(
                json.loads(row["dependencies_json"]), pattern=SLUG
            )
            for row in rows
        }

    def _event(self, conn, tenant_id, actor_id, operation, resource_id, action):
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=resource_id,
            units=1,
            unit_type="local_catalog_operation",
            connection=conn,
        )
        return self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=resource_id,
            data={"action": action},
            connection=conn,
        )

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
    ):
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(actor_id, str)
            or not actor_id.strip()
            or len(actor_id) > 128
            or not isinstance(plugin_slug, str)
            or not SLUG.fullmatch(plugin_slug)
            or not isinstance(semver, str)
            or not SEMVER.fullmatch(semver)
            or not isinstance(package_sha256, str)
            or not SHA256_RE.fullmatch(package_sha256)
        ):
            raise DomainValidationError("Invalid plugin identity or declared digest.")
        caps = _names(capabilities, allowed=ALLOWED_CAPABILITIES)
        deps = _names([] if dependencies is None else dependencies, pattern=SLUG)
        if not caps:
            raise DomainValidationError("Declare at least one capability.")
        key = _key("install", idempotency_key)
        payload = {
            "actor_id": actor_id,
            "plugin_slug": plugin_slug,
            "semver": semver,
            "capabilities": caps,
            "dependencies": deps,
            "package_sha256": package_sha256,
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
                doc = self._get(conn, tenant_id, cached[1]["plugin_id"])
                if doc["actor_id"] != actor_id:
                    raise ResourceNotFoundError("Plugin not found.")
                return cached[0], doc | {"cloudevent": cached[1]["cloudevent"]}
            graph = self._graph(conn, tenant_id)
            if len(graph) >= 256 or any(dep not in graph for dep in deps):
                raise DomainValidationError(
                    "Unknown dependency or catalog budget exceeded."
                )
            check_dag_acyclic(graph, node=plugin_slug, dependencies=deps)
            plugin_id = "plg_" + secrets.token_hex(10)
            now = utc_now_iso()
            try:
                conn.execute(
                    """INSERT INTO supervideodownloader_installed_extensions_f32
                (plugin_id,tenant_id,actor_id,plugin_slug,semver,capabilities_json,dependencies_json,package_sha256,status,version,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,'review_required',1,?,?)""",
                    (
                        plugin_id,
                        tenant_id,
                        actor_id,
                        plugin_slug,
                        semver,
                        canonical_json(caps),
                        canonical_json(deps),
                        package_sha256,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Plugin already exists or metadata invalid."
                ) from exc
            event = self._event(
                conn,
                tenant_id,
                actor_id,
                "install_plugin",
                plugin_id,
                "plugin.review_requested",
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=201,
                response_payload={"plugin_id": plugin_id, "cloudevent": event},
                connection=conn,
            )
            return 201, self._get(conn, tenant_id, plugin_id) | {"cloudevent": event}

    def _owned(self, conn, tenant_id, actor_id, plugin_id, expected_version=None):
        doc = self._get(conn, tenant_id, plugin_id)
        if doc["actor_id"] != actor_id:
            raise ResourceNotFoundError("Plugin not found.")
        if expected_version is not None and (
            type(expected_version) is not int or expected_version != doc["version"]
        ):
            raise OptimisticLockError(
                "Plugin version mismatch.", current_version=doc["version"]
            )
        return doc

    def approve_manifest(
        self, *, tenant_id, actor_id, plugin_id, manifest_bytes, expected_version
    ):
        self.db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Explicit version required.")
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, plugin_id, expected_version)
            if doc["status"] != "review_required":
                raise DomainValidationError("Only pending manifests can be reviewed.")
            validated = _manifest(doc, manifest_bytes)
            next_version = expected_version + 1
            conn.execute(
                "UPDATE supervideodownloader_installed_extensions_f32 SET status='preview_enabled',version=?,updated_at=? WHERE tenant_id=? AND plugin_id=?",
                (next_version, utc_now_iso(), tenant_id, plugin_id),
            )
            conn.execute(
                "INSERT INTO svd_b15_f32_manifest_reviews (plugin_id,tenant_id,actor_id,plugin_version,manifest_json) VALUES (?,?,?,?,?)",
                (plugin_id, tenant_id, actor_id, next_version, validated),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "approve_manifest",
                plugin_id,
                "plugin.preview_approved",
            )
            return self._get(conn, tenant_id, plugin_id)

    def _reviewed(self, conn, doc):
        if doc["status"] != "preview_enabled":
            raise DomainValidationError("No approved local preview.")
        row = conn.execute(
            "SELECT manifest_json FROM svd_b15_f32_manifest_reviews WHERE tenant_id=? AND plugin_id=? AND actor_id=? AND plugin_version=?",
            (doc["tenant_id"], doc["plugin_id"], doc["actor_id"], doc["version"]),
        ).fetchone()
        if row is None:
            raise DomainValidationError("No matching manifest review.")
        _manifest(doc, row["manifest_json"].encode("utf-8"))

    def invoke_hook(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_id: str,
        hook_name: str,
        requested_capability: str,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
    ):
        self.db.enforce_guards(tenant_id)
        if hook_name != HOOK or requested_capability != CAPABILITY:
            raise DomainValidationError("Only built-in filename preview is permitted.")
        output = filename_preview(payload)
        key = _key("preview", idempotency_key)
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, plugin_id)
            self._reviewed(conn, doc)
            request = {
                "actor_id": actor_id,
                "plugin_id": plugin_id,
                "version": doc["version"],
                "payload": payload,
            }
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=request,
                connection=conn,
            )
            if cached:
                return cached[1]
            inv_id = "inv_" + secrets.token_hex(10)
            digest = sha256_hex(canonical_json(payload).encode())
            conn.execute(
                """INSERT INTO supervideodownloader_plugin_invocations_f32
            (invocation_id,plugin_id,tenant_id,actor_id,hook_name,requested_capability,payload_sha256,result_status,created_at)
            VALUES (?,?,?,?,?,?,?,'previewed',?)""",
                (
                    inv_id,
                    plugin_id,
                    tenant_id,
                    actor_id,
                    HOOK,
                    CAPABILITY,
                    digest,
                    utc_now_iso(),
                ),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "invoke_hook",
                inv_id,
                "plugin.filename_previewed",
            )
            result = {
                "invocation_id": inv_id,
                "plugin_id": plugin_id,
                "hook_name": HOOK,
                "requested_capability": CAPABILITY,
                "payload_sha256": digest,
                "result_status": "previewed",
                "output": output,
                "plugin_code_executed": False,
                "file_changed": False,
            }
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=request,
                status_code=200,
                response_payload=result,
                connection=conn,
            )
            return result

    def disable_plugin(self, *, tenant_id, actor_id, plugin_id, expected_version):
        self.db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Explicit version required.")
        with self.db.transaction() as conn:
            self._owned(conn, tenant_id, actor_id, plugin_id, expected_version)
            conn.execute(
                "UPDATE supervideodownloader_installed_extensions_f32 SET status='disabled',version=version+1,updated_at=? WHERE tenant_id=? AND plugin_id=?",
                (utc_now_iso(), tenant_id, plugin_id),
            )
            conn.execute(
                "DELETE FROM svd_b15_f32_manifest_reviews WHERE tenant_id=? AND plugin_id=?",
                (tenant_id, plugin_id),
            )
            self._event(
                conn,
                tenant_id,
                actor_id,
                "disable_plugin",
                plugin_id,
                "plugin.disabled",
            )
            return self._get(conn, tenant_id, plugin_id)

    def delete_plugin(
        self, *, tenant_id: str, actor_id: str, plugin_id: str, expected_version: int
    ):
        self.db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Explicit version required.")
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, plugin_id, expected_version)
            graph = self._graph(conn, tenant_id)
            if any(doc["plugin_slug"] in deps for deps in graph.values()):
                raise DomainValidationError("Plugin has dependent catalog entries.")
            conn.execute(
                "DELETE FROM supervideodownloader_installed_extensions_f32 WHERE tenant_id=? AND plugin_id=?",
                (tenant_id, plugin_id),
            )
            self._event(
                conn, tenant_id, actor_id, "delete_plugin", plugin_id, "plugin.deleted"
            )
            return {"deleted": True, "plugin_id": plugin_id}
