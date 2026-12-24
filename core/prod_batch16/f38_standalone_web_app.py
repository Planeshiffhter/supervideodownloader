"""R13-F38: private local web workspace profile and status overview."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from urllib.parse import urlsplit

from .repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_CODE = "R13-F38"
CLOUDEVENT_TYPE = "com.aether.r13.standalone_web_application.v1"
TABLE_NAME = "supervideodownloader_web_app_profiles_f38"
ALLOWED_THEME_MODES = frozenset({"dark", "light", "system"})
MODULES = ("queue", "feeds", "storage", "rpc", "settings")
STRICT_CSP_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
CSP_DIGEST = sha256_hex(STRICT_CSP_POLICY.encode())


def origin(value):
    """Only an inert declared HTTPS origin; never dereferenced."""
    if (
        not isinstance(value, str)
        or len(value) > 253
        or any(ord(c) < 33 or ord(c) > 126 for c in value)
    ):
        raise DomainValidationError("Invalid declared origin.")
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in {None, 443}
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or "?" in value
            or "#" in value
        ):
            raise ValueError()
        host = parsed.hostname.lower()
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,63}", host)
            or ".." in host
            or any(
                len(label) > 63 or label.startswith("-") or label.endswith("-")
                for label in host.split(".")
            )
        ):
            raise ValueError()
        return validate_public_https_url("https://" + host, field_name="base_url")
    except ValueError as exc:
        raise DomainValidationError(
            "Only a plain declared HTTPS DNS origin is allowed."
        ) from exc


def theme(value):
    if not isinstance(value, str) or value not in ALLOWED_THEME_MODES:
        raise DomainValidationError("Invalid theme.")
    return value


def modules(value):
    if value is None:
        return []
    if (
        not isinstance(value, list)
        or len(value) > len(MODULES)
        or any(not isinstance(v, str) or v not in MODULES for v in value)
        or len(set(value)) != len(value)
    ):
        raise DomainValidationError("Invalid module labels.")
    return [m for m in MODULES if m in value]


def document(row):
    status = row["status"]
    result = {
        k: row[k]
        for k in (
            "profile_id",
            "tenant_id",
            "actor_id",
            "app_name",
            "version",
            "created_at",
            "updated_at",
        )
    }
    try:
        if status != "local_profile" or row["csp_policy_sha256"] != CSP_DIGEST:
            raise ValueError()
        result.update(
            base_url=origin(row["base_url"]),
            theme_mode=theme(row["theme_mode"]),
            enabled_modules=modules(json.loads(row["enabled_modules_json"])),
            csp_policy_sha256=CSP_DIGEST,
            status="local_profile",
        )
    except (DomainValidationError, ValueError, TypeError):
        result.update(
            base_url=None,
            theme_mode="system",
            enabled_modules=[],
            csp_policy_sha256=None,
            status="legacy_unverified",
        )
    result.update(deployment_verified=False, declared_origin_only=True)
    return result


class StandaloneWebAppService:
    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch16SqliteDatabase):
        self.db = db

    @staticmethod
    def _find(conn, tenant, ident, actor=None):
        row = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? AND profile_id=?",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Profile not found.")
        return row

    def list_profiles(self, tenant_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? ORDER BY created_at DESC,profile_id LIMIT 256",
                (tenant_id,),
            ).fetchall()
        return [document(row) for row in rows]

    def get_profile(self, tenant_id, profile_id, actor_id=None):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return document(self._find(conn, tenant_id, profile_id, actor_id))

    def _record(self, conn, tenant, actor, ident, action):
        self.db.append_usage_ledger(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            operation=action,
            resource_id=ident,
            units=1.0,
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=ident,
            data={"action": action},
            connection=conn,
        )

    def create_profile(
        self,
        *,
        tenant_id,
        actor_id,
        app_name,
        base_url,
        theme_mode="dark",
        enabled_modules=None,
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(app_name, str)
            or not 1 <= len(app_name.strip()) <= 120
            or any(not c.isprintable() for c in app_name)
        ):
            raise DomainValidationError("Invalid app name.")
        name = app_name.strip()
        base = origin(base_url)
        mode = theme(theme_mode)
        selected = modules(enabled_modules)
        fp = dict(
            operation="create",
            actor_id=actor_id,
            app_name=name,
            base_url=base,
            theme_mode=mode,
            enabled_modules=selected,
        )
        ident = "wap_" + secrets.token_hex(12)
        now = utc_now_iso()
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                connection=conn,
            )
            if cached:
                current = document(
                    self._find(conn, tenant_id, cached[1]["profile_id"], actor_id)
                )
                if (
                    current["status"] != "local_profile"
                    or current["version"] != cached[1]["version"]
                ):
                    raise DomainValidationError(
                        "Original profile version is no longer current."
                    )
                return cached
            try:
                conn.execute(
                    f"INSERT INTO {TABLE_NAME} (profile_id,tenant_id,actor_id,app_name,base_url,theme_mode,csp_policy_sha256,enabled_modules_json,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,'local_profile',1,?,?)",
                    (
                        ident,
                        tenant_id,
                        actor_id,
                        name,
                        base,
                        mode,
                        CSP_DIGEST,
                        canonical_json(selected),
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError("Duplicate app name.") from exc
            self._record(conn, tenant_id, actor_id, ident, "profile.created")
            doc = document(self._find(conn, tenant_id, ident, actor_id))
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=fp,
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return 201, doc

    def update_profile(
        self,
        *,
        tenant_id,
        actor_id,
        profile_id,
        expected_version,
        theme_mode=None,
        enabled_modules=None,
    ):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, profile_id, actor_id)
            current = document(row)
            if current["status"] != "local_profile":
                raise DomainValidationError("Legacy profile must be reviewed.")
            if (
                type(expected_version) is not int
                or current["version"] != expected_version
            ):
                raise OptimisticLockError(
                    "Version mismatch.", current_version=current["version"]
                )
            mode = (
                theme(theme_mode) if theme_mode is not None else current["theme_mode"]
            )
            selected = (
                modules(enabled_modules)
                if enabled_modules is not None
                else current["enabled_modules"]
            )
            if mode == current["theme_mode"] and selected == current["enabled_modules"]:
                return current
            conn.execute(
                f"UPDATE {TABLE_NAME} SET theme_mode=?,enabled_modules_json=?,version=version+1,updated_at=? WHERE tenant_id=? AND profile_id=?",
                (mode, canonical_json(selected), utc_now_iso(), tenant_id, profile_id),
            )
            self._record(conn, tenant_id, actor_id, profile_id, "profile.updated")
            return document(self._find(conn, tenant_id, profile_id, actor_id))

    def delete_profile(self, *, tenant_id, actor_id, profile_id, expected_version):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, profile_id, actor_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Version mismatch.", current_version=row["version"]
                )
            conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE tenant_id=? AND profile_id=?",
                (tenant_id, profile_id),
            )
            self._record(conn, tenant_id, actor_id, profile_id, "profile.deleted")
        return {
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "deleted": True,
            "version": expected_version,
        }

    def bootstrap(self, *, tenant_id, actor_id, profile_id):
        """Read one owned profile and bounded local queue state in a consistent snapshot."""
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            doc = document(self._find(conn, tenant_id, profile_id, actor_id))
            if doc["status"] != "local_profile":
                raise DomainValidationError("Legacy profile must be reviewed.")
            queues = {}
            if "queue" in doc["enabled_modules"]:
                for kind, table in (
                    ("transfer", "supervideodownloader_core_f01_state_f01"),
                    ("fetch", "supervideodownloader_core_f02_state_f02"),
                ):
                    exists = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (table,),
                    ).fetchone()
                    if not exists:
                        queues[kind] = {"available": False}
                        continue
                    rows = conn.execute(
                        f"SELECT status FROM {table} WHERE tenant_id=? LIMIT 10001",
                        (tenant_id,),
                    ).fetchall()
                    if len(rows) > 10000:
                        queues[kind] = {
                            "available": True,
                            "truncated": True,
                            "counts": None,
                        }
                        continue
                    counts = {}
                    for row in rows:
                        status = (
                            row["status"]
                            if row["status"]
                            in {
                                "queued",
                                "running",
                                "paused",
                                "completed",
                                "failed",
                                "cancelled",
                                "pending",
                                "active",
                                "created",
                            }
                            else "other"
                        )
                        counts[status] = counts.get(status, 0) + 1
                    queues[kind] = {
                        "available": True,
                        "truncated": False,
                        "counts": counts,
                    }
            return {
                "profile": doc,
                "queue": queues,
                "queue_basis": "local_persisted_status_only",
                "module_runtime": {
                    "queue": "local_status" if queues else "disabled",
                    "settings": "local_preferences",
                    "feeds": "unavailable",
                    "storage": "unavailable",
                    "rpc": "unavailable",
                },
                "standalone_shell": True,
                "hosted_verified": False,
            }
