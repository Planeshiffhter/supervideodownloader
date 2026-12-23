"""R13-F25: R16 Feature Flags & Controlled Rollout SDK (SHA-256 Sticky Bucketing + Prerequisite DAG Guard)."""

from __future__ import annotations

import hashlib
import json
import secrets
import re
import math
from contextlib import closing
from typing import Any

from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    check_dag_acyclic,
    utc_now_iso,
)

FEATURE_CODE = "R13-F25"
CLOUDEVENT_TYPE = "com.aether.r13.r16_feature_flags_controlled_rollout_sdk.v1"


def compute_sticky_bucket(
    *, tenant_id: str, flag_key: str, subject_id: str, salt: str
) -> float:
    """Deterministic sticky bucketing in [0.00, 99.99] using standard SHA-256."""
    digest = hashlib.sha256(
        f"{tenant_id}:{flag_key}:{subject_id}:{salt}".encode()
    ).digest()
    bucket_int = int.from_bytes(digest[:8], "big") % 10_000
    return round(bucket_int / 100.0, 2)


MAX_FLAGS = 256


def _key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        raise DomainValidationError("A bounded flag or variant identifier is required.")
    return value


def _percentage(value):
    if (
        type(value) not in (int, float)
        or not 0 <= value <= 100
        or not math.isfinite(value)
    ):
        raise DomainValidationError("rollout_pct must be finite and between 0 and 100.")
    return float(value)


def _boolean(value):
    if type(value) is not bool:
        raise DomainValidationError("Flag switches must be booleans.")
    return value


def _names(value, minimum, maximum):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise DomainValidationError("Invalid identifier list length.")
    checked = [_key(x) for x in value]
    if len(set(checked)) != len(checked):
        raise DomainValidationError("Duplicate identifiers are not allowed.")
    return checked


class FeatureFlagsRolloutService:
    """Live SQLite service for R13-F25 feature flags, sticky rollouts, kill-switches, and prerequisite DAG checks."""

    def __init__(self, db: Batch13SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_flag(row: Any) -> dict[str, Any]:
        return {
            "flag_id": row["flag_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "flag_key": row["flag_key"],
            "description": row["description"],
            "enabled": bool(row["enabled"]),
            "kill_switch": bool(row["kill_switch"]),
            "rollout_pct": float(row["rollout_pct"]),
            "variants": json.loads(row["variants_json"]),
            "salt": row["salt"],
            "prerequisites": json.loads(row["prerequisites_json"]),
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _load_prereq_graph(self, conn: Any, tenant_id: str) -> dict[str, list[str]]:
        rows = conn.execute(
            """
            SELECT flag_key, prerequisites_json
            FROM supervideodownloader_feature_flags_f25
            WHERE tenant_id = ? LIMIT 257
            """,
            (tenant_id,),
        ).fetchall()
        if len(rows) > MAX_FLAGS:
            raise DomainValidationError("Tenant flag limit exceeded.")
        return {
            r["flag_key"]: _names(json.loads(r["prerequisites_json"]), 0, 32)
            for r in rows
        }

    def list_flags(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ?
                ORDER BY flag_key ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_flag(r) for r in rows]

    def get_flag(self, tenant_id: str, flag_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Feature flag '{flag_id}' not found for tenant '{tenant_id}'."
                )
            assign_count = conn.execute(
                """
                SELECT COUNT(*) FROM supervideodownloader_experiment_assignments_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            ).fetchone()[0]
        doc = self._row_to_flag(row)
        doc["assignment_count"] = int(assign_count)
        return doc

    def create_flag(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        flag_key: str,
        description: str = "",
        enabled: bool = True,
        kill_switch: bool = False,
        rollout_pct: float = 50.0,
        variants: list[str] | None = None,
        prerequisites: list[str] | None = None,
        salt: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        key = _key(flag_key)
        if not isinstance(description, str) or len(description) > 2048:
            raise DomainValidationError("Invalid flag description.")
        rollout_pct = _percentage(rollout_pct)
        _boolean(enabled)
        _boolean(kill_switch)
        var_list = _names(
            variants if variants is not None else ["control", "treatment"], 2, 16
        )
        prereq_list = _names(prerequisites if prerequisites is not None else [], 0, 32)
        if salt is not None:
            _key(salt)

        payload_fp = {
            "operation": "flag.create",
            "actor_id": actor_id,
            "salt": salt,
            "flag_key": key,
            "description": description,
            "enabled": enabled,
            "kill_switch": kill_switch,
            "rollout_pct": rollout_pct,
            "variants": var_list,
            "prerequisites": prereq_list,
        }
        flag_id = f"flg_{secrets.token_hex(10)}"
        flag_salt = (salt or secrets.token_hex(8)).strip()
        now = utc_now_iso()

        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
                connection=conn,
            )
            if cached is not None:
                if not conn.execute(
                    "SELECT 1 FROM supervideodownloader_feature_flags_f25 WHERE tenant_id=? AND flag_id=?",
                    (tenant_id, cached[1]["flag_id"]),
                ).fetchone():
                    raise ResourceNotFoundError("Flag no longer exists.")
                return cached
            graph = self._load_prereq_graph(conn, tenant_id)
            if len(graph) >= MAX_FLAGS:
                raise DomainValidationError("Tenant flag limit exceeded.")
            check_dag_acyclic(graph, node=key, dependencies=prereq_list)
            if any(p not in graph for p in prereq_list):
                raise DomainValidationError(
                    "A prerequisite does not exist in this tenant."
                )
            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_feature_flags_f25 (
                        flag_id, tenant_id, actor_id, flag_key, description,
                        enabled, kill_switch, rollout_pct, variants_json,
                        salt, prerequisites_json, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        flag_id,
                        tenant_id,
                        actor_id,
                        key,
                        description,
                        1 if enabled else 0,
                        1 if kill_switch else 0,
                        float(rollout_pct),
                        canonical_json(var_list),
                        flag_salt,
                        canonical_json(prereq_list),
                        now,
                        now,
                    ),
                )
            except Exception as exc:
                if "UNIQUE constraint failed" in str(exc):
                    raise DomainValidationError(
                        f"flag_key '{key}' already exists for tenant '{tenant_id}'.",
                        code="DUPLICATE_FLAG_KEY",
                    ) from exc
                raise

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="create_flag",
                resource_id=flag_id,
                units=1.0,
                metadata={"flag_key": key, "rollout_pct": rollout_pct},
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=flag_id,
                data={"action": "flag.created", "flag_id": flag_id, "flag_key": key},
            )
            doc = self._row_to_flag(
                conn.execute(
                    "SELECT * FROM supervideodownloader_feature_flags_f25 WHERE tenant_id=? AND flag_id=?",
                    (tenant_id, flag_id),
                ).fetchone()
            )
            doc["assignment_count"] = 0
            doc["cloudevent"] = event
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
                status_code=201,
                response_payload=doc,
            )
        return 201, doc

    def update_flag(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        flag_id: str,
        expected_version: int,
        enabled: bool | None = None,
        kill_switch: bool | None = None,
        rollout_pct: float | None = None,
        prerequisites: list[str] | None = None,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        if rollout_pct is not None:
            rollout_pct = _percentage(rollout_pct)
        for switch in (enabled, kill_switch):
            if switch is not None:
                _boolean(switch)
        if prerequisites is not None:
            prerequisites = _names(prerequisites, 0, 32)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Invalid expected version.")

        now = utc_now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Feature flag '{flag_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Flag version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )

            new_enabled = (
                int(row["enabled"]) if enabled is None else (1 if enabled else 0)
            )
            new_kill = (
                int(row["kill_switch"])
                if kill_switch is None
                else (1 if kill_switch else 0)
            )
            new_pct = (
                float(row["rollout_pct"]) if rollout_pct is None else float(rollout_pct)
            )
            new_prereqs = (
                json.loads(row["prerequisites_json"])
                if prerequisites is None
                else prerequisites
            )
            graph = self._load_prereq_graph(conn, tenant_id)
            check_dag_acyclic(graph, node=row["flag_key"], dependencies=new_prereqs)

            if any(p not in graph for p in new_prereqs):
                raise DomainValidationError(
                    "A prerequisite does not exist in this tenant."
                )
            conn.execute(
                """
                UPDATE supervideodownloader_feature_flags_f25
                SET enabled = ?, kill_switch = ?, rollout_pct = ?,
                    prerequisites_json = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (
                    new_enabled,
                    new_kill,
                    new_pct,
                    canonical_json(new_prereqs),
                    now,
                    tenant_id,
                    flag_id,
                ),
            )

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="update_flag",
                resource_id=flag_id,
                units=1.0,
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=flag_id,
                data={"action": "flag.updated", "version": cur_ver + 1},
                connection=conn,
            )
            doc = self._row_to_flag(
                conn.execute(
                    "SELECT * FROM supervideodownloader_feature_flags_f25 WHERE tenant_id=? AND flag_id=?",
                    (tenant_id, flag_id),
                ).fetchone()
            )
            doc["assignment_count"] = conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_experiment_assignments_f25 WHERE tenant_id=? AND flag_id=?",
                (tenant_id, flag_id),
            ).fetchone()[0]
            return doc

    def evaluate_flag(
        self, *, tenant_id: str, actor_id: str, flag_id: str, subject_id: str
    ) -> dict[str, Any]:
        """Evaluate the same subject through a single bounded, consistent DAG snapshot."""
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(subject_id, str)
            or not subject_id.strip()
            or len(subject_id) > 256
        ):
            raise DomainValidationError("Invalid subject identifier.")
        subj = subject_id
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM supervideodownloader_feature_flags_f25 WHERE tenant_id=? LIMIT 257",
                (tenant_id,),
            ).fetchall()
            if len(rows) > MAX_FLAGS:
                raise DomainValidationError("Tenant flag limit exceeded.")
            by_key = {r["flag_key"]: r for r in rows}
            root = next((r for r in rows if r["flag_id"] == flag_id), None)
            if root is None:
                raise ResourceNotFoundError("Flag not found.")
            memo = {}
            visiting = set()

            def decision(key):
                if key in memo:
                    return memo[key]
                if key in visiting or key not in by_key:
                    return False, None, None, "prerequisite_unmet"
                row = by_key[key]
                visiting.add(key)
                try:
                    variants = _names(json.loads(row["variants_json"]), 2, 16)
                    prerequisites = _names(json.loads(row["prerequisites_json"]), 0, 32)
                    pct = _percentage(row["rollout_pct"])
                    bucket = compute_sticky_bucket(
                        tenant_id=tenant_id,
                        flag_key=key,
                        subject_id=subj,
                        salt=row["salt"],
                    )
                    if row["kill_switch"] != 0:
                        result = False, variants[0], bucket, "kill_switch_active"
                    elif row["enabled"] != 1:
                        result = False, variants[0], bucket, "flag_disabled"
                    elif not all(decision(dep)[0] for dep in prerequisites):
                        result = False, variants[0], bucket, "prerequisite_unmet"
                    elif bucket < pct:
                        result = (
                            True,
                            variants[1 + round(bucket * 100) % (len(variants) - 1)],
                            bucket,
                            "sticky_rollout_match",
                        )
                    else:
                        result = False, variants[0], bucket, "rollout_control"
                    memo[key] = result
                    return result
                finally:
                    visiting.remove(key)

            eligible, assigned, bucket, reason = decision(root["flag_key"])
            existing = conn.execute(
                "SELECT * FROM supervideodownloader_experiment_assignments_f25 WHERE tenant_id=? AND flag_id=? AND subject_id=?",
                (tenant_id, flag_id, subj),
            ).fetchone()
            unchanged = existing is not None and (
                existing["assigned_variant"],
                existing["bucket_value"],
                existing["matched_reason"],
            ) == (assigned, bucket, reason)
            now = existing["evaluated_at"] if unchanged else utc_now_iso()
            if not unchanged:
                conn.execute(
                    """INSERT INTO supervideodownloader_experiment_assignments_f25
                    (assignment_id,flag_id,tenant_id,flag_key,subject_id,bucket_value,assigned_variant,matched_reason,evaluated_at)
                    VALUES(?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(tenant_id,flag_id,subject_id) DO UPDATE SET
                    bucket_value=excluded.bucket_value,assigned_variant=excluded.assigned_variant,
                    matched_reason=excluded.matched_reason,evaluated_at=excluded.evaluated_at""",
                    (
                        f"asg_{secrets.token_hex(10)}",
                        flag_id,
                        tenant_id,
                        root["flag_key"],
                        subj,
                        bucket,
                        assigned,
                        reason,
                        now,
                    ),
                )
                self.db.append_usage_ledger(
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    operation="evaluate_flag",
                    resource_id=flag_id,
                    units=1.0,
                    metadata={"variant": assigned, "reason": reason},
                    connection=conn,
                )
            return {
                "flag_id": flag_id,
                "flag_key": root["flag_key"],
                "tenant_id": tenant_id,
                "subject_id": subj,
                "bucket_value": bucket,
                "assigned_variant": assigned,
                "matched_reason": reason,
                "evaluated_at": now,
                "flag_version": root["version"],
                "rollout_eligible": eligible,
                "resource_access_authorized": False,
            }

    def delete_flag(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        flag_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT version, flag_key FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Feature flag '{flag_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Flag version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            graph = self._load_prereq_graph(conn, tenant_id)
            if any(
                row["flag_key"] in deps
                for key, deps in graph.items()
                if key != row["flag_key"]
            ):
                raise DomainValidationError("Flag remains a prerequisite.")
            conn.execute(
                """
                DELETE FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            )

            self.db.append_usage_ledger(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_flag",
                resource_id=flag_id,
                units=1.0,
            )
            event = self.db.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=flag_id,
                data={"action": "flag.deleted", "flag_id": flag_id},
            )
            return {"deleted": True, "flag_id": flag_id, "cloudevent": event}
