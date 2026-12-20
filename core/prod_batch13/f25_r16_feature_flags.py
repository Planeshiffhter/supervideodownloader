"""R13-F25: R16 Feature Flags & Controlled Rollout SDK (SHA-256 Sticky Bucketing + Prerequisite DAG Guard)."""

from __future__ import annotations

import hashlib
import json
import secrets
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
            WHERE tenant_id = ?
            """,
            (tenant_id,),
        ).fetchall()
        return {r["flag_key"]: json.loads(r["prerequisites_json"]) for r in rows}

    def list_flags(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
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
        with self.db.connect() as conn:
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
        key = flag_key.strip()
        if not key:
            raise DomainValidationError("flag_key must be a non-empty string.")
        if not (0.0 <= rollout_pct <= 100.0):
            raise DomainValidationError("rollout_pct must be between 0.0 and 100.0.")
        var_list = variants if variants is not None else ["control", "treatment"]
        if not isinstance(var_list, list) or len(var_list) < 2:
            raise DomainValidationError(
                "variants must be a list of at least 2 variant names."
            )
        prereq_list = [p.strip() for p in (prerequisites or []) if p.strip()]

        payload_fp = {
            "flag_key": key,
            "description": description,
            "enabled": enabled,
            "kill_switch": kill_switch,
            "rollout_pct": rollout_pct,
            "variants": var_list,
            "prerequisites": prereq_list,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        flag_id = f"flg_{secrets.token_hex(10)}"
        flag_salt = (salt or secrets.token_hex(8)).strip()
        now = utc_now_iso()

        with self.db.connect() as conn:
            graph = self._load_prereq_graph(conn, tenant_id)
            check_dag_acyclic(graph, node=key, dependencies=prereq_list)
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
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_flag",
            resource_id=flag_id,
            units=1.0,
            metadata={"flag_key": key, "rollout_pct": rollout_pct},
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=flag_id,
            data={"action": "flag.created", "flag_id": flag_id, "flag_key": key},
        )
        doc = self.get_flag(tenant_id, flag_id)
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
        if rollout_pct is not None and not (0.0 <= rollout_pct <= 100.0):
            raise DomainValidationError("rollout_pct must be between 0.0 and 100.0.")

        now = utc_now_iso()
        with self.db.connect() as conn:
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
                else [p.strip() for p in prerequisites if p.strip()]
            )
            graph = self._load_prereq_graph(conn, tenant_id)
            check_dag_acyclic(graph, node=row["flag_key"], dependencies=new_prereqs)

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
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="update_flag",
            resource_id=flag_id,
            units=1.0,
        )
        return self.get_flag(tenant_id, flag_id)

    def evaluate_flag(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        flag_id: str,
        subject_id: str,
    ) -> dict[str, Any]:
        """Deterministically evaluate a feature flag for a subject and persist exposure."""
        self.db.enforce_guards(tenant_id)
        subj = subject_id.strip()
        if not subj:
            raise DomainValidationError("subject_id must be a non-empty string.")

        with self.db.connect() as conn:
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
            variants: list[str] = json.loads(row["variants_json"])
            prereqs: list[str] = json.loads(row["prerequisites_json"])
            bucket = compute_sticky_bucket(
                tenant_id=tenant_id,
                flag_key=row["flag_key"],
                subject_id=subj,
                salt=row["salt"],
            )

            prereq_blocked = False
            for p_key in prereqs:
                p_row = conn.execute(
                    """
                    SELECT enabled, kill_switch FROM supervideodownloader_feature_flags_f25
                    WHERE tenant_id = ? AND flag_key = ?
                    """,
                    (tenant_id, p_key),
                ).fetchone()
                if p_row is None or not p_row["enabled"] or p_row["kill_switch"]:
                    prereq_blocked = True
                    break

            if row["kill_switch"]:
                assigned = variants[0]
                reason = "kill_switch_active"
            elif not row["enabled"]:
                assigned = variants[0]
                reason = "flag_disabled"
            elif prereq_blocked:
                assigned = variants[0]
                reason = "prerequisite_unmet"
            elif bucket < float(row["rollout_pct"]):
                treatment_pool = variants[1:]
                idx = int(bucket * 100) % len(treatment_pool)
                assigned = treatment_pool[idx]
                reason = "sticky_rollout_match"
            else:
                assigned = variants[0]
                reason = "rollout_control"

            now = utc_now_iso()
            assignment_id = f"asg_{secrets.token_hex(10)}"
            conn.execute(
                """
                INSERT INTO supervideodownloader_experiment_assignments_f25 (
                    assignment_id, flag_id, tenant_id, flag_key, subject_id,
                    bucket_value, assigned_variant, matched_reason, evaluated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, flag_id, subject_id) DO UPDATE SET
                    bucket_value = excluded.bucket_value,
                    assigned_variant = excluded.assigned_variant,
                    matched_reason = excluded.matched_reason,
                    evaluated_at = excluded.evaluated_at
                """,
                (
                    assignment_id,
                    flag_id,
                    tenant_id,
                    row["flag_key"],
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
            metadata={"subject_id": subj, "variant": assigned, "reason": reason},
        )
        return {
            "flag_id": flag_id,
            "flag_key": row["flag_key"],
            "tenant_id": tenant_id,
            "subject_id": subj,
            "bucket_value": bucket,
            "assigned_variant": assigned,
            "matched_reason": reason,
            "evaluated_at": now,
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
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_feature_flags_f25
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
            conn.execute(
                """
                DELETE FROM supervideodownloader_feature_flags_f25
                WHERE tenant_id = ? AND flag_id = ?
                """,
                (tenant_id, flag_id),
            )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_flag",
            resource_id=flag_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=flag_id,
            data={"action": "flag.deleted", "flag_id": flag_id},
        )
        return {"deleted": True, "flag_id": flag_id, "cloudevent": event}
