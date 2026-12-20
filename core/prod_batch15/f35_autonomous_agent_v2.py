"""R13-F35: Self-Optimizing Autonomous Domain Agent v2 service."""

from __future__ import annotations

import json
import math
import secrets
import sqlite3
from typing import Any

from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F35"
CLOUDEVENT_TYPE = "com.aether.r13.self_optimizing_autonomous_domain_agent_v2.v1"

RUNS_TABLE = "supervideodownloader_autonomous_agent_runs_f35"
TRACES_TABLE = "supervideodownloader_agent_step_traces_f35"


def _row_to_run(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "run_id": row["run_id"],
        "tenant_id": row["tenant_id"],
        "actor_id": row["actor_id"],
        "goal": row["goal"],
        "max_steps": int(row["max_steps"]),
        "max_cost_usd": float(row["max_cost_usd"]),
        "steps_executed": int(row["steps_executed"]),
        "cost_spent_usd": float(row["cost_spent_usd"]),
        "plan": json.loads(row["plan_json"]),
        "state_sha256": row["state_sha256"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_trace(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "trace_id": row["trace_id"],
        "run_id": row["run_id"],
        "tenant_id": row["tenant_id"],
        "step_index": int(row["step_index"]),
        "action_name": row["action_name"],
        "observation": row["observation"],
        "step_cost_usd": float(row["step_cost_usd"]),
        "created_at": row["created_at"],
    }


def _compute_state_sha256(
    *,
    prev_hash: str,
    goal: str,
    plan: list[str],
    steps_executed: int,
    cost_spent_usd: float,
    status: str,
    last_action: str | None = None,
    last_observation: str | None = None,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "goal": goal,
        "plan": plan,
        "steps_executed": steps_executed,
        "cost_spent_usd": round(cost_spent_usd, 6),
        "status": status,
        "last_action": last_action,
        "last_observation": last_observation,
    }
    return sha256_hex(canonical_json(payload).encode("utf-8"))


class AutonomousDomainAgentV2Service:
    """Service managing bounded, auditable autonomous domain agent runs (R13-F35)."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self._db = db

    def _fetch_run_row(
        self, conn: sqlite3.Connection, tenant_id: str, run_id: str
    ) -> sqlite3.Row:
        row = conn.execute(
            f"""
            SELECT * FROM {RUNS_TABLE}
            WHERE tenant_id = ? AND run_id = ?
            """,
            (tenant_id, run_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Agent run '{run_id}' not found for tenant '{tenant_id}'."
            )
        return row

    def _fetch_run_with_traces(
        self, conn: sqlite3.Connection, tenant_id: str, run_id: str
    ) -> dict[str, Any]:
        run_row = self._fetch_run_row(conn, tenant_id, run_id)
        trace_rows = conn.execute(
            f"""
            SELECT * FROM {TRACES_TABLE}
            WHERE tenant_id = ? AND run_id = ?
            ORDER BY step_index ASC
            """,
            (tenant_id, run_id),
        ).fetchall()
        result = _row_to_run(run_row)
        result["traces"] = [_row_to_trace(r) for r in trace_rows]
        return result

    def _assert_expected_version(self, row: sqlite3.Row, expected_version: int) -> None:
        current_version = int(row["version"])
        if current_version != expected_version:
            raise OptimisticLockError(
                f"Stale version for run '{row['run_id']}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

    def list_runs(self, tenant_id: str) -> list[dict[str, Any]]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {RUNS_TABLE}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, run_id DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_run(r) for r in rows]

    def get_run(self, tenant_id: str, run_id: str) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            return self._fetch_run_with_traces(conn, tenant_id, run_id)

    def start_run(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        goal: str,
        plan: list[str],
        max_steps: int = 10,
        max_cost_usd: float = 1.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.enforce_guards(tenant_id)

        cleaned_goal = goal.strip() if isinstance(goal, str) else ""
        if not cleaned_goal:
            raise DomainValidationError(
                "goal must be a non-empty string.",
                code="INVALID_AGENT_GOAL",
            )

        if not isinstance(plan, list) or not plan:
            raise DomainValidationError(
                "plan must be a non-empty list of steps.",
                code="INVALID_AGENT_PLAN",
            )
        cleaned_plan = [
            step.strip() for step in plan if isinstance(step, str) and step.strip()
        ]
        if len(cleaned_plan) != len(plan):
            raise DomainValidationError(
                "plan steps must be non-empty strings.",
                code="INVALID_AGENT_PLAN",
            )

        if (
            isinstance(max_steps, bool)
            or not isinstance(max_steps, int)
            or not (1 <= max_steps <= 20)
        ):
            raise DomainValidationError(
                "max_steps must be an integer between 1 and 20.",
                code="INVALID_MAX_STEPS",
            )

        if (
            isinstance(max_cost_usd, bool)
            or not isinstance(max_cost_usd, (int, float))
            or not math.isfinite(max_cost_usd)
            or not (0.0 < float(max_cost_usd) <= 100.0)
        ):
            raise DomainValidationError(
                "max_cost_usd must be a finite number strictly greater than 0 and at most 100.0.",
                code="INVALID_MAX_COST",
            )

        request_payload = {
            "goal": cleaned_goal,
            "plan": cleaned_plan,
            "max_steps": max_steps,
            "max_cost_usd": float(max_cost_usd),
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        run_id = f"run_{secrets.token_hex(12)}"
        now = utc_now_iso()
        state_sha256 = _compute_state_sha256(
            prev_hash="0" * 64,
            goal=cleaned_goal,
            plan=cleaned_plan,
            steps_executed=0,
            cost_spent_usd=0.0,
            status="running",
        )

        with self._db.connect() as conn:
            conn.execute(
                f"""
                INSERT INTO {RUNS_TABLE} (
                    run_id, tenant_id, actor_id, goal, max_steps, max_cost_usd,
                    steps_executed, cost_spent_usd, plan_json, state_sha256,
                    status, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0.0, ?, ?, 'running', 1, ?, ?)
                """,
                (
                    run_id,
                    tenant_id,
                    actor_id,
                    cleaned_goal,
                    max_steps,
                    float(max_cost_usd),
                    canonical_json(cleaned_plan),
                    state_sha256,
                    now,
                    now,
                ),
            )
            result = self._fetch_run_with_traces(conn, tenant_id, run_id)

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="agent.run.started",
            resource_id=run_id,
            units=1.0,
            unit_type="run",
            metadata={"max_steps": max_steps, "max_cost_usd": float(max_cost_usd)},
        )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"agent_runs/{run_id}",
            data={
                "action": "started",
                "run_id": run_id,
                "status": "running",
                "max_steps": max_steps,
                "max_cost_usd": float(max_cost_usd),
                "state_sha256": state_sha256,
            },
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def record_step(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        run_id: str,
        action_name: str,
        observation: str,
        step_cost_usd: float,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        cleaned_action = action_name.strip() if isinstance(action_name, str) else ""
        if not cleaned_action:
            raise DomainValidationError(
                "action_name must be a non-empty string.",
                code="INVALID_ACTION_NAME",
            )
        if not isinstance(observation, str) or not observation.strip():
            raise DomainValidationError(
                "observation must be a non-empty string.",
                code="INVALID_OBSERVATION",
            )
        if (
            isinstance(step_cost_usd, bool)
            or not isinstance(step_cost_usd, (int, float))
            or not math.isfinite(step_cost_usd)
            or float(step_cost_usd) < 0.0
        ):
            raise DomainValidationError(
                "step_cost_usd must be a finite non-negative number.",
                code="INVALID_STEP_COST",
            )

        cleaned_observation = observation.strip()
        cost = float(step_cost_usd)
        now = utc_now_iso()
        budget_exceeded_msg: str | None = None
        new_state_hash = ""
        next_steps = 0
        next_cost = 0.0
        trace_id = f"trc_{secrets.token_hex(12)}"
        result: dict[str, Any] = {}

        with self._db.connect() as conn:
            row = self._fetch_run_row(conn, tenant_id, run_id)
            self._assert_expected_version(row, expected_version)

            if row["status"] != "running":
                raise DomainValidationError(
                    f"Cannot record step for run '{run_id}' with status '{row['status']}'.",
                    code="AGENT_RUN_NOT_RUNNING",
                )

            current_steps = int(row["steps_executed"])
            current_cost = float(row["cost_spent_usd"])
            max_steps = int(row["max_steps"])
            max_cost = float(row["max_cost_usd"])
            plan = json.loads(row["plan_json"])

            next_steps = current_steps + 1
            next_cost = round(current_cost + cost, 6)

            if next_steps > max_steps or next_cost > max_cost:
                halted_hash = _compute_state_sha256(
                    prev_hash=row["state_sha256"],
                    goal=row["goal"],
                    plan=plan,
                    steps_executed=current_steps,
                    cost_spent_usd=current_cost,
                    status="budget_halted",
                    last_action=cleaned_action,
                    last_observation="budget_exceeded",
                )
                cursor = conn.execute(
                    f"""
                    UPDATE {RUNS_TABLE}
                    SET status = 'budget_halted',
                        state_sha256 = ?,
                        version = version + 1,
                        updated_at = ?
                    WHERE tenant_id = ? AND run_id = ? AND version = ?
                    """,
                    (halted_hash, now, tenant_id, run_id, expected_version),
                )
                if cursor.rowcount == 0:
                    latest = self._fetch_run_row(conn, tenant_id, run_id)
                    raise OptimisticLockError(
                        f"Stale version for run '{run_id}'.",
                        current_version=int(latest["version"]),
                    )
                new_state_hash = halted_hash
                budget_exceeded_msg = (
                    f"Agent run '{run_id}' exceeded budget "
                    f"(steps {next_steps}/{max_steps}, cost {next_cost:.6f}/{max_cost:.6f} USD)."
                )
            else:
                new_state_hash = _compute_state_sha256(
                    prev_hash=row["state_sha256"],
                    goal=row["goal"],
                    plan=plan,
                    steps_executed=next_steps,
                    cost_spent_usd=next_cost,
                    status="running",
                    last_action=cleaned_action,
                    last_observation=cleaned_observation,
                )
                cursor = conn.execute(
                    f"""
                    UPDATE {RUNS_TABLE}
                    SET steps_executed = ?,
                        cost_spent_usd = ?,
                        state_sha256 = ?,
                        version = version + 1,
                        updated_at = ?
                    WHERE tenant_id = ? AND run_id = ? AND version = ?
                    """,
                    (
                        next_steps,
                        next_cost,
                        new_state_hash,
                        now,
                        tenant_id,
                        run_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount == 0:
                    latest = self._fetch_run_row(conn, tenant_id, run_id)
                    raise OptimisticLockError(
                        f"Stale version for run '{run_id}'.",
                        current_version=int(latest["version"]),
                    )
                conn.execute(
                    f"""
                    INSERT INTO {TRACES_TABLE} (
                        trace_id, run_id, tenant_id, step_index,
                        action_name, observation, step_cost_usd, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        trace_id,
                        run_id,
                        tenant_id,
                        next_steps,
                        cleaned_action,
                        cleaned_observation,
                        cost,
                        now,
                    ),
                )
                result = self._fetch_run_with_traces(conn, tenant_id, run_id)

        if budget_exceeded_msg is not None:
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                operation="agent.run.budget_halted",
                resource_id=run_id,
                units=1.0,
                unit_type="halt",
                metadata={
                    "attempted_action": cleaned_action,
                    "attempted_cost_usd": cost,
                    "state_sha256": new_state_hash,
                },
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=self.FEATURE_CODE,
                event_type=self.CLOUDEVENT_TYPE,
                subject=f"agent_runs/{run_id}",
                data={
                    "action": "budget_halted",
                    "run_id": run_id,
                    "status": "budget_halted",
                    "attempted_action": cleaned_action,
                    "attempted_cost_usd": cost,
                    "state_sha256": new_state_hash,
                },
            )
            raise DomainValidationError(
                budget_exceeded_msg,
                code="AGENT_BUDGET_EXCEEDED",
            )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="agent.step.recorded",
            resource_id=run_id,
            units=cost,
            unit_type="usd",
            metadata={
                "trace_id": trace_id,
                "step_index": next_steps,
                "action_name": cleaned_action,
            },
        )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"agent_runs/{run_id}",
            data={
                "action": "step_recorded",
                "run_id": run_id,
                "trace_id": trace_id,
                "step_index": next_steps,
                "action_name": cleaned_action,
                "step_cost_usd": cost,
                "cost_spent_usd": next_cost,
                "state_sha256": new_state_hash,
            },
        )
        return result

    def complete_run(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        run_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)
        now = utc_now_iso()

        with self._db.connect() as conn:
            row = self._fetch_run_row(conn, tenant_id, run_id)
            self._assert_expected_version(row, expected_version)

            if row["status"] != "running":
                raise DomainValidationError(
                    f"Cannot complete run '{run_id}' with status '{row['status']}'.",
                    code="AGENT_RUN_NOT_RUNNING",
                )

            completed_hash = _compute_state_sha256(
                prev_hash=row["state_sha256"],
                goal=row["goal"],
                plan=json.loads(row["plan_json"]),
                steps_executed=int(row["steps_executed"]),
                cost_spent_usd=float(row["cost_spent_usd"]),
                status="completed",
            )
            cursor = conn.execute(
                f"""
                UPDATE {RUNS_TABLE}
                SET status = 'completed',
                    state_sha256 = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND run_id = ? AND version = ?
                """,
                (completed_hash, now, tenant_id, run_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = self._fetch_run_row(conn, tenant_id, run_id)
                raise OptimisticLockError(
                    f"Stale version for run '{run_id}'.",
                    current_version=int(latest["version"]),
                )
            result = self._fetch_run_with_traces(conn, tenant_id, run_id)

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="agent.run.completed",
            resource_id=run_id,
            units=1.0,
            unit_type="run",
            metadata={
                "steps_executed": result["steps_executed"],
                "cost_spent_usd": result["cost_spent_usd"],
            },
        )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"agent_runs/{run_id}",
            data={
                "action": "completed",
                "run_id": run_id,
                "status": "completed",
                "steps_executed": result["steps_executed"],
                "cost_spent_usd": result["cost_spent_usd"],
                "state_sha256": result["state_sha256"],
            },
        )
        return result

    def delete_run(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        run_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        with self._db.connect() as conn:
            row = self._fetch_run_row(conn, tenant_id, run_id)
            self._assert_expected_version(row, expected_version)

            trace_count_row = conn.execute(
                f"""
                SELECT COUNT(*) AS cnt FROM {TRACES_TABLE}
                WHERE tenant_id = ? AND run_id = ?
                """,
                (tenant_id, run_id),
            ).fetchone()
            deleted_traces = int(trace_count_row["cnt"]) if trace_count_row else 0

            cursor = conn.execute(
                f"""
                DELETE FROM {RUNS_TABLE}
                WHERE tenant_id = ? AND run_id = ? AND version = ?
                """,
                (tenant_id, run_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = self._fetch_run_row(conn, tenant_id, run_id)
                raise OptimisticLockError(
                    f"Stale version for run '{run_id}'.",
                    current_version=int(latest["version"]),
                )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="agent.run.deleted",
            resource_id=run_id,
            units=1.0,
            unit_type="run",
            metadata={"deleted_traces": deleted_traces},
        )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"agent_runs/{run_id}",
            data={
                "action": "deleted",
                "run_id": run_id,
                "deleted_traces": deleted_traces,
            },
        )
        return {
            "deleted": True,
            "run_id": run_id,
            "tenant_id": tenant_id,
            "deleted_traces": deleted_traces,
        }
