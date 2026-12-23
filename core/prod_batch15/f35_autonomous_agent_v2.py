"""F35 bounded, explicit local product-status reviews; no autonomous actions."""

from __future__ import annotations

import json
import secrets
import sqlite3
from decimal import Decimal, InvalidOperation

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
CHECKS = {
    "f01_status_summary": "supervideodownloader_core_f01_state_f01",
    "f02_status_summary": "supervideodownloader_core_f02_state_f02",
}
STATUSES = frozenset(
    {
        "queued",
        "running",
        "paused",
        "completed",
        "failed",
        "cancelled",
        "degraded",
        "retrying",
        "verifying",
        "downloading",
    }
)
REVIEW_STATES = frozenset({"review_pending", "review_complete", "review_cancelled"})
MAX_ROWS = 10000


def _budget(value):
    if type(value) not in (int, float):
        raise DomainValidationError("Invalid advisory budget.")
    try:
        amount = Decimal(str(value))
        if (
            not amount.is_finite()
            or not 0 <= amount <= 100
            or amount * 1000000 != (amount * 1000000).to_integral_value()
        ):
            raise DomainValidationError(
                "Advisory budget must be 0–100 USD in whole microdollars."
            )
        return float(amount)
    except InvalidOperation as exc:
        raise DomainValidationError("Invalid advisory budget.") from exc


def _label(value):
    if (
        not isinstance(value, str)
        or not 1 <= len(value.strip()) <= 2048
        or any(
            (ord(c) < 32 and c not in "\t\n") or 0xD800 <= ord(c) <= 0xDFFF
            for c in value
        )
    ):
        raise DomainValidationError("Invalid review label.")
    return value.strip()


def _key(scope, key):
    if key is None:
        return None
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise DomainValidationError("Invalid replay key.")
    return scope + ":" + key


def _digest(doc):
    return sha256_hex(
        canonical_json({k: v for k, v in doc.items() if k != "state_sha256"}).encode()
    )


def _read_status(conn, tenant_id, check):
    table = CHECKS[check]  # only compile-time trusted table names
    try:
        rows = conn.execute(
            f"SELECT status FROM {table} WHERE tenant_id=? LIMIT ?",
            (tenant_id, MAX_ROWS + 1),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        raise DomainValidationError(
            "Required local product schema is unavailable."
        ) from exc
    if len(rows) > MAX_ROWS:
        return {
            "source": check,
            "truncated": True,
            "counts": None,
            "observed_at": utc_now_iso(),
            "release_authoritative": False,
        }
    counts = {}
    for row in rows:
        status = row["status"] if row["status"] in STATUSES else "other"
        counts[status] = counts.get(status, 0) + 1
    return {
        "source": check,
        "truncated": False,
        "counts": counts,
        "observed_at": utc_now_iso(),
        "release_authoritative": False,
    }


class AutonomousDomainAgentV2Service:
    """Review checklist only; every check is explicitly requested by its owner."""

    FEATURE_CODE = FEATURE_CODE
    CLOUDEVENT_TYPE = CLOUDEVENT_TYPE

    def __init__(self, db: Batch15SqliteDatabase):
        self._db = db

    def _raw(self, conn, tenant_id, run_id):
        row = conn.execute(
            f"SELECT * FROM {RUNS_TABLE} WHERE tenant_id=? AND run_id=?",
            (tenant_id, run_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Review not found.")
        doc = dict(row)
        doc["traces"] = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM {TRACES_TABLE} WHERE tenant_id=? AND run_id=? ORDER BY step_index,trace_id LIMIT 21",
                (tenant_id, run_id),
            )
        ]
        return doc

    def _validated(self, doc):
        if doc["status"] not in REVIEW_STATES or _digest(doc) != doc["state_sha256"]:
            raise DomainValidationError(
                "Review is legacy or failed local integrity validation."
            )
        try:
            plan = json.loads(doc["plan_json"])
        except (ValueError, RecursionError) as exc:
            raise DomainValidationError("Invalid review plan.") from exc
        if (
            not isinstance(plan, list)
            or not 1 <= len(plan) <= 2
            or any(not isinstance(c, str) or c not in CHECKS for c in plan)
            or len(set(plan)) != len(plan)
            or doc["cost_spent_usd"] != 0
            or not 0 <= doc["steps_executed"] <= len(plan) <= doc["max_steps"] <= 20
            or len(doc["traces"]) != doc["steps_executed"]
        ):
            raise DomainValidationError("Invalid review state.")
        for i, trace in enumerate(doc["traces"]):
            if (
                trace["step_index"] != i + 1
                or trace["action_name"] != plan[i]
                or trace["step_cost_usd"] != 0
            ):
                raise DomainValidationError("Invalid review trace.")
        return plan

    def _public(self, doc):
        valid = doc["status"] in REVIEW_STATES
        if valid:
            plan = self._validated(doc)
            traces = [
                {
                    "step_index": t["step_index"],
                    "action_name": t["action_name"],
                    "observation": json.loads(t["observation"]),
                    "step_cost_usd": 0,
                    "created_at": t["created_at"],
                }
                for t in doc["traces"]
            ]
        else:
            plan = []
            traces = []
        return {
            **{
                k: doc[k]
                for k in (
                    "run_id",
                    "tenant_id",
                    "actor_id",
                    "goal",
                    "max_steps",
                    "max_cost_usd",
                    "version",
                    "created_at",
                    "updated_at",
                    "state_sha256",
                )
            },
            "status": doc["status"] if valid else "legacy_unverified",
            "plan": plan,
            "traces": traces,
            "review_steps_completed": len(traces),
            "steps_executed": 0,
            "cost_spent_usd": 0 if valid else None,
            "autonomous_execution_enabled": False,
            "budget_authorizes_spend": False,
            "external_model_called": False,
            "external_actions_executed": False,
            "release_authoritative": False,
        }

    def _seal(self, conn, tenant_id, run_id):
        doc = self._raw(conn, tenant_id, run_id)
        conn.execute(
            f"UPDATE {RUNS_TABLE} SET state_sha256=? WHERE tenant_id=? AND run_id=?",
            (_digest(doc), tenant_id, run_id),
        )
        return self._public(self._raw(conn, tenant_id, run_id))

    def list_runs(self, tenant_id: str):
        self._db.enforce_guards(tenant_id)
        with self._db.use_connection() as conn:
            conn.execute("BEGIN")
            return [
                self._public(self._raw(conn, tenant_id, row["run_id"]))
                for row in conn.execute(
                    f"SELECT run_id FROM {RUNS_TABLE} WHERE tenant_id=? ORDER BY created_at DESC LIMIT 256",
                    (tenant_id,),
                )
            ]

    def get_run(self, tenant_id: str, run_id: str):
        self._db.enforce_guards(tenant_id)
        with self._db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._public(self._raw(conn, tenant_id, run_id))

    def get_owned_run(self, tenant_id: str, actor_id: str, run_id: str):
        self._db.enforce_guards(tenant_id)
        with self._db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._public(self._owned(conn, tenant_id, actor_id, run_id))

    def _owned(self, conn, tenant_id, actor_id, run_id):
        doc = self._raw(conn, tenant_id, run_id)
        if doc["actor_id"] != actor_id:
            raise ResourceNotFoundError("Review not found.")
        return doc

    def _version(self, doc, expected_version):
        if type(expected_version) is not int or doc["version"] != expected_version:
            raise OptimisticLockError(
                "Review version mismatch.", current_version=doc["version"]
            )

    def _event(self, conn, tenant_id, actor_id, run_id, action, doc):
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation=action,
            resource_id=run_id,
            units=1,
            unit_type="local_review_metadata",
            connection=conn,
        )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=run_id,
            data={"action": action, "version": doc["version"], "status": doc["status"]},
            connection=conn,
        )

    def start_run(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        goal: str,
        plan: list[str],
        max_steps: int = 10,
        max_cost_usd: float = 0,
        idempotency_key: str | None = None,
    ):
        self._db.enforce_guards(tenant_id)
        goal = _label(goal)
        if (
            not isinstance(actor_id, str)
            or not actor_id.strip()
            or len(actor_id) > 128
            or not isinstance(plan, list)
            or not 1 <= len(plan) <= 2
            or any(not isinstance(c, str) or c not in CHECKS for c in plan)
            or len(set(plan)) != len(plan)
            or type(max_steps) is not int
            or not len(plan) <= max_steps <= 20
        ):
            raise DomainValidationError(
                "Only explicit bounded local product checks are supported."
            )
        budget = _budget(max_cost_usd)
        key = _key("start", idempotency_key)
        payload = {
            "actor_id": actor_id,
            "goal": goal,
            "plan": plan,
            "max_steps": max_steps,
            "max_cost_usd": budget,
        }
        with self._db.transaction() as conn:
            cached = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                return cached[0], self._public(
                    self._owned(conn, tenant_id, actor_id, cached[1]["run_id"])
                )
            run_id = "run_" + secrets.token_hex(12)
            now = utc_now_iso()
            conn.execute(
                f"""INSERT INTO {RUNS_TABLE}(run_id,tenant_id,actor_id,goal,max_steps,max_cost_usd,steps_executed,cost_spent_usd,plan_json,state_sha256,status,version,created_at,updated_at)
            VALUES (?,?,?,?,?,?,0,0,?,'','review_pending',1,?,?)""",
                (
                    run_id,
                    tenant_id,
                    actor_id,
                    goal,
                    max_steps,
                    budget,
                    canonical_json(plan),
                    now,
                    now,
                ),
            )
            doc = self._seal(conn, tenant_id, run_id)
            self._event(conn, tenant_id, actor_id, run_id, "review.created", doc)
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=201,
                response_payload={"run_id": run_id},
                connection=conn,
            )
            return 201, doc

    def record_step(self, **_kwargs):
        raise DomainValidationError(
            "Caller-supplied observations are not execution evidence. Request an explicit local review."
        )

    def review_next(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        run_id: str,
        expected_version: int,
        idempotency_key: str | None = None,
    ):
        self._db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Explicit version required.")
        key = _key("review", idempotency_key)
        payload = {"actor_id": actor_id, "run_id": run_id, "version": expected_version}
        with self._db.transaction() as conn:
            raw = self._owned(conn, tenant_id, actor_id, run_id)
            plan = self._validated(raw)
            if raw["status"] != "review_pending":
                raise DomainValidationError("Review is not pending.")
            cached = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                if cached[1]["version"] != raw["version"]:
                    raise OptimisticLockError(
                        "Review receipt superseded.", current_version=raw["version"]
                    )
                return self._public(raw)
            self._version(raw, expected_version)
            index = raw["steps_executed"]
            if index >= len(plan):
                raise DomainValidationError("Every planned check is already recorded.")
            obs = _read_status(conn, tenant_id, plan[index])
            conn.execute(
                f"""INSERT INTO {TRACES_TABLE}(trace_id,run_id,tenant_id,step_index,action_name,observation,step_cost_usd,created_at)
            VALUES (?,?,?,?,?,?,0,?)""",
                (
                    "trc_" + secrets.token_hex(12),
                    run_id,
                    tenant_id,
                    index + 1,
                    plan[index],
                    canonical_json(obs),
                    utc_now_iso(),
                ),
            )
            conn.execute(
                f"UPDATE {RUNS_TABLE} SET steps_executed=steps_executed+1,version=version+1,updated_at=? WHERE tenant_id=? AND run_id=?",
                (utc_now_iso(), tenant_id, run_id),
            )
            doc = self._seal(conn, tenant_id, run_id)
            self._event(
                conn, tenant_id, actor_id, run_id, "review.local_check_recorded", doc
            )
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=key,
                request_payload=payload,
                status_code=200,
                response_payload={"version": doc["version"]},
                connection=conn,
            )
            return doc

    def _finish(self, tenant_id, actor_id, run_id, expected_version, status):
        self._db.enforce_guards(tenant_id)
        with self._db.transaction() as conn:
            raw = self._owned(conn, tenant_id, actor_id, run_id)
            plan = self._validated(raw)
            self._version(raw, expected_version)
            if (
                raw["status"] != "review_pending"
                or status == "review_complete"
                and raw["steps_executed"] != len(plan)
            ):
                raise DomainValidationError(
                    "Review is not ready for requested transition."
                )
            conn.execute(
                f"UPDATE {RUNS_TABLE} SET status=?,version=version+1,updated_at=? WHERE tenant_id=? AND run_id=?",
                (status, utc_now_iso(), tenant_id, run_id),
            )
            doc = self._seal(conn, tenant_id, run_id)
            self._event(conn, tenant_id, actor_id, run_id, status, doc)
            return doc

    def complete_run(
        self, *, tenant_id: str, actor_id: str, run_id: str, expected_version: int
    ):
        return self._finish(
            tenant_id, actor_id, run_id, expected_version, "review_complete"
        )

    def cancel_run(
        self, *, tenant_id: str, actor_id: str, run_id: str, expected_version: int
    ):
        return self._finish(
            tenant_id, actor_id, run_id, expected_version, "review_cancelled"
        )

    def delete_run(
        self, *, tenant_id: str, actor_id: str, run_id: str, expected_version: int
    ):
        self._db.enforce_guards(tenant_id)
        with self._db.transaction() as conn:
            raw = self._owned(conn, tenant_id, actor_id, run_id)
            self._version(raw, expected_version)
            deleted = conn.execute(
                f"SELECT COUNT(*) FROM {TRACES_TABLE} WHERE tenant_id=? AND run_id=?",
                (tenant_id, run_id),
            ).fetchone()[0]
            conn.execute(
                f"DELETE FROM {RUNS_TABLE} WHERE tenant_id=? AND run_id=?",
                (tenant_id, run_id),
            )
            self._event(conn, tenant_id, actor_id, run_id, "review.deleted", raw)
            return {
                "deleted": True,
                "run_id": run_id,
                "tenant_id": tenant_id,
                "deleted_traces": deleted,
            }
