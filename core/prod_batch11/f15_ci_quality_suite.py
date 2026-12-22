"""R13-F15: Automated Contract, Load & Regression CI Suite (Batch 11, Tracker #1).

Implements hermetic OpenAPI/contract schema drift detection (breaking vs non-breaking),
property-based IDOR fuzzing matrix verification, latency/coverage budget evaluation,
DAG CI stage dependency validation, HMAC-SHA256 signed quality gate snapshots,
optimistic locking, cascading deletes, per-tenant circuit breakers & rate limiters,
immutable usage ledgers, and CloudEvents 1.0 outbox.
"""

from __future__ import annotations

import json
import hashlib
import math
import secrets
from typing import Any
from contextlib import closing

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
    utc_now_iso,
    validate_dag_acyclic,
)

F15_EVENT_TYPE = "com.aether.r13.automated_contract_load_regression_ci_suite.v1"
F15_SOURCE = "/supervideodownloader/r13-f15/ci-quality-suite"


def _finite_number(value: Any, field: str) -> float:
    if type(value) not in (int, float):
        raise DomainValidationError(f"{field} must be a finite number.")
    try:
        result = float(value)
    except OverflowError as error:
        raise DomainValidationError(f"{field} must be a finite number.") from error
    if not math.isfinite(result):
        raise DomainValidationError(f"{field} must be a finite number.")
    return result


class CiQualitySuiteService:
    """Live SQLite-backed contract drift, IDOR fuzzing, and load regression CI gate service."""

    def __init__(
        self,
        db: Batch11SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = signing_secret
        self._shared = Batch11SharedRepository(db, signing_secret=signing_secret)
        self._limiter = rate_limiter or TenantTokenBucketLimiter()
        self._breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> None:
        self._breaker.assert_closed(tenant_id)
        self._limiter.consume(tenant_id)

    def _validate_stages_dag(self, stages_dag: list[dict[str, Any]]) -> list[str]:
        if not isinstance(stages_dag, list) or not stages_dag:
            raise DomainValidationError(
                "stages_dag must be a non-empty list of stage objects"
            )
        edges: dict[str, list[str]] = {}
        for stage in stages_dag:
            if (
                not isinstance(stage, dict)
                or not isinstance(stage.get("id"), str)
                or not stage["id"].strip()
            ):
                raise DomainValidationError(
                    "Each CI stage must have a non-empty string 'id'"
                )
            deps = stage.get("depends_on", [])
            if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
                raise DomainValidationError(
                    "stage 'depends_on' must be a list of stage IDs"
                )
            stage_id = stage["id"].strip()
            if stage_id in edges or any(not dep.strip() for dep in deps):
                raise DomainValidationError("Duplicate stage or empty dependency.")
            edges[stage_id] = [d.strip() for d in deps]
        if any(dep not in edges for deps in edges.values() for dep in deps):
            raise DomainValidationError("CI stage references unknown dependency.")
        return validate_dag_acyclic(edges, context="ci_stages")

    def _row_to_suite(self, row: Any) -> dict[str, Any]:
        stages = json.loads(row["stages_dag_json"])
        edges = {s["id"]: s.get("depends_on", []) for s in stages}
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "suite_name": row["suite_name"],
            "contract_version": row["contract_version"],
            "p95_budget_ms": float(row["p95_budget_ms"]),
            "min_coverage_pct": float(row["min_coverage_pct"]),
            "stages_dag": stages,
            "topo_order": validate_dag_acyclic(edges, context="ci_stages")
            if edges
            else [],
            "last_verdict": row["last_verdict"],
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_suite(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        suite_name: str,
        contract_version: str,
        p95_budget_ms: float = 180.0,
        min_coverage_pct: float = 85.0,
        stages_dag: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        if not isinstance(suite_name, str) or not suite_name.strip():
            raise DomainValidationError("suite_name must be a non-empty string")
        if not isinstance(contract_version, str) or not contract_version.strip():
            raise DomainValidationError("contract_version must be a non-empty string")
        if _finite_number(p95_budget_ms, "p95_budget_ms") <= 0.0:
            raise DomainValidationError("p95_budget_ms must be > 0")
        if not (0.0 <= _finite_number(min_coverage_pct, "min_coverage_pct") <= 100.0):
            raise DomainValidationError("min_coverage_pct must be in [0, 100]")

        resolved_stages = (
            stages_dag
            if stages_dag is not None
            else [
                {"id": "lint", "depends_on": []},
                {"id": "contract_diff", "depends_on": ["lint"]},
                {"id": "idor_fuzz", "depends_on": ["contract_diff"]},
                {"id": "load_gate", "depends_on": ["idor_fuzz"]},
            ]
        )
        topo_order = self._validate_stages_dag(resolved_stages)

        req_payload = {
            "suite_name": suite_name.strip(),
            "contract_version": contract_version.strip(),
            "p95_budget_ms": float(p95_budget_ms),
            "min_coverage_pct": float(min_coverage_pct),
            "stages_dag": resolved_stages,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f15:create_suite",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response

            suite_id = f"cis_{secrets.token_hex(12)}"
            now = utc_now_iso()
            checksum = hmac_sha256_hex(
                self._signing_secret,
                canonical_json(
                    {
                        "id": suite_id,
                        "tenant_id": tenant_id,
                        "version": 1,
                        **req_payload,
                    }
                ),
            )
            conn.execute(
                """
                INSERT INTO supervideodownloader_ci_quality_snapshots_f15
                    (id, tenant_id, actor_id, suite_name, contract_version, p95_budget_ms,
                     min_coverage_pct, stages_dag_json, last_verdict, status, version,
                     audit_checksum, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'active', 1, ?, ?, ?, ?)
                """,
                (
                    suite_id,
                    tenant_id,
                    actor_id,
                    req_payload["suite_name"],
                    req_payload["contract_version"],
                    req_payload["p95_budget_ms"],
                    req_payload["min_coverage_pct"],
                    canonical_json(resolved_stages),
                    checksum,
                    canonical_json({"topo_order": topo_order}),
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()

            result = self._row_to_suite(row)
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f15:create_suite",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F15",
                operation="create_suite",
                units=1.0,
                cost_micro_usd=100,
                metadata={"suite_id": suite_id},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F15_EVENT_TYPE,
                source=F15_SOURCE,
                subject=suite_id,
                data={
                    "action": "ci_suite_created",
                    "suite_id": suite_id,
                    "suite_name": req_payload["suite_name"],
                },
            )
            self._breaker.record_success(tenant_id)
            return result

    def list_suites(self, tenant_id: str) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_ci_quality_snapshots_f15
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_suite(r) for r in rows]

    def get_suite(self, tenant_id: str, suite_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"CI suite '{suite_id}' not found")
        return self._row_to_suite(row)

    def update_suite(
        self,
        tenant_id: str,
        actor_id: str,
        suite_id: str,
        *,
        expected_version: int,
        p95_budget_ms: float | None = None,
        min_coverage_pct: float | None = None,
        stages_dag: list[dict[str, Any]] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"CI suite '{suite_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on CI suite '{suite_id}'",
                    current_version=current_version,
                )
            new_p95 = (
                float(row["p95_budget_ms"])
                if p95_budget_ms is None
                else _finite_number(p95_budget_ms, "p95_budget_ms")
            )
            new_cov = (
                float(row["min_coverage_pct"])
                if min_coverage_pct is None
                else _finite_number(min_coverage_pct, "min_coverage_pct")
            )
            new_stages = (
                json.loads(row["stages_dag_json"]) if stages_dag is None else stages_dag
            )
            new_status = row["status"] if status is None else status
            if new_p95 <= 0.0:
                raise DomainValidationError("p95_budget_ms must be > 0")
            if not (0.0 <= new_cov <= 100.0):
                raise DomainValidationError("min_coverage_pct must be in [0, 100]")
            if new_status not in {"active", "archived"}:
                raise DomainValidationError("status must be 'active' or 'archived'")
            self._validate_stages_dag(new_stages)

            next_version = current_version + 1
            now = utc_now_iso()
            checksum = hmac_sha256_hex(
                self._signing_secret,
                canonical_json(
                    {
                        "id": suite_id,
                        "tenant_id": tenant_id,
                        "version": next_version,
                        "p95_budget_ms": new_p95,
                        "min_coverage_pct": new_cov,
                        "status": new_status,
                    }
                ),
            )
            cur = conn.execute(
                """
                UPDATE supervideodownloader_ci_quality_snapshots_f15
                SET p95_budget_ms = ?, min_coverage_pct = ?, stages_dag_json = ?,
                    status = ?, version = ?, audit_checksum = ?, updated_at = ?, last_verdict = 'pending'
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_p95,
                    new_cov,
                    canonical_json(new_stages),
                    new_status,
                    next_version,
                    checksum,
                    now,
                    suite_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update on CI suite '{suite_id}'",
                    current_version=current_version,
                )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
        return self._row_to_suite(updated)

    def delete_suite(
        self, tenant_id: str, actor_id: str, suite_id: str, *, expected_version: int
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                "SELECT version FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"CI suite '{suite_id}' not found")
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict deleting CI suite '{suite_id}'",
                    current_version=current_version,
                )
            conn.execute(
                "DELETE FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ? AND version = ?",
                (suite_id, tenant_id, expected_version),
            )
            conn.commit()
        self._shared.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=F15_EVENT_TYPE,
            source=F15_SOURCE,
            subject=suite_id,
            data={
                "action": "ci_suite_deleted",
                "suite_id": suite_id,
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "id": suite_id}

    def evaluate_quality_gate(
        self,
        tenant_id: str,
        actor_id: str,
        suite_id: str,
        *,
        baseline_contract: dict[str, str],
        candidate_contract: dict[str, str],
        latency_samples_ms: list[float],
        coverage_pct: float,
        idor_probe_results: list[dict[str, Any]],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Run deterministic OpenAPI field drift check, P95 load gate, coverage check, and IDOR fuzz check."""
        self._guard(tenant_id)
        if any(
            not isinstance(contract, dict)
            or not contract
            or any(
                not isinstance(k, str)
                or not k.strip()
                or not isinstance(v, str)
                or not v.strip()
                for k, v in contract.items()
            )
            for contract in (baseline_contract, candidate_contract)
        ):
            raise DomainValidationError(
                "Non-empty contract field/type maps are required."
            )
        if (
            not isinstance(latency_samples_ms, list)
            or not 1 <= len(latency_samples_ms) <= 10000
        ):
            raise DomainValidationError(
                "A bounded non-empty latency sample list is required."
            )
        if any(_finite_number(v, "latency") < 0 for v in latency_samples_ms):
            raise DomainValidationError("Latencies must be non-negative.")
        if not 0 <= _finite_number(coverage_pct, "coverage_pct") <= 100:
            raise DomainValidationError("coverage_pct must be in [0, 100]")
        if (
            not isinstance(idor_probe_results, list)
            or not 1 <= len(idor_probe_results) <= 1000
            or any(
                not isinstance(probe, dict)
                or not isinstance(probe.get("probe_id"), str)
                or not probe["probe_id"].strip()
                or type(probe.get("cross_tenant_leak")) is not bool
                for probe in idor_probe_results
            )
            or len({probe["probe_id"] for probe in idor_probe_results})
            != len(idor_probe_results)
        ):
            raise DomainValidationError(
                "Unique, explicit cross-tenant probe results are required."
            )
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM supervideodownloader_ci_quality_snapshots_f15 WHERE id=? AND tenant_id=?",
                (suite_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError("CI suite not found.")
            suite = self._row_to_suite(row)
            if suite["status"] != "active":
                raise DomainValidationError("CI suite is not active.")
            req_payload = {
                "suite_id": suite_id,
                "suite_version": suite["version"],
                "baseline_contract": baseline_contract,
                "candidate_contract": candidate_contract,
                "latency_samples_ms": latency_samples_ms,
                "coverage_pct": float(coverage_pct),
                "idor_probe_results": idor_probe_results,
            }
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f15:evaluate_gate",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response

            breaking_changes: list[str] = []
            for field_name, old_type in sorted(baseline_contract.items()):
                if field_name not in candidate_contract:
                    breaking_changes.append(f"removed_field:{field_name}")
                elif candidate_contract[field_name] != old_type:
                    breaking_changes.append(
                        f"type_changed:{field_name}:{old_type}->{candidate_contract[field_name]}"
                    )

            sorted_lat = sorted(float(v) for v in latency_samples_ms)
            idx = min(
                len(sorted_lat) - 1, max(0, math.ceil(0.95 * len(sorted_lat)) - 1)
            )
            observed_p95 = sorted_lat[idx]

            idor_violations = [
                probe
                for probe in idor_probe_results
                if bool(probe.get("cross_tenant_leak"))
            ]

            passed = (
                len(breaking_changes) == 0
                and len(idor_violations) == 0
                and observed_p95 <= float(suite["p95_budget_ms"])
                and float(coverage_pct) >= float(suite["min_coverage_pct"])
            )
            check_id = f"chk_{secrets.token_hex(12)}"
            now = utc_now_iso()
            report = {
                "suite_version": suite["version"],
                "contract_version": suite["contract_version"],
                "evidence_sha256": hashlib.sha256(
                    canonical_json(req_payload).encode()
                ).hexdigest(),
                "latency_sample_count": len(latency_samples_ms),
                "probe_count": len(idor_probe_results),
                "evidence_kind": "caller_reported",
                "release_authoritative": False,
                "breaking_changes": breaking_changes,
                "observed_p95_ms": observed_p95,
                "p95_budget_ms": float(suite["p95_budget_ms"]),
                "coverage_pct": float(coverage_pct),
                "min_coverage_pct": float(suite["min_coverage_pct"]),
                "idor_violations_count": len(idor_violations),
                "verdict": "passed" if passed else "failed",
            }
            verdict_hmac = hmac_sha256_hex(
                self._signing_secret,
                f"{check_id}|{tenant_id}|{suite_id}|{canonical_json(report)}",
            )

            conn.execute(
                """
                INSERT INTO svd_b11_f15_contract_checks
                    (id, suite_id, tenant_id, check_kind, passed, observed_p95_ms,
                     breaking_changes_count, idor_violations_count, report_json, verdict_hmac, created_at)
                VALUES (?, ?, ?, 'reported_gate', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    check_id,
                    suite_id,
                    tenant_id,
                    1 if passed else 0,
                    observed_p95,
                    len(breaking_changes),
                    len(idor_violations),
                    canonical_json(report),
                    verdict_hmac,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE supervideodownloader_ci_quality_snapshots_f15
                SET last_verdict = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                ("advisory_passed" if passed else "failed", now, suite_id, tenant_id),
            )

            result = {
                "id": check_id,
                "suite_id": suite_id,
                "tenant_id": tenant_id,
                "passed": passed,
                "observed_p95_ms": observed_p95,
                "breaking_changes_count": len(breaking_changes),
                "idor_violations_count": len(idor_violations),
                "report": report,
                "verdict_hmac": verdict_hmac,
                "created_at": now,
            }
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f15:evaluate_gate",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code="R13-F15",
                operation="evaluate_quality_gate",
                units=1.0,
                cost_micro_usd=250,
                metadata={"check_id": check_id, "passed": passed},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F15_EVENT_TYPE,
                source=F15_SOURCE,
                subject=check_id,
                data={
                    "action": "quality_gate_evaluated",
                    "suite_id": suite_id,
                    "passed": passed,
                },
            )
            return result

    def list_checks(
        self, tenant_id: str, suite_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            if suite_id:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f15_contract_checks
                    WHERE tenant_id = ? AND suite_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, suite_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b11_f15_contract_checks
                    WHERE tenant_id = ? ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            {
                "id": r["id"],
                "suite_id": r["suite_id"],
                "tenant_id": r["tenant_id"],
                "check_kind": r["check_kind"],
                "passed": bool(r["passed"]),
                "observed_p95_ms": float(r["observed_p95_ms"]),
                "breaking_changes_count": int(r["breaking_changes_count"]),
                "idor_violations_count": int(r["idor_violations_count"]),
                "report": json.loads(r["report_json"]),
                "verdict_hmac": r["verdict_hmac"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._breaker.record_failure(tenant_id)
