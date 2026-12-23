"""Production Batch 12 Feature R13-F19: Zero-Friction Importer & Interactive Templates."""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from typing import Any
from contextlib import closing

from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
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

from core.prod_batch12.f19_local_import import (
    LOCAL_SOURCE,
    normalize_items,
    parse_export,
    safe_asset_url,
)

F19_FEATURE_CODE = "R13-F19"
F19_EVENT_TYPE = "com.aether.r13.zero_friction_importer_interactive_templates.v1"
F19_EVENT_SOURCE = "urn:aether:svd:prod-batch-12:r13-f19"

VALID_STAGES: frozenset[str] = frozenset(
    {"created", "template_selected", "imported", "completed"}
)
VALID_SOURCE_FORMATS: frozenset[str] = frozenset(
    {"idm_csv", "aria2_txt", "ytdlp_json", "browser_bookmarks"}
)

DEFAULT_STEPS_DAG: list[dict[str, Any]] = [
    {"id": "select_template", "depends_on": []},
    {"id": "import_queue", "depends_on": ["select_template"]},
    {"id": "verify_ready", "depends_on": ["import_queue"]},
]


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _normalize_steps_dag(
    steps_dag: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    if steps_dag is None:
        raw_steps = [
            {"id": str(step["id"]), "depends_on": list(step["depends_on"])}
            for step in DEFAULT_STEPS_DAG
        ]
    else:
        if not isinstance(steps_dag, list) or not steps_dag:
            raise DomainValidationError("steps_dag must be a non-empty list of steps")
        raw_steps = steps_dag

    edges: dict[str, list[str]] = {}
    normalized: list[dict[str, Any]] = []
    for idx, step in enumerate(raw_steps):
        if not isinstance(step, dict):
            raise DomainValidationError(f"steps_dag[{idx}] must be a dict")
        step_id = _require_non_empty(step.get("id", ""), f"steps_dag[{idx}].id")
        if step_id in edges:
            raise DomainValidationError(
                f"steps_dag contains duplicate step id '{step_id}'"
            )
        deps_raw = step.get("depends_on", [])
        if not isinstance(deps_raw, list):
            raise DomainValidationError(
                f"steps_dag[{idx}].depends_on must be a list of step ids"
            )
        deps = [
            _require_non_empty(dep, f"steps_dag[{idx}].depends_on") for dep in deps_raw
        ]
        edges[step_id] = deps
        normalized.append({"id": step_id, "depends_on": deps})

    if any(dep not in edges for deps in edges.values() for dep in deps):
        raise DomainValidationError("Onboarding dependency refers to an unknown step.")
    topo_order = validate_dag_acyclic(edges, context="onboarding_steps")
    return normalized, topo_order


def _normalize_completed_steps(completed_steps: list[str]) -> list[str]:
    if not isinstance(completed_steps, list):
        raise DomainValidationError("completed_steps must be a list of step ids")
    return [
        _require_non_empty(step_id, f"completed_steps[{idx}]")
        for idx, step_id in enumerate(completed_steps)
    ]


class OnboardingImporterService:
    """Live SQLite service for onboarding templates and SSRF-safe import jobs."""

    def __init__(
        self,
        db: Batch12SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._signing_secret = _require_non_empty(signing_secret, "signing_secret")
        self._shared = Batch12SharedRepository(db, signing_secret=self._signing_secret)
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> str:
        tid = _require_non_empty(tenant_id, "tenant_id")
        self._circuit_breaker.assert_closed(tid)
        self._rate_limiter.consume(tid)
        return tid

    def _compute_onboarding_checksum(
        self,
        *,
        onboarding_id: str,
        tenant_id: str,
        actor_id: str,
        workspace_name: str,
        template_slug: str,
        stage: str,
        steps_dag: list[dict[str, Any]],
        completed_steps: list[str],
        status: str,
        version: int,
        updated_at: str,
    ) -> str:
        payload = {
            "id": onboarding_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "workspace_name": workspace_name,
            "template_slug": template_slug,
            "stage": stage,
            "steps_dag": steps_dag,
            "completed_steps": completed_steps,
            "status": status,
            "version": version,
            "updated_at": updated_at,
        }
        return hmac_sha256_hex(self._signing_secret, canonical_json(payload))

    def _row_to_onboarding(self, row: sqlite3.Row) -> dict[str, Any]:
        steps_dag = json.loads(row["steps_dag_json"])
        completed_steps = json.loads(row["completed_steps_json"])
        _, topo_order = _normalize_steps_dag(steps_dag)
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "workspace_name": row["workspace_name"],
            "template_slug": row["template_slug"],
            "stage": row["stage"],
            "steps_dag": steps_dag,
            "topo_order": topo_order,
            "completed_steps": completed_steps,
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _row_to_import_job(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "onboarding_id": row["onboarding_id"],
            "tenant_id": row["tenant_id"],
            "source_format": row["source_format"],
            "source_url": row["source_url"],
            "imported_count": int(row["imported_count"]),
            "job_status": row["job_status"],
            "queue_status": "review_required"
            if row["persisted_count"]
            else "unverified_legacy",
            "persisted_items_count": int(row["persisted_count"]),
            "attestation_hmac": row["attestation_hmac"],
            "created_at": row["created_at"],
        }

    def create_onboarding(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        workspace_name: str,
        template_slug: str,
        steps_dag: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        aid = _require_non_empty(actor_id, "actor_id")
        ws_name = _require_non_empty(workspace_name, "workspace_name")
        slug = _require_non_empty(template_slug, "template_slug")
        normalized_dag, topo_order = _normalize_steps_dag(steps_dag)

        req_payload = {
            "actor_id": aid,
            "workspace_name": ws_name,
            "template_slug": slug,
            "steps_dag": normalized_dag,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tid,
                scope="f19.create_onboarding",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                if not conn.execute(
                    "SELECT 1 FROM supervideodownloader_onboarding_progress_f19 WHERE tenant_id=? AND id=?",
                    (tid, hit.response["id"]),
                ).fetchone():
                    raise ResourceNotFoundError("Onboarding no longer exists.")
                return hit.response

            onboarding_id = f"onb_{secrets.token_hex(12)}"
            now = utc_now_iso()
            stage = "created"
            completed_steps: list[str] = []
            status = "active"
            version = 1
            checksum = self._compute_onboarding_checksum(
                onboarding_id=onboarding_id,
                tenant_id=tid,
                actor_id=aid,
                workspace_name=ws_name,
                template_slug=slug,
                stage=stage,
                steps_dag=normalized_dag,
                completed_steps=completed_steps,
                status=status,
                version=version,
                updated_at=now,
            )

            conn.execute(
                """
                INSERT INTO supervideodownloader_onboarding_progress_f19 (
                    id, tenant_id, actor_id, workspace_name, template_slug,
                    stage, steps_dag_json, completed_steps_json, status,
                    version, audit_checksum, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    onboarding_id,
                    tid,
                    aid,
                    ws_name,
                    slug,
                    stage,
                    canonical_json(normalized_dag),
                    canonical_json(completed_steps),
                    status,
                    version,
                    checksum,
                    now,
                    now,
                ),
            )

            result = {
                "id": onboarding_id,
                "tenant_id": tid,
                "workspace_name": ws_name,
                "template_slug": slug,
                "stage": stage,
                "steps_dag": normalized_dag,
                "topo_order": topo_order,
                "completed_steps": completed_steps,
                "status": status,
                "version": version,
                "audit_checksum": checksum,
                "created_at": now,
                "updated_at": now,
            }

            self._shared.record_usage(
                connection=conn,
                tenant_id=tid,
                actor_id=aid,
                feature_code=F19_FEATURE_CODE,
                operation="create_onboarding",
                units=1.0,
                cost_micro_usd=0,
                metadata={"onboarding_id": onboarding_id, "template_slug": slug},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tid,
                event_type=F19_EVENT_TYPE,
                source=F19_EVENT_SOURCE,
                subject=f"onboarding/{onboarding_id}",
                data={
                    "action": "onboarding.created",
                    "onboarding_id": onboarding_id,
                    "workspace_name": ws_name,
                    "template_slug": slug,
                    "stage": stage,
                    "version": version,
                },
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tid,
                scope="f19.create_onboarding",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._circuit_breaker.record_success(tid)
            return result

    def list_onboardings(
        self, tenant_id: str, *, limit: int = -1, offset: int = 0
    ) -> list[dict[str, Any]]:
        tid = self._guard(tenant_id)
        if (
            type(limit) is not int
            or not (limit == -1 or 1 <= limit <= 100)
            or type(offset) is not int
            or offset < 0
        ):
            raise DomainValidationError("Invalid onboarding page.")
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (tid, limit, offset),
            ).fetchall()
        return [self._row_to_onboarding(row) for row in rows]

    def get_onboarding(self, tenant_id: str, onboarding_id: str) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        oid = _require_non_empty(onboarding_id, "onboarding_id")
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, oid),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Onboarding '{oid}' not found for tenant '{tid}'"
            )
        return self._row_to_onboarding(row)

    def update_onboarding(
        self,
        tenant_id: str,
        actor_id: str,
        onboarding_id: str,
        *,
        expected_version: int,
        stage: str | None = None,
        completed_steps: list[str] | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        aid = _require_non_empty(actor_id, "actor_id")
        oid = _require_non_empty(onboarding_id, "onboarding_id")

        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Positive version required.")
        if stage is not None and stage not in VALID_STAGES:
            raise DomainValidationError(
                f"Invalid stage '{stage}'. Must be one of {sorted(VALID_STAGES)}"
            )
        new_completed: list[str] | None = None
        if completed_steps is not None:
            new_completed = _normalize_completed_steps(completed_steps)
        new_status: str | None = None
        if status is not None:
            new_status = _require_non_empty(status, "status")

        now = utc_now_iso()
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, oid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Onboarding '{oid}' not found for tenant '{tid}'"
                )
            current_version = int(row["version"])
            if current_version != int(expected_version):
                raise OptimisticLockError(
                    f"Onboarding '{oid}' version mismatch: expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )

            steps_dag = json.loads(row["steps_dag_json"])
            final_stage = stage if stage is not None else row["stage"]
            final_completed = (
                new_completed
                if new_completed is not None
                else json.loads(row["completed_steps_json"])
            )
            final_status = new_status if new_status is not None else row["status"]
            if final_status not in {"active", "paused", "archived"}:
                raise DomainValidationError("Invalid onboarding status.")
            ordered_stages = ["created", "template_selected", "imported", "completed"]
            if ordered_stages.index(final_stage) < ordered_stages.index(row["stage"]):
                raise DomainValidationError("Onboarding stage cannot regress.")
            done = set(final_completed)
            deps = {step["id"]: set(step["depends_on"]) for step in steps_dag}
            if (
                len(done) != len(final_completed)
                or not done <= deps.keys()
                or any(not deps[step] <= done for step in done)
            ):
                raise DomainValidationError(
                    "Completed steps must satisfy the template dependency graph."
                )
            if final_stage in {"imported", "completed"}:
                if not conn.execute(
                    """SELECT 1 FROM svd_b12_f19_import_items i JOIN svd_b12_f19_import_jobs j
                       ON i.job_id=j.id AND i.tenant_id=j.tenant_id
                       WHERE j.onboarding_id=? AND j.tenant_id=? LIMIT 1""",
                    (oid, tid),
                ).fetchone():
                    raise DomainValidationError("A persisted review queue is required.")
            if final_stage == "completed" and done != deps.keys():
                raise DomainValidationError("Template steps are not complete.")
            next_version = current_version + 1
            checksum = self._compute_onboarding_checksum(
                onboarding_id=oid,
                tenant_id=tid,
                actor_id=aid,
                workspace_name=row["workspace_name"],
                template_slug=row["template_slug"],
                stage=final_stage,
                steps_dag=steps_dag,
                completed_steps=final_completed,
                status=final_status,
                version=next_version,
                updated_at=now,
            )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_onboarding_progress_f19
                SET actor_id = ?,
                    stage = ?,
                    completed_steps_json = ?,
                    status = ?,
                    version = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    aid,
                    final_stage,
                    canonical_json(final_completed),
                    final_status,
                    next_version,
                    checksum,
                    now,
                    tid,
                    oid,
                    current_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_onboarding_progress_f19
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tid, oid),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Onboarding '{oid}' version conflict during update",
                    current_version=latest_version,
                )
            updated_row = conn.execute(
                """
                SELECT * FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, oid),
            ).fetchone()

            result = self._row_to_onboarding(updated_row)
            self._shared.record_usage(
                connection=conn,
                tenant_id=tid,
                actor_id=aid,
                feature_code=F19_FEATURE_CODE,
                operation="update_onboarding",
                units=1.0,
                cost_micro_usd=0,
                metadata={
                    "onboarding_id": oid,
                    "stage": final_stage,
                    "version": next_version,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tid,
                event_type=F19_EVENT_TYPE,
                source=F19_EVENT_SOURCE,
                subject=f"onboarding/{oid}",
                data={
                    "action": "onboarding.updated",
                    "onboarding_id": oid,
                    "stage": final_stage,
                    "status": final_status,
                    "version": next_version,
                },
            )
            self._circuit_breaker.record_success(tid)
            return result

    def delete_onboarding(
        self,
        tenant_id: str,
        actor_id: str,
        onboarding_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        aid = _require_non_empty(actor_id, "actor_id")
        oid = _require_non_empty(onboarding_id, "onboarding_id")

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT id, version FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, oid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Onboarding '{oid}' not found for tenant '{tid}'"
                )
            current_version = int(row["version"])
            if current_version != int(expected_version):
                raise OptimisticLockError(
                    f"Onboarding '{oid}' version mismatch: expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )
            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (tid, oid, current_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_onboarding_progress_f19
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tid, oid),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Onboarding '{oid}' version conflict during delete",
                    current_version=latest_version,
                )

            result = {
                "deleted": True,
                "id": oid,
                "tenant_id": tid,
                "previous_version": current_version,
            }
            self._shared.record_usage(
                connection=conn,
                tenant_id=tid,
                actor_id=aid,
                feature_code=F19_FEATURE_CODE,
                operation="delete_onboarding",
                units=1.0,
                cost_micro_usd=0,
                metadata={"onboarding_id": oid},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tid,
                event_type=F19_EVENT_TYPE,
                source=F19_EVENT_SOURCE,
                subject=f"onboarding/{oid}",
                data={
                    "action": "onboarding.deleted",
                    "onboarding_id": oid,
                    "previous_version": current_version,
                },
            )
            self._circuit_breaker.record_success(tid)
            return result

    def run_import_job(
        self,
        tenant_id: str,
        actor_id: str,
        onboarding_id: str,
        *,
        source_format: str,
        source_url: str,
        items: list[dict[str, Any]],
        idempotency_key: str | None = None,
        _local_export: bool = False,
    ) -> dict[str, Any]:
        tid = self._guard(tenant_id)
        aid = _require_non_empty(actor_id, "actor_id")
        oid = _require_non_empty(onboarding_id, "onboarding_id")

        if source_format not in VALID_SOURCE_FORMATS:
            raise DomainValidationError(
                f"Invalid source_format '{source_format}'. Must be one of {sorted(VALID_SOURCE_FORMATS)}"
            )
        safe_source_url = (
            LOCAL_SOURCE
            if _local_export and source_url == LOCAL_SOURCE
            else safe_asset_url(source_url, "source_url")
        )
        normalized_items = normalize_items(items)

        req_payload = {
            "actor_id": aid,
            "onboarding_id": oid,
            "source_format": source_format,
            "source_url": safe_source_url,
            "items": normalized_items,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tid,
                scope="f19.run_import_job",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                replay = dict(hit.response)
                self._read_import_items(conn, tid, replay["id"])
                return replay

            job_id = f"imp_{secrets.token_hex(12)}"
            now = utc_now_iso()
            imported_count = len(normalized_items)
            job_status = "completed"
            items_digest = sha256_hex(canonical_json(normalized_items).encode("utf-8"))
            attestation_payload = {
                "id": job_id,
                "onboarding_id": oid,
                "tenant_id": tid,
                "source_format": source_format,
                "source_url": safe_source_url,
                "imported_count": imported_count,
                "items_sha256": items_digest,
                "job_status": job_status,
                "created_at": now,
            }
            attestation_hmac = hmac_sha256_hex(
                self._signing_secret, canonical_json(attestation_payload)
            )

            advanced_stage = False
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_onboarding_progress_f19
                WHERE tenant_id = ? AND id = ?
                """,
                (tid, oid),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Onboarding '{oid}' not found for tenant '{tid}'"
                )

            if row["status"] != "active" or row["stage"] == "completed":
                raise DomainValidationError("Onboarding is not accepting imports.")
            conn.execute(
                """
                INSERT INTO svd_b12_f19_import_jobs (
                    id, onboarding_id, tenant_id, source_format, source_url,
                    imported_count, job_status, attestation_hmac, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    oid,
                    tid,
                    source_format,
                    safe_source_url,
                    imported_count,
                    job_status,
                    attestation_hmac,
                    now,
                ),
            )

            conn.executemany(
                "INSERT INTO svd_b12_f19_import_items(job_id,tenant_id,item_index,asset_url,title) VALUES (?,?,?,?,?)",
                [
                    (job_id, tid, index, item["url"], item.get("title"))
                    for index, item in enumerate(normalized_items)
                ],
            )

            if row["stage"] in {"created", "template_selected"}:
                next_version = int(row["version"]) + 1
                steps_dag = json.loads(row["steps_dag_json"])
                completed_steps = json.loads(row["completed_steps_json"])
                new_checksum = self._compute_onboarding_checksum(
                    onboarding_id=oid,
                    tenant_id=tid,
                    actor_id=aid,
                    workspace_name=row["workspace_name"],
                    template_slug=row["template_slug"],
                    stage="imported",
                    steps_dag=steps_dag,
                    completed_steps=completed_steps,
                    status=row["status"],
                    version=next_version,
                    updated_at=now,
                )
                conn.execute(
                    """
                    UPDATE supervideodownloader_onboarding_progress_f19
                    SET actor_id = ?,
                        stage = 'imported',
                        version = ?,
                        audit_checksum = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND id = ? AND version = ?
                    """,
                    (
                        aid,
                        next_version,
                        new_checksum,
                        now,
                        tid,
                        oid,
                        int(row["version"]),
                    ),
                )
                advanced_stage = True

            result = {
                "id": job_id,
                "onboarding_id": oid,
                "tenant_id": tid,
                "source_format": source_format,
                "source_url": safe_source_url,
                "imported_count": imported_count,
                "job_status": job_status,
                "queue_status": "review_required",
                "attestation_hmac": attestation_hmac,
                "created_at": now,
            }

            self._shared.record_usage(
                connection=conn,
                tenant_id=tid,
                actor_id=aid,
                feature_code=F19_FEATURE_CODE,
                operation="run_import_job",
                units=float(max(1, imported_count)),
                cost_micro_usd=0,
                metadata={
                    "onboarding_id": oid,
                    "job_id": job_id,
                    "source_format": source_format,
                    "imported_count": imported_count,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tid,
                event_type=F19_EVENT_TYPE,
                source=F19_EVENT_SOURCE,
                subject=f"onboarding/{oid}/import/{job_id}",
                data={
                    "action": "import_job.completed",
                    "onboarding_id": oid,
                    "job_id": job_id,
                    "source_format": source_format,
                    "imported_count": imported_count,
                    "advanced_stage": advanced_stage,
                },
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tid,
                scope="f19.run_import_job",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._circuit_breaker.record_success(tid)
            return result

    def import_local_export(
        self, tenant_id, actor_id, onboarding_id, *, source_format, raw, idempotency_key
    ):
        return self.run_import_job(
            tenant_id,
            actor_id,
            onboarding_id,
            source_format=source_format,
            source_url=LOCAL_SOURCE,
            items=parse_export(raw, source_format),
            idempotency_key=idempotency_key,
            _local_export=True,
        )

    def _read_import_items(self, conn, tid, job_id):
        job = conn.execute(
            "SELECT * FROM svd_b12_f19_import_jobs WHERE tenant_id=? AND id=?",
            (tid, job_id),
        ).fetchone()
        if job is None:
            raise ResourceNotFoundError("Import job not found.")
        rows = [
            dict(row)
            for row in conn.execute(
                """SELECT item_index,asset_url,title,review_status FROM svd_b12_f19_import_items
               WHERE tenant_id=? AND job_id=? ORDER BY item_index""",
                (tid, job_id),
            ).fetchall()
        ]
        if (
            not rows
            or len(rows) != job["imported_count"]
            or [r["item_index"] for r in rows] != list(range(len(rows)))
        ):
            raise DomainValidationError("Import review queue is absent or incomplete.")
        normalized = normalize_items(
            [
                {
                    "url": row["asset_url"],
                    **({"title": row["title"]} if row["title"] else {}),
                }
                for row in rows
            ]
        )
        attestation = {
            k: job[k]
            for k in (
                "id",
                "onboarding_id",
                "tenant_id",
                "source_format",
                "source_url",
                "imported_count",
                "job_status",
                "created_at",
            )
        }
        attestation["items_sha256"] = sha256_hex(canonical_json(normalized).encode())
        if len(normalized) != len(rows) or not hmac.compare_digest(
            hmac_sha256_hex(self._signing_secret, canonical_json(attestation)),
            job["attestation_hmac"],
        ):
            raise DomainValidationError(
                "Import review queue attestation does not verify."
            )
        return rows

    def list_import_items(self, tenant_id: str, job_id: str) -> list[dict[str, Any]]:
        tid = self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN")
            return self._read_import_items(conn, tid, job_id)

    def list_import_jobs(
        self,
        tenant_id: str,
        onboarding_id: str | None = None,
        *,
        limit: int = -1,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        tid = self._guard(tenant_id)
        if (
            type(limit) is not int
            or not (limit == -1 or 1 <= limit <= 100)
            or type(offset) is not int
            or offset < 0
        ):
            raise DomainValidationError("Invalid import page.")
        with closing(self._db.connect()) as conn, conn:
            if onboarding_id is not None:
                oid = _require_non_empty(onboarding_id, "onboarding_id")
                rows = conn.execute(
                    """
                    SELECT j.*, (SELECT count(*) FROM svd_b12_f19_import_items i WHERE i.job_id=j.id AND i.tenant_id=j.tenant_id) AS persisted_count
                    FROM svd_b12_f19_import_jobs j
                    WHERE tenant_id = ? AND onboarding_id = ?
                    ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                    """,
                    (tid, oid, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT j.*, (SELECT count(*) FROM svd_b12_f19_import_items i WHERE i.job_id=j.id AND i.tenant_id=j.tenant_id) AS persisted_count
                    FROM svd_b12_f19_import_jobs j
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                    """,
                    (tid, limit, offset),
                ).fetchall()
        return [self._row_to_import_job(row) for row in rows]

    def verify_attestation_hmac(self, expected_hex: str, actual_hex: str) -> bool:
        return hmac.compare_digest(expected_hex, actual_hex)

    def record_upstream_failure(self, tenant_id: str) -> bool:
        tid = _require_non_empty(tenant_id, "tenant_id")
        return self._circuit_breaker.record_failure(tid)
