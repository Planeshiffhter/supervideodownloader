"""R13-F63: R22 ReBAC Multi-Tenant Governance service for Batch 5."""

from __future__ import annotations

import re
import secrets
import sqlite3
import time
from collections import deque
from typing import Any

from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    detect_dag_cycle,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F63"
EVENT_SOURCE = "/svd/batch5/r13-f63/rebac"
IDEMPOTENCY_SCOPE_CREATE = "f63.create_policy"

VALID_COMPLIANCE_PROFILES = frozenset({"SOC2_ISO27001", "HIPAA_SOC2", "FEDRAMP_HIGH"})
VALID_STATUSES = frozenset({"active", "paused"})
VALID_RELATIONS = frozenset({"member", "viewer", "pull", "push", "admin", "owner"})

RELATION_RANK: dict[str, int] = {
    "viewer": 1,
    "pull": 2,
    "push": 3,
    "admin": 4,
    "owner": 5,
}

_ENTITY_REF_RE = re.compile(r"^[a-z][a-z0-9_]*:[A-Za-z0-9_.-]+$")


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_entity_ref(value: str, field_name: str) -> str:
    cleaned = _validate_non_empty(value, field_name)
    if not _ENTITY_REF_RE.match(cleaned):
        raise DomainValidationError(
            f"{field_name} must match 'type:id' format (got '{cleaned}').",
            code="INVALID_ENTITY_REF",
        )
    return cleaned


def _validate_relation(relation: str) -> str:
    cleaned = _validate_non_empty(relation, "relation")
    if cleaned not in VALID_RELATIONS:
        allowed = ", ".join(sorted(VALID_RELATIONS))
        raise DomainValidationError(
            f"Unsupported relation '{cleaned}'. Must be one of: {allowed}.",
            code="INVALID_RELATION",
        )
    return cleaned


def _validate_timeout_ms(timeout_ms: int) -> int:
    if (
        isinstance(timeout_ms, bool)
        or not isinstance(timeout_ms, int)
        or not (1 <= timeout_ms <= 1000)
    ):
        raise DomainValidationError(
            "fail_closed_timeout_ms must be an integer between 1 and 1000.",
            code="INVALID_TIMEOUT_MS",
        )
    return timeout_ms


def _row_to_policy(row: sqlite3.Row, *, tuple_count: int) -> dict[str, Any]:
    return {
        "policy_id": row["policy_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "oidc_issuer": row["oidc_issuer"],
        "fail_closed_timeout_ms": int(row["fail_closed_timeout_ms"]),
        "compliance_profile": row["compliance_profile"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "tuple_count": int(tuple_count),
    }


def _row_to_tuple(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "tuple_id": row["tuple_id"],
        "policy_id": row["policy_id"],
        "tenant_id": row["tenant_id"],
        "subject": row["subject"],
        "relation": row["relation"],
        "object_ref": row["object_ref"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }


class RebacGovernanceService:
    """Multi-tenant R22 ReBAC policy and tuple governance service."""

    def __init__(self, db: Batch5SqliteDatabase) -> None:
        self.db = db

    def create_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        oidc_issuer: str,
        fail_closed_timeout_ms: int = 10,
        compliance_profile: str = "SOC2_ISO27001",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create a tenant-scoped ReBAC governance policy with SSRF & idempotency."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        cleaned_name = _validate_non_empty(name, "name")
        validated_issuer = validate_public_https_url(oidc_issuer)
        validated_timeout = _validate_timeout_ms(fail_closed_timeout_ms)
        if compliance_profile not in VALID_COMPLIANCE_PROFILES:
            allowed = ", ".join(sorted(VALID_COMPLIANCE_PROFILES))
            raise DomainValidationError(
                f"Invalid compliance_profile '{compliance_profile}'. "
                f"Must be one of: {allowed}.",
                code="INVALID_COMPLIANCE_PROFILE",
            )

        request_payload = {
            "name": cleaned_name,
            "oidc_issuer": validated_issuer,
            "fail_closed_timeout_ms": validated_timeout,
            "compliance_profile": compliance_profile,
        }
        cached = self.db.check_idempotency(
            tenant_id=cleaned_tenant,
            scope=IDEMPOTENCY_SCOPE_CREATE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        policy_id = f"pol_{secrets.token_hex(10)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_rebac_policies
                (policy_id, tenant_id, owner_actor_id, name, oidc_issuer,
                 fail_closed_timeout_ms, compliance_profile, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    policy_id,
                    cleaned_tenant,
                    cleaned_actor,
                    cleaned_name,
                    validated_issuer,
                    validated_timeout,
                    compliance_profile,
                    now,
                    now,
                ),
            )

        result = {
            "policy_id": policy_id,
            "tenant_id": cleaned_tenant,
            "owner_actor_id": cleaned_actor,
            "name": cleaned_name,
            "oidc_issuer": validated_issuer,
            "fail_closed_timeout_ms": validated_timeout,
            "compliance_profile": compliance_profile,
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "tuple_count": 0,
        }
        self.db.save_idempotency(
            tenant_id=cleaned_tenant,
            scope=IDEMPOTENCY_SCOPE_CREATE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=policy_id,
            operation="policy.create",
            metadata={"compliance_profile": compliance_profile},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f63.policy.created",
            source=EVENT_SOURCE,
            subject=policy_id,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "policy_id": policy_id,
                "name": cleaned_name,
                "oidc_issuer": validated_issuer,
                "compliance_profile": compliance_profile,
                "fail_closed_timeout_ms": validated_timeout,
            },
        )
        return 201, result

    def list_policies(self, *, tenant_id: str) -> list[dict[str, Any]]:
        """List active (non-deleted) ReBAC policies owned by tenant_id."""
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*, COUNT(t.tuple_id) AS tuple_count
                FROM svd_b5_rebac_policies p
                LEFT JOIN svd_b5_rebac_tuples t
                    ON t.policy_id = p.policy_id AND t.tenant_id = p.tenant_id
                WHERE p.tenant_id = ? AND p.deleted_at IS NULL
                GROUP BY p.policy_id
                ORDER BY p.created_at DESC
                """,
                (cleaned_tenant,),
            ).fetchall()
        return [_row_to_policy(row, tuple_count=row["tuple_count"]) for row in rows]

    def get_policy(self, *, tenant_id: str, policy_id: str) -> dict[str, Any]:
        """Fetch a single tenant-scoped ReBAC policy or raise ResourceNotFoundError."""
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_policy = _validate_non_empty(policy_id, "policy_id")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT p.*, COUNT(t.tuple_id) AS tuple_count
                FROM svd_b5_rebac_policies p
                LEFT JOIN svd_b5_rebac_tuples t
                    ON t.policy_id = p.policy_id AND t.tenant_id = p.tenant_id
                WHERE p.policy_id = ? AND p.tenant_id = ? AND p.deleted_at IS NULL
                GROUP BY p.policy_id
                """,
                (cleaned_policy, cleaned_tenant),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"ReBAC policy '{cleaned_policy}' not found for tenant "
                f"'{cleaned_tenant}'."
            )
        return _row_to_policy(row, tuple_count=row["tuple_count"])

    def update_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
        name: str | None = None,
        fail_closed_timeout_ms: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Update a ReBAC policy with optimistic locking."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        cleaned_policy = _validate_non_empty(policy_id, "policy_id")

        current = self.get_policy(tenant_id=cleaned_tenant, policy_id=cleaned_policy)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Policy '{cleaned_policy}' version mismatch "
                f"(expected {expected_version}, current {current['version']}).",
                current_version=current["version"],
            )

        new_name = (
            _validate_non_empty(name, "name") if name is not None else current["name"]
        )
        new_timeout = (
            _validate_timeout_ms(fail_closed_timeout_ms)
            if fail_closed_timeout_ms is not None
            else current["fail_closed_timeout_ms"]
        )
        if status is not None:
            if status not in VALID_STATUSES:
                allowed = ", ".join(sorted(VALID_STATUSES))
                raise DomainValidationError(
                    f"Invalid status '{status}'. Must be one of: {allowed}.",
                    code="INVALID_STATUS",
                )
            new_status = status
        else:
            new_status = current["status"]

        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE svd_b5_rebac_policies
                SET name = ?, fail_closed_timeout_ms = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE policy_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_timeout,
                    new_status,
                    now,
                    cleaned_policy,
                    cleaned_tenant,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = self.get_policy(
                    tenant_id=cleaned_tenant, policy_id=cleaned_policy
                )
                raise OptimisticLockError(
                    f"Policy '{cleaned_policy}' was modified concurrently.",
                    current_version=latest["version"],
                )

        updated = self.get_policy(tenant_id=cleaned_tenant, policy_id=cleaned_policy)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_policy,
            operation="policy.update",
            metadata={"version": updated["version"], "status": updated["status"]},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f63.policy.updated",
            source=EVENT_SOURCE,
            subject=cleaned_policy,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "policy_id": cleaned_policy,
                "version": updated["version"],
                "name": updated["name"],
                "fail_closed_timeout_ms": updated["fail_closed_timeout_ms"],
                "status": updated["status"],
            },
        )
        return updated

    def delete_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Soft-delete a policy and cascade-delete all child ReBAC tuples."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        cleaned_policy = _validate_non_empty(policy_id, "policy_id")

        current = self.get_policy(tenant_id=cleaned_tenant, policy_id=cleaned_policy)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Policy '{cleaned_policy}' version mismatch "
                f"(expected {expected_version}, current {current['version']}).",
                current_version=current["version"],
            )

        now = utc_now_iso()
        with self.db.connect() as conn:
            del_cursor = conn.execute(
                """
                DELETE FROM svd_b5_rebac_tuples
                WHERE policy_id = ? AND tenant_id = ?
                """,
                (cleaned_policy, cleaned_tenant),
            )
            deleted_tuples = del_cursor.rowcount
            upd_cursor = conn.execute(
                """
                UPDATE svd_b5_rebac_policies
                SET deleted_at = ?, updated_at = ?, version = version + 1
                WHERE policy_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (now, now, cleaned_policy, cleaned_tenant, expected_version),
            )
            if upd_cursor.rowcount == 0:
                latest = self.get_policy(
                    tenant_id=cleaned_tenant, policy_id=cleaned_policy
                )
                raise OptimisticLockError(
                    f"Policy '{cleaned_policy}' was modified concurrently.",
                    current_version=latest["version"],
                )

        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_policy,
            operation="policy.delete",
            metadata={"deleted_tuples": deleted_tuples},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f63.policy.deleted",
            source=EVENT_SOURCE,
            subject=cleaned_policy,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "policy_id": cleaned_policy,
                "deleted_tuples": deleted_tuples,
                "deleted_at": now,
            },
        )
        return {
            "policy_id": cleaned_policy,
            "tenant_id": cleaned_tenant,
            "deleted": True,
            "deleted_tuples": deleted_tuples,
            "deleted_at": now,
            "version": expected_version + 1,
        }

    def add_tuple(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        subject: str,
        relation: str,
        object_ref: str,
    ) -> dict[str, Any]:
        """Grant a ReBAC tuple inside a policy with DAG cycle detection for member."""
        self.db.rate_limiter.consume(tenant_id)
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        cleaned_policy = _validate_non_empty(policy_id, "policy_id")
        cleaned_subject = _validate_entity_ref(subject, "subject")
        cleaned_relation = _validate_relation(relation)
        cleaned_object = _validate_entity_ref(object_ref, "object_ref")

        self.get_policy(tenant_id=cleaned_tenant, policy_id=cleaned_policy)

        if cleaned_relation == "member":
            with self.db.connect() as conn:
                rows = conn.execute(
                    """
                    SELECT subject, object_ref
                    FROM svd_b5_rebac_tuples
                    WHERE policy_id = ? AND tenant_id = ? AND relation = 'member'
                    """,
                    (cleaned_policy, cleaned_tenant),
                ).fetchall()
            adjacency: dict[str, list[str]] = {}
            for row in rows:
                adjacency.setdefault(row["subject"], []).append(row["object_ref"])
            adjacency.setdefault(cleaned_subject, []).append(cleaned_object)
            cycle = detect_dag_cycle(adjacency)
            if cycle is not None:
                cycle_str = " -> ".join(cycle)
                raise DomainValidationError(
                    f"Member edge '{cleaned_subject} -> {cleaned_object}' introduces "
                    f"a hierarchy cycle: {cycle_str}.",
                    code="DAG_CYCLE_DETECTED",
                )

        tuple_id = f"tup_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO svd_b5_rebac_tuples
                    (tuple_id, policy_id, tenant_id, subject, relation,
                     object_ref, created_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tuple_id,
                        cleaned_policy,
                        cleaned_tenant,
                        cleaned_subject,
                        cleaned_relation,
                        cleaned_object,
                        cleaned_actor,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DomainValidationError(
                f"Tuple ({cleaned_subject}, {cleaned_relation}, {cleaned_object}) "
                f"already exists in policy '{cleaned_policy}'.",
                code="DUPLICATE_TUPLE",
            ) from exc

        result = {
            "tuple_id": tuple_id,
            "policy_id": cleaned_policy,
            "tenant_id": cleaned_tenant,
            "subject": cleaned_subject,
            "relation": cleaned_relation,
            "object_ref": cleaned_object,
            "created_by": cleaned_actor,
            "created_at": now,
        }
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_policy,
            operation="tuple.grant",
            metadata={
                "tuple_id": tuple_id,
                "subject": cleaned_subject,
                "relation": cleaned_relation,
                "object_ref": cleaned_object,
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f63.tuple.granted",
            source=EVENT_SOURCE,
            subject=cleaned_policy,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data=result,
        )
        return result

    def check_access(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        subject: str,
        relation: str,
        object_ref: str,
        simulated_r22_latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        """Evaluate ReBAC access with fail-closed R22 timeout and circuit breaker."""
        cleaned_tenant = _validate_non_empty(tenant_id, "tenant_id")
        cleaned_actor = _validate_non_empty(actor_id, "actor_id")
        cleaned_policy = _validate_non_empty(policy_id, "policy_id")
        cleaned_subject = _validate_entity_ref(subject, "subject")
        cleaned_relation = _validate_relation(relation)
        cleaned_object = _validate_entity_ref(object_ref, "object_ref")

        self.db.circuit_breaker.check(cleaned_tenant)
        policy = self.get_policy(tenant_id=cleaned_tenant, policy_id=cleaned_policy)

        started = time.perf_counter()
        if simulated_r22_latency_ms > policy["fail_closed_timeout_ms"]:
            self.db.circuit_breaker.record_failure(cleaned_tenant)
            return {
                "policy_id": cleaned_policy,
                "subject": cleaned_subject,
                "relation": cleaned_relation,
                "object_ref": cleaned_object,
                "allowed": False,
                "decision": "DENY_FAIL_CLOSED_TIMEOUT",
                "reason": "R22 timeout exceeded fail-closed budget",
                "latency_ms": float(simulated_r22_latency_ms),
                "path": [],
                "checked_at": utc_now_iso(),
            }

        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT subject, relation, object_ref
                FROM svd_b5_rebac_tuples
                WHERE policy_id = ? AND tenant_id = ?
                """,
                (cleaned_policy, cleaned_tenant),
            ).fetchall()

        member_adj: dict[str, list[str]] = {}
        grants_by_subject_obj: dict[tuple[str, str], list[str]] = {}
        for row in rows:
            subj = row["subject"]
            rel = row["relation"]
            obj = row["object_ref"]
            if rel == "member":
                member_adj.setdefault(subj, []).append(obj)
            grants_by_subject_obj.setdefault((subj, obj), []).append(rel)

        allowed = False
        matched_path: list[str] = []
        queue: deque[tuple[str, list[str]]] = deque(
            [(cleaned_subject, [cleaned_subject])]
        )
        visited: set[str] = {cleaned_subject}

        while queue:
            current_node, path = queue.popleft()
            if cleaned_relation == "member":
                if current_node == cleaned_object and len(path) > 1:
                    allowed = True
                    matched_path = [*path[:-1], f"{cleaned_object}#member"]
                    break
            else:
                required_rank = RELATION_RANK[cleaned_relation]
                direct_rels = grants_by_subject_obj.get(
                    (current_node, cleaned_object), []
                )
                best_match: str | None = None
                best_rank = -1
                for rel in direct_rels:
                    rel_rank = RELATION_RANK.get(rel, -1)
                    if rel_rank >= required_rank and rel_rank > best_rank:
                        best_match = rel
                        best_rank = rel_rank
                if best_match is not None:
                    allowed = True
                    matched_path = [*path, f"{cleaned_object}#{best_match}"]
                    break

            for parent_obj in member_adj.get(current_node, ()):
                if parent_obj not in visited:
                    visited.add(parent_obj)
                    queue.append((parent_obj, [*path, parent_obj]))

        measured_ms = (time.perf_counter() - started) * 1000.0
        latency_ms = max(float(simulated_r22_latency_ms), round(measured_ms, 4))
        checked_at = utc_now_iso()
        decision = "ALLOW" if allowed else "DENY"

        self.db.circuit_breaker.record_success(cleaned_tenant)
        self.db.record_usage(
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            feature_id=FEATURE_ID,
            resource_id=cleaned_policy,
            operation="authz.check",
            metadata={
                "subject": cleaned_subject,
                "relation": cleaned_relation,
                "object_ref": cleaned_object,
                "decision": decision,
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f63.authz.checked",
            source=EVENT_SOURCE,
            subject=cleaned_policy,
            tenant_id=cleaned_tenant,
            actor_id=cleaned_actor,
            data={
                "policy_id": cleaned_policy,
                "subject": cleaned_subject,
                "relation": cleaned_relation,
                "object_ref": cleaned_object,
                "allowed": allowed,
                "decision": decision,
                "path": matched_path,
                "latency_ms": latency_ms,
            },
        )
        return {
            "policy_id": cleaned_policy,
            "subject": cleaned_subject,
            "relation": cleaned_relation,
            "object_ref": cleaned_object,
            "allowed": allowed,
            "decision": decision,
            "path": matched_path,
            "latency_ms": latency_ms,
            "checked_at": checked_at,
        }
