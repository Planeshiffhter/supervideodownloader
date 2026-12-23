"""R13-F09: R22 Authzed ReBAC & Tenant Isolation service (Batch 10)."""

from __future__ import annotations

import json
import re
import secrets
from contextlib import closing
from typing import Any

from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F09"
CLOUDEVENT_TYPE = "com.aether.r13.r22_authzed_rebac_tenant_isolation.v1"
CLOUDEVENT_SOURCE = "/services/supervideodownloader/batch10/r13-f09-rebac"
IDEMPOTENCY_SCOPE = "r13_f09_create_policy"
_REF_PATTERN = re.compile(r"^[A-Za-z0-9_./-]+:[A-Za-z0-9_./-]+$")


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_ref(value: str, field_name: str) -> str:
    cleaned = _require_non_empty(value, field_name)
    if len(cleaned) > 256 or not _REF_PATTERN.fullmatch(cleaned):
        raise DomainValidationError(
            f"{field_name} must use 'type:id' format.",
            code="INVALID_REF_FORMAT",
        )
    return cleaned


def _audit_checksum(
    *,
    policy_id: str,
    tenant_id: str,
    namespace: str,
    zed_token: int,
    fail_closed: bool,
    version: int,
) -> str:
    payload = canonical_json(
        {
            "id": policy_id,
            "tenant_id": tenant_id,
            "namespace": namespace,
            "zed_token": zed_token,
            "fail_closed": fail_closed,
            "version": version,
        }
    )
    return sha256_hex(payload.encode())


def _serialize_policy_row(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "idempotency_key": row["idempotency_key"],
        "namespace": row["namespace"],
        "zed_token": row["zed_token"],
        "fail_closed": bool(row["fail_closed"]),
        "status": row["status"],
        "payload": json.loads(row["payload_json"]),
        "audit_checksum": row["audit_checksum"],
        "version": row["version"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_tuple_row(row: Any) -> dict[str, Any]:
    return {
        "tuple_id": row["tuple_id"],
        "policy_id": row["policy_id"],
        "tenant_id": row["tenant_id"],
        "object_ref": row["object_ref"],
        "relation": row["relation"],
        "subject_ref": row["subject_ref"],
        "zed_token": row["zed_token"],
        "active": bool(row["active"]),
        "created_at": row["created_at"],
    }


class R22RebacIsolationService:
    """Tenant-isolated ReBAC policy & tuple service with monotonic ZedTokens."""

    def __init__(self, db: Batch10SqliteDatabase) -> None:
        self.db = db

    def create_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        namespace: str,
        fail_closed: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_namespace = _require_non_empty(namespace, "namespace")
        if fail_closed is not True:
            raise DomainValidationError("Policy must fail closed.")
        clean_fail_closed = True

        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        request_payload = {
            "actor_id": clean_actor,
            "namespace": clean_namespace,
            "fail_closed": clean_fail_closed,
        }
        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            cached = self.db.check_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope=IDEMPOTENCY_SCOPE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
            )
            if cached is not None:
                if (
                    conn.execute(
                        "SELECT 1 FROM supervideodownloader_reliability_incidents_f09 WHERE tenant_id=? AND id=?",
                        (clean_tenant, cached[1]["id"]),
                    ).fetchone()
                    is None
                ):
                    raise ResourceNotFoundError("Policy no longer exists.")
                self.db.circuit_breaker.record_success(clean_tenant)
                return cached

            policy_id = f"pol_{secrets.token_hex(12)}"
            zed_token = 1
            version = 1
            now = utc_now_iso()
            checksum = _audit_checksum(
                policy_id=policy_id,
                tenant_id=clean_tenant,
                namespace=clean_namespace,
                zed_token=zed_token,
                fail_closed=clean_fail_closed,
                version=version,
            )
            payload = {"created_by": clean_actor, "namespace": clean_namespace}

            conn.execute(
                """
                INSERT INTO supervideodownloader_reliability_incidents_f09
                (id, tenant_id, idempotency_key, namespace, zed_token, fail_closed,
                 status, payload_json, audit_checksum, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'healthy', ?, ?, ?, ?, ?)
                """,
                (
                    policy_id,
                    clean_tenant,
                    idempotency_key,
                    clean_namespace,
                    zed_token,
                    1 if clean_fail_closed else 0,
                    canonical_json(payload),
                    checksum,
                    version,
                    now,
                    now,
                ),
            )

            response: dict[str, Any] = {
                "id": policy_id,
                "tenant_id": clean_tenant,
                "idempotency_key": idempotency_key,
                "namespace": clean_namespace,
                "zed_token": zed_token,
                "fail_closed": clean_fail_closed,
                "status": "healthy",
                "payload": payload,
                "audit_checksum": checksum,
                "version": version,
                "created_at": now,
                "updated_at": now,
            }

            self.db.save_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope=IDEMPOTENCY_SCOPE,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                status_code=201,
                response_payload=response,
            )
            self.db.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_id=FEATURE_ID,
                resource_id=policy_id,
                operation="create_policy",
                metadata={
                    "namespace": clean_namespace,
                    "fail_closed": clean_fail_closed,
                },
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=f"policy/{policy_id}",
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                data={
                    "action": "policy_created",
                    "policy_id": policy_id,
                    "namespace": clean_namespace,
                    "zed_token": zed_token,
                    "fail_closed": clean_fail_closed,
                },
            )
        self.db.circuit_breaker.record_success(clean_tenant)
        return 201, response

    def list_policies(self, *, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        with closing(self.db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (clean_tenant,),
            ).fetchall()

        self.db.circuit_breaker.record_success(clean_tenant)
        return [_serialize_policy_row(row) for row in rows]

    def get_policy(self, *, tenant_id: str, policy_id: str) -> dict[str, Any]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_policy_id = _require_non_empty(policy_id, "policy_id")
        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_policy_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"ReBAC policy '{clean_policy_id}' not found for tenant '{clean_tenant}'."
                )
            tuple_rows = conn.execute(
                """
                SELECT * FROM svd_b10_f09_rebac_tuples
                WHERE tenant_id = ? AND policy_id = ?
                ORDER BY created_at ASC, tuple_id ASC
                """,
                (clean_tenant, clean_policy_id),
            ).fetchall()

        policy = _serialize_policy_row(row)
        policy["tuples"] = [_serialize_tuple_row(t) for t in tuple_rows]
        self.db.circuit_breaker.record_success(clean_tenant)
        return policy

    def write_tuple(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
        expected_version: int,
        object_ref: str,
        relation: str,
        subject_ref: str,
        active: bool = True,
    ) -> dict[str, Any]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_policy_id = _require_non_empty(policy_id, "policy_id")
        clean_object_ref = _validate_ref(object_ref, "object_ref")
        clean_relation = _require_non_empty(relation, "relation")
        clean_subject_ref = _validate_ref(subject_ref, "subject_ref")

        if (
            type(expected_version) is not int
            or expected_version < 1
            or type(active) is not bool
        ):
            raise DomainValidationError(
                "Positive version and explicit active flag required."
            )
        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        now = utc_now_iso()
        new_tuple_id = f"tup_{secrets.token_hex(12)}"

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_policy_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"ReBAC policy '{clean_policy_id}' not found for tenant '{clean_tenant}'."
                )

            current_version: int = row["version"]
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Expected version {expected_version}, but current version is {current_version}.",
                    current_version=current_version,
                )

            if (
                not active
                and conn.execute(
                    """SELECT 1 FROM svd_b10_f09_rebac_tuples WHERE tenant_id=? AND policy_id=?
                   AND object_ref=? AND relation=? AND subject_ref=? AND active=1""",
                    (
                        clean_tenant,
                        clean_policy_id,
                        clean_object_ref,
                        clean_relation,
                        clean_subject_ref,
                    ),
                ).fetchone()
                is None
            ):
                raise ResourceNotFoundError("Active relationship not found.")
            new_version = current_version + 1
            new_zed_token: int = row["zed_token"] + 1
            checksum = _audit_checksum(
                policy_id=clean_policy_id,
                tenant_id=clean_tenant,
                namespace=row["namespace"],
                zed_token=new_zed_token,
                fail_closed=bool(row["fail_closed"]),
                version=new_version,
            )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_reliability_incidents_f09
                SET zed_token = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_zed_token,
                    new_version,
                    checksum,
                    now,
                    clean_tenant,
                    clean_policy_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_reliability_incidents_f09
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (clean_tenant, clean_policy_id),
                ).fetchone()
                latest_version: int = (
                    refreshed["version"] if refreshed is not None else current_version
                )
                raise OptimisticLockError(
                    f"Concurrent update detected; current version is {latest_version}.",
                    current_version=latest_version,
                )

            conn.execute(
                """
                INSERT INTO svd_b10_f09_rebac_tuples
                (tuple_id, policy_id, tenant_id, object_ref, relation, subject_ref,
                 zed_token, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, policy_id, object_ref, relation, subject_ref)
                DO UPDATE SET zed_token = excluded.zed_token, active = excluded.active
                """,
                (
                    new_tuple_id,
                    clean_policy_id,
                    clean_tenant,
                    clean_object_ref,
                    clean_relation,
                    clean_subject_ref,
                    new_zed_token,
                    int(active),
                    now,
                ),
            )
            tuple_row = conn.execute(
                """
                SELECT * FROM svd_b10_f09_rebac_tuples
                WHERE tenant_id = ? AND policy_id = ?
                  AND object_ref = ? AND relation = ? AND subject_ref = ?
                """,
                (
                    clean_tenant,
                    clean_policy_id,
                    clean_object_ref,
                    clean_relation,
                    clean_subject_ref,
                ),
            ).fetchone()

            result = _serialize_tuple_row(tuple_row)
            result["version"] = new_version
            result["audit_checksum"] = checksum

            self.db.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_id=FEATURE_ID,
                resource_id=clean_policy_id,
                operation="write_tuple" if active else "revoke_tuple",
                metadata={
                    "object_ref": clean_object_ref,
                    "relation": clean_relation,
                    "subject_ref": clean_subject_ref,
                    "zed_token": new_zed_token,
                },
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=f"policy/{clean_policy_id}",
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                data={
                    "action": "tuple_written" if active else "tuple_revoked",
                    "policy_id": clean_policy_id,
                    "tuple_id": result["tuple_id"],
                    "object_ref": clean_object_ref,
                    "relation": clean_relation,
                    "subject_ref": clean_subject_ref,
                    "zed_token": new_zed_token,
                    "version": new_version,
                },
            )
        self.db.circuit_breaker.record_success(clean_tenant)
        return result

    def check_permission(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        object_ref: str,
        relation: str,
        subject_ref: str,
        min_zed_token: int = 0,
    ) -> dict[str, Any]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_policy_id = _require_non_empty(policy_id, "policy_id")
        clean_object_ref = _validate_ref(object_ref, "object_ref")
        clean_relation = _require_non_empty(relation, "relation")
        clean_subject_ref = _validate_ref(subject_ref, "subject_ref")
        if type(min_zed_token) is not int or min_zed_token < 0:
            raise DomainValidationError("min_zed_token must be a non-negative integer.")

        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        with closing(self.db.connect()) as conn, conn:
            # The returned revision must describe the same snapshot as the decision.
            conn.execute("BEGIN")
            policy_row = conn.execute(
                """
                SELECT zed_token, fail_closed, status
                FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_policy_id),
            ).fetchone()
            if policy_row is None:
                raise ResourceNotFoundError(
                    f"ReBAC policy '{clean_policy_id}' not found for tenant '{clean_tenant}'."
                )

            current_zed_token: int = policy_row["zed_token"]
            fail_closed = bool(policy_row["fail_closed"])
            if min_zed_token > current_zed_token:
                raise DomainValidationError(
                    f"Requested min_zed_token {min_zed_token} exceeds current zed_token {current_zed_token}.",
                    code="STALE_ZED_TOKEN",
                )

            tuple_row = conn.execute(
                """
                SELECT tuple_id FROM svd_b10_f09_rebac_tuples
                WHERE tenant_id = ? AND policy_id = ?
                  AND object_ref = ? AND relation = ? AND subject_ref = ?
                  AND active = 1
                """,
                (
                    clean_tenant,
                    clean_policy_id,
                    clean_object_ref,
                    clean_relation,
                    clean_subject_ref,
                ),
            ).fetchone()

        allowed = (
            tuple_row is not None and fail_closed and policy_row["status"] == "healthy"
        )
        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_subject_ref,
            feature_id=FEATURE_ID,
            resource_id=clean_policy_id,
            operation="check_permission",
            metadata={
                "object_ref": clean_object_ref,
                "relation": clean_relation,
                "subject_ref": clean_subject_ref,
                "allowed": allowed,
                "zed_token": current_zed_token,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return {
            "allowed": allowed,
            "zed_token": current_zed_token,
            "fail_closed": fail_closed,
        }

    def delete_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        policy_id: str,
    ) -> dict[str, Any]:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_policy_id = _require_non_empty(policy_id, "policy_id")

        self.db.circuit_breaker.check(clean_tenant)
        self.db.rate_limiter.consume(clean_tenant)

        with closing(self.db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT namespace, zed_token FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_policy_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"ReBAC policy '{clean_policy_id}' not found for tenant '{clean_tenant}'."
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_reliability_incidents_f09
                WHERE tenant_id = ? AND id = ?
                """,
                (clean_tenant, clean_policy_id),
            )

            self.db.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_id=FEATURE_ID,
                resource_id=clean_policy_id,
                operation="delete_policy",
                metadata={"namespace": row["namespace"]},
            )
            self.db.emit_cloudevent(
                connection=conn,
                event_type=CLOUDEVENT_TYPE,
                source=CLOUDEVENT_SOURCE,
                subject=f"policy/{clean_policy_id}",
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                data={
                    "action": "policy_deleted",
                    "policy_id": clean_policy_id,
                    "namespace": row["namespace"],
                    "zed_token": row["zed_token"],
                },
            )
        self.db.circuit_breaker.record_success(clean_tenant)
        return {"deleted": True, "id": clean_policy_id}
