"""R13-F78: Multi-Cloud Migration Orchestrator service backed by live SQLite WAL."""

from __future__ import annotations

import hmac
import re
import secrets
from typing import Any

from core.prod_batch8.repositories import (
    Batch8SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F78"
EVENT_SOURCE = "/svd/batch8/f78/multicloud-migration"
IDEMPOTENCY_SCOPE = "f78.create_migration"

VALID_PROVIDERS: frozenset[str] = frozenset({"s3", "azure", "gcp", "r2"})
MIN_TARGET_TB_PER_DAY = 100.0
DEFAULT_ADAPTIVE_POOL_SIZE = 32
MIN_ADAPTIVE_POOL_SIZE = 4

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "planned": frozenset({"preflight", "failed"}),
    "preflight": frozenset({"syncing", "failed"}),
    "syncing": frozenset({"verifying", "paused", "failed"}),
    "verifying": frozenset({"cutover_ready", "paused", "failed"}),
    "paused": frozenset({"syncing", "failed"}),
    "cutover_ready": frozenset({"completed", "failed"}),
    "completed": frozenset(),
    "failed": frozenset(),
}


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(
            f"'{field_name}' must be a non-empty string.",
            code="INVALID_FIELD",
        )
    return value.strip()


def _validate_provider(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(
            f"'{field_name}' must be one of {sorted(VALID_PROVIDERS)}.",
            code="INVALID_PROVIDER",
        )
    normalized = value.strip().lower()
    if normalized not in VALID_PROVIDERS:
        raise DomainValidationError(
            f"Invalid {field_name} '{value}'. Allowed: {sorted(VALID_PROVIDERS)}.",
            code="INVALID_PROVIDER",
        )
    return normalized


def _validate_sha256_hex(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(
            f"'{field_name}' must be a 64-character hex SHA-256 string.",
            code="INVALID_SHA256",
        )
    normalized = value.strip().lower()
    if not _SHA256_RE.match(normalized):
        raise DomainValidationError(
            f"'{field_name}' must be a 64-character hex SHA-256 string.",
            code="INVALID_SHA256",
        )
    return normalized


def _validate_size_bytes(size_bytes: int) -> int:
    if (
        isinstance(size_bytes, bool)
        or not isinstance(size_bytes, int)
        or size_bytes < 0
    ):
        raise DomainValidationError(
            "'size_bytes' must be a non-negative integer.",
            code="INVALID_SIZE_BYTES",
        )
    return size_bytes


class MultiCloudMigrationService:
    """Orchestrates multi-cloud object migrations with adaptive throttling and hash verification."""

    def __init__(self, db: Batch8SqliteDatabase) -> None:
        self.db = db

    def _guard(self, tenant_id: str) -> str:
        clean_tenant = _require_non_empty(tenant_id, "tenant_id")
        self.db.rate_limiter.consume(clean_tenant)
        self.db.circuit_breaker.check(clean_tenant)
        return clean_tenant

    @staticmethod
    def _object_row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "object_id": row["object_id"],
            "migration_id": row["migration_id"],
            "tenant_id": row["tenant_id"],
            "object_key": row["object_key"],
            "size_bytes": int(row["size_bytes"]),
            "source_sha256": row["source_sha256"],
            "dest_sha256": row["dest_sha256"],
            "verified": bool(row["verified"]),
            "state": row["state"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _migration_row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "migration_id": row["migration_id"],
            "tenant_id": row["tenant_id"],
            "migration_name": row["migration_name"],
            "source_provider": row["source_provider"],
            "source_uri": row["source_uri"],
            "dest_provider": row["dest_provider"],
            "dest_uri": row["dest_uri"],
            "total_tb": float(row["total_tb"]),
            "target_tb_per_day": float(row["target_tb_per_day"]),
            "cutover_window_utc": row["cutover_window_utc"],
            "adaptive_pool_size": int(row["adaptive_pool_size"]),
            "throttle_events": int(row["throttle_events"]),
            "state": row["state"],
            "manifest_hash_sha256": row["manifest_hash_sha256"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "deleted_at": row["deleted_at"],
        }

    def create_migration(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        migration_name: str,
        source_provider: str,
        source_uri: str,
        dest_provider: str,
        dest_uri: str,
        total_tb: float,
        target_tb_per_day: float = 100.0,
        cutover_window_utc: str,
        objects: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_name = _require_non_empty(migration_name, "migration_name")
        clean_src_provider = _validate_provider(source_provider, "source_provider")
        clean_dst_provider = _validate_provider(dest_provider, "dest_provider")
        clean_src_uri = _require_non_empty(source_uri, "source_uri")
        clean_dst_uri = _require_non_empty(dest_uri, "dest_uri")
        clean_cutover = _require_non_empty(cutover_window_utc, "cutover_window_utc")

        if clean_src_uri == clean_dst_uri:
            raise DomainValidationError(
                "'source_uri' and 'dest_uri' must differ.",
                code="IDENTICAL_ENDPOINTS",
            )

        if isinstance(total_tb, bool) or float(total_tb) <= 0.0:
            raise DomainValidationError(
                "'total_tb' must be greater than 0.",
                code="INVALID_TOTAL_TB",
            )
        clean_total_tb = float(total_tb)

        if (
            isinstance(target_tb_per_day, bool)
            or float(target_tb_per_day) < MIN_TARGET_TB_PER_DAY
        ):
            raise DomainValidationError(
                f"'target_tb_per_day' must be >= {MIN_TARGET_TB_PER_DAY}.",
                code="THROUGHPUT_TARGET_TOO_LOW",
            )
        clean_target_tb = float(target_tb_per_day)

        normalized_objects: list[dict[str, Any]] = []
        for idx, obj in enumerate(objects or []):
            if not isinstance(obj, dict):
                raise DomainValidationError(
                    f"objects[{idx}] must be a dictionary.",
                    code="INVALID_OBJECT_ENTRY",
                )
            obj_key = _require_non_empty(obj.get("object_key", ""), "object_key")
            obj_size = _validate_size_bytes(obj.get("size_bytes", -1))
            obj_src_hash = _validate_sha256_hex(
                obj.get("source_sha256", ""), "source_sha256"
            )
            normalized_objects.append(
                {
                    "object_key": obj_key,
                    "size_bytes": obj_size,
                    "source_sha256": obj_src_hash,
                }
            )

        request_payload = {
            "migration_name": clean_name,
            "source_provider": clean_src_provider,
            "source_uri": clean_src_uri,
            "dest_provider": clean_dst_provider,
            "dest_uri": clean_dst_uri,
            "total_tb": clean_total_tb,
            "target_tb_per_day": clean_target_tb,
            "cutover_window_utc": clean_cutover,
            "objects": normalized_objects,
        }

        cached = self.db.check_idempotency(
            tenant_id=clean_tenant,
            scope=IDEMPOTENCY_SCOPE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        migration_id = f"mig_{secrets.token_hex(12)}"
        now = utc_now_iso()
        manifest_hash = sha256_hex(canonical_json(request_payload).encode("utf-8"))

        created_objects: list[dict[str, Any]] = []
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b8_f78_migrations
                (migration_id, tenant_id, migration_name, source_provider, source_uri,
                 dest_provider, dest_uri, total_tb, target_tb_per_day, cutover_window_utc,
                 adaptive_pool_size, throttle_events, state, manifest_hash_sha256,
                 version, created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'planned', ?, 1, ?, ?, NULL)
                """,
                (
                    migration_id,
                    clean_tenant,
                    clean_name,
                    clean_src_provider,
                    clean_src_uri,
                    clean_dst_provider,
                    clean_dst_uri,
                    clean_total_tb,
                    clean_target_tb,
                    clean_cutover,
                    DEFAULT_ADAPTIVE_POOL_SIZE,
                    manifest_hash,
                    now,
                    now,
                ),
            )
            for obj in normalized_objects:
                object_id = f"obj_{secrets.token_hex(12)}"
                conn.execute(
                    """
                    INSERT INTO svd_b8_f78_migration_objects
                    (object_id, migration_id, tenant_id, object_key, size_bytes,
                     source_sha256, dest_sha256, verified, state, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 'queued', ?)
                    """,
                    (
                        object_id,
                        migration_id,
                        clean_tenant,
                        obj["object_key"],
                        obj["size_bytes"],
                        obj["source_sha256"],
                        now,
                    ),
                )
                created_objects.append(
                    {
                        "object_id": object_id,
                        "migration_id": migration_id,
                        "tenant_id": clean_tenant,
                        "object_key": obj["object_key"],
                        "size_bytes": obj["size_bytes"],
                        "source_sha256": obj["source_sha256"],
                        "dest_sha256": None,
                        "verified": False,
                        "state": "queued",
                        "updated_at": now,
                    }
                )

        result = {
            "migration_id": migration_id,
            "tenant_id": clean_tenant,
            "migration_name": clean_name,
            "source_provider": clean_src_provider,
            "source_uri": clean_src_uri,
            "dest_provider": clean_dst_provider,
            "dest_uri": clean_dst_uri,
            "total_tb": clean_total_tb,
            "target_tb_per_day": clean_target_tb,
            "cutover_window_utc": clean_cutover,
            "adaptive_pool_size": DEFAULT_ADAPTIVE_POOL_SIZE,
            "throttle_events": 0,
            "state": "planned",
            "manifest_hash_sha256": manifest_hash,
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "deleted_at": None,
            "objects": created_objects,
            "verified_count": 0,
        }

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=migration_id,
            operation="migration.create",
            units=clean_total_tb,
            unit_kind="tb_planned",
            metadata={
                "source_provider": clean_src_provider,
                "dest_provider": clean_dst_provider,
                "object_count": len(created_objects),
            },
        )
        self.db.emit_cloudevent(
            event_type="com.svd.batch8.f78.migration.created",
            source=EVENT_SOURCE,
            subject=f"migrations/{migration_id}",
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "migration_id": migration_id,
                "state": "planned",
                "source_provider": clean_src_provider,
                "dest_provider": clean_dst_provider,
                "total_tb": clean_total_tb,
                "target_tb_per_day": clean_target_tb,
                "manifest_hash_sha256": manifest_hash,
            },
        )
        self.db.save_idempotency(
            tenant_id=clean_tenant,
            scope=IDEMPOTENCY_SCOPE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return 201, result

    def list_migrations(self, *, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC, migration_id DESC
                """,
                (clean_tenant,),
            ).fetchall()
        return [self._migration_row_to_dict(row) for row in rows]

    def get_migration(self, *, tenant_id: str, migration_id: str) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_migration_id = _require_non_empty(migration_id, "migration_id")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Migration '{clean_migration_id}' not found."
                )
            obj_rows = conn.execute(
                """
                SELECT *
                FROM svd_b8_f78_migration_objects
                WHERE tenant_id = ? AND migration_id = ?
                ORDER BY object_key ASC
                """,
                (clean_tenant, clean_migration_id),
            ).fetchall()

        data = self._migration_row_to_dict(row)
        objects = [self._object_row_to_dict(o) for o in obj_rows]
        data["objects"] = objects
        data["verified_count"] = sum(1 for o in objects if o["verified"])
        return data

    def transition_migration(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        migration_id: str,
        expected_version: int,
        target_state: str,
        cutover_window_utc: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_migration_id = _require_non_empty(migration_id, "migration_id")
        clean_target_state = _require_non_empty(target_state, "target_state").lower()
        clean_cutover = (
            _require_non_empty(cutover_window_utc, "cutover_window_utc")
            if cutover_window_utc is not None
            else None
        )

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT state, version, cutover_window_utc
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Migration '{clean_migration_id}' not found."
                )

            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version {expected_version}; current version is {current_version}.",
                    current_version=current_version,
                )

            current_state = row["state"]
            allowed = ALLOWED_TRANSITIONS.get(current_state, frozenset())
            if clean_target_state not in allowed:
                raise DomainValidationError(
                    f"Invalid state transition '{current_state}' -> '{clean_target_state}'.",
                    code="INVALID_STATE_TRANSITION",
                )

            now = utc_now_iso()
            next_cutover = (
                clean_cutover
                if clean_cutover is not None
                else row["cutover_window_utc"]
            )
            cursor = conn.execute(
                """
                UPDATE svd_b8_f78_migrations
                SET state = ?, cutover_window_utc = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND migration_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    clean_target_state,
                    next_cutover,
                    now,
                    clean_tenant,
                    clean_migration_id,
                    expected_version,
                ),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b8_f78_migrations
                    WHERE tenant_id = ? AND migration_id = ?
                    """,
                    (clean_tenant, clean_migration_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Concurrent modification detected for migration '{clean_migration_id}'.",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_migration_id,
            operation="migration.transition",
            units=1.0,
            unit_kind="ops",
            metadata={
                "from_state": current_state,
                "to_state": clean_target_state,
            },
        )
        self.db.emit_cloudevent(
            event_type="com.svd.batch8.f78.migration.transitioned",
            source=EVENT_SOURCE,
            subject=f"migrations/{clean_migration_id}",
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "migration_id": clean_migration_id,
                "from_state": current_state,
                "to_state": clean_target_state,
                "cutover_window_utc": next_cutover,
                "version": expected_version + 1,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return self.get_migration(
            tenant_id=clean_tenant, migration_id=clean_migration_id
        )

    def record_throttle_and_adapt(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        migration_id: str,
        expected_version: int,
        throttle_count: int = 1,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_migration_id = _require_non_empty(migration_id, "migration_id")

        if (
            isinstance(throttle_count, bool)
            or not isinstance(throttle_count, int)
            or throttle_count < 1
        ):
            raise DomainValidationError(
                "'throttle_count' must be a positive integer.",
                code="INVALID_THROTTLE_COUNT",
            )

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT adaptive_pool_size, throttle_events, version
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Migration '{clean_migration_id}' not found."
                )

            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version {expected_version}; current version is {current_version}.",
                    current_version=current_version,
                )

            prev_pool = int(row["adaptive_pool_size"])
            new_pool = max(MIN_ADAPTIVE_POOL_SIZE, prev_pool // 2)
            new_throttles = int(row["throttle_events"]) + throttle_count
            now = utc_now_iso()

            cursor = conn.execute(
                """
                UPDATE svd_b8_f78_migrations
                SET adaptive_pool_size = ?, throttle_events = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND migration_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_pool,
                    new_throttles,
                    now,
                    clean_tenant,
                    clean_migration_id,
                    expected_version,
                ),
            )
            if cursor.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b8_f78_migrations
                    WHERE tenant_id = ? AND migration_id = ?
                    """,
                    (clean_tenant, clean_migration_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Concurrent modification detected for migration '{clean_migration_id}'.",
                    current_version=int(latest["version"])
                    if latest
                    else current_version,
                )

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_migration_id,
            operation="migration.throttle_adapt",
            units=float(throttle_count),
            unit_kind="throttle_events",
            metadata={
                "previous_pool_size": prev_pool,
                "new_pool_size": new_pool,
                "total_throttle_events": new_throttles,
            },
        )
        self.db.emit_cloudevent(
            event_type="com.svd.batch8.f78.migration.throttled",
            source=EVENT_SOURCE,
            subject=f"migrations/{clean_migration_id}",
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "migration_id": migration_id,
                "throttle_count": throttle_count,
                "throttle_events": new_throttles,
                "previous_pool_size": prev_pool,
                "adaptive_pool_size": new_pool,
                "version": expected_version + 1,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return self.get_migration(
            tenant_id=clean_tenant, migration_id=clean_migration_id
        )

    def verify_object_hash(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        migration_id: str,
        object_key: str,
        size_bytes: int,
        source_sha256: str,
        dest_sha256: str,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_migration_id = _require_non_empty(migration_id, "migration_id")
        clean_key = _require_non_empty(object_key, "object_key")
        clean_size = _validate_size_bytes(size_bytes)
        clean_src_hash = _validate_sha256_hex(source_sha256, "source_sha256")
        clean_dst_hash = _validate_sha256_hex(dest_sha256, "dest_sha256")

        matched = hmac.compare_digest(clean_src_hash, clean_dst_hash)
        verified_int = 1 if matched else 0
        state = "verified" if matched else "hash_mismatch"
        now = utc_now_iso()

        with self.db.connect() as conn:
            mig = conn.execute(
                """
                SELECT migration_id
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            if mig is None:
                raise ResourceNotFoundError(
                    f"Migration '{clean_migration_id}' not found."
                )

            existing = conn.execute(
                """
                SELECT object_id
                FROM svd_b8_f78_migration_objects
                WHERE tenant_id = ? AND migration_id = ? AND object_key = ?
                """,
                (clean_tenant, clean_migration_id, clean_key),
            ).fetchone()
            if existing is not None:
                object_id = existing["object_id"]
                conn.execute(
                    """
                    UPDATE svd_b8_f78_migration_objects
                    SET size_bytes = ?, source_sha256 = ?, dest_sha256 = ?,
                        verified = ?, state = ?, updated_at = ?
                    WHERE object_id = ? AND tenant_id = ?
                    """,
                    (
                        clean_size,
                        clean_src_hash,
                        clean_dst_hash,
                        verified_int,
                        state,
                        now,
                        object_id,
                        clean_tenant,
                    ),
                )
            else:
                object_id = f"obj_{secrets.token_hex(12)}"
                conn.execute(
                    """
                    INSERT INTO svd_b8_f78_migration_objects
                    (object_id, migration_id, tenant_id, object_key, size_bytes,
                     source_sha256, dest_sha256, verified, state, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        object_id,
                        clean_migration_id,
                        clean_tenant,
                        clean_key,
                        clean_size,
                        clean_src_hash,
                        clean_dst_hash,
                        verified_int,
                        state,
                        now,
                    ),
                )

        result = {
            "object_id": object_id,
            "migration_id": clean_migration_id,
            "tenant_id": clean_tenant,
            "object_key": clean_key,
            "size_bytes": clean_size,
            "source_sha256": clean_src_hash,
            "dest_sha256": clean_dst_hash,
            "verified": matched,
            "state": state,
            "updated_at": now,
        }

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_migration_id,
            operation="migration.verify_object_hash",
            units=float(clean_size),
            unit_kind="bytes_verified",
            metadata={
                "object_id": object_id,
                "object_key": clean_key,
                "verified": matched,
                "state": state,
            },
        )
        self.db.emit_cloudevent(
            event_type="com.svd.batch8.f78.object.verified"
            if matched
            else "com.svd.batch8.f78.object.hash_mismatch",
            source=EVENT_SOURCE,
            subject=f"migrations/{clean_migration_id}/objects/{object_id}",
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "migration_id": clean_migration_id,
                "object_id": object_id,
                "object_key": clean_key,
                "size_bytes": clean_size,
                "verified": matched,
                "state": state,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return result

    def delete_migration(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        migration_id: str,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty(actor_id, "actor_id")
        clean_migration_id = _require_non_empty(migration_id, "migration_id")

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT migration_id
                FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ?
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Migration '{clean_migration_id}' not found."
                )

            child_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM svd_b8_f78_migration_objects
                WHERE tenant_id = ? AND migration_id = ?
                """,
                (clean_tenant, clean_migration_id),
            ).fetchone()
            cascaded_objects = int(child_count_row["cnt"]) if child_count_row else 0

            conn.execute(
                """
                DELETE FROM svd_b8_f78_migrations
                WHERE tenant_id = ? AND migration_id = ?
                """,
                (clean_tenant, clean_migration_id),
            )

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_migration_id,
            operation="migration.delete",
            units=1.0,
            unit_kind="ops",
            metadata={"cascaded_objects": cascaded_objects},
        )
        self.db.emit_cloudevent(
            event_type="com.svd.batch8.f78.migration.deleted",
            source=EVENT_SOURCE,
            subject=f"migrations/{clean_migration_id}",
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "migration_id": clean_migration_id,
                "cascaded_objects": cascaded_objects,
            },
        )
        self.db.circuit_breaker.record_success(clean_tenant)
        return {
            "deleted": True,
            "migration_id": clean_migration_id,
            "tenant_id": clean_tenant,
            "cascaded_objects": cascaded_objects,
        }
