"""Production Batch 12 Feature R13-F17: Postgres/Object-Store Partitioning & Backup."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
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
    validate_public_https_url,
    verify_hmac_sha256,
)

F17_EVENT_TYPE = "com.aether.r13.postgres_object_store_partitioning_backup.v1"
F17_FEATURE_CODE = "R13-F17"
F17_EVENT_SOURCE = "svd/prod-batch12/r13-f17"

VALID_RANGE_GRANULARITIES = frozenset({"daily", "weekly", "monthly"})
VALID_CATALOG_STATUSES = frozenset({"active", "paused", "archived"})
MIN_SHARD_COUNT = 2
MAX_SHARD_COUNT = 256
MIN_RETENTION_DAYS = 7
MAX_RETENTION_DAYS = 3650
MAX_LOCAL_SNAPSHOT_BYTES = 8 * 1024 * 1024


def _compute_shard_index(tenant_id: str, partition_key: str, shard_count: int) -> int:
    digest = hashlib.sha256(f"{tenant_id}|{partition_key}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % shard_count


def _decode_base64_payload(payload_b64: str, *, field_name: str) -> bytes:
    if not isinstance(payload_b64, str) or not payload_b64:
        raise DomainValidationError(
            f"{field_name} must be a non-empty base64 string",
            code="INVALID_BASE64",
        )
    if len(payload_b64) > 4 * ((MAX_LOCAL_SNAPSHOT_BYTES + 2) // 3):
        raise DomainValidationError("Snapshot payload exceeds the local limit.")
    try:
        result = base64.b64decode(payload_b64, validate=True)
        if not 0 < len(result) <= MAX_LOCAL_SNAPSHOT_BYTES:
            raise DomainValidationError(
                "Snapshot payload exceeds the local limit or is empty."
            )
        return result
    except (binascii.Error, ValueError) as exc:
        raise DomainValidationError(
            f"{field_name} is not valid base64",
            code="INVALID_BASE64",
        ) from exc


def _require_non_empty_str(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _validate_shard_count(shard_count: int) -> int:
    if (
        isinstance(shard_count, bool)
        or not isinstance(shard_count, int)
        or not (MIN_SHARD_COUNT <= shard_count <= MAX_SHARD_COUNT)
    ):
        raise DomainValidationError(
            f"shard_count must be an integer between {MIN_SHARD_COUNT} and {MAX_SHARD_COUNT}"
        )
    return shard_count


def _validate_range_granularity(range_granularity: str) -> str:
    if range_granularity not in VALID_RANGE_GRANULARITIES:
        allowed = ", ".join(sorted(VALID_RANGE_GRANULARITIES))
        raise DomainValidationError(f"range_granularity must be one of: {allowed}")
    return range_granularity


def _validate_retention_days(retention_days: int) -> int:
    if (
        isinstance(retention_days, bool)
        or not isinstance(retention_days, int)
        or not (MIN_RETENTION_DAYS <= retention_days <= MAX_RETENTION_DAYS)
    ):
        raise DomainValidationError(
            f"retention_days must be an integer between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}"
        )
    return retention_days


def _validate_catalog_status(status: str) -> str:
    if status not in VALID_CATALOG_STATUSES:
        allowed = ", ".join(sorted(VALID_CATALOG_STATUSES))
        raise DomainValidationError(f"status must be one of: {allowed}")
    return status


class StoragePartitionBackupService:
    """Tenant-isolated partition catalog, deterministic SHA-256 sharding, and verified backup snapshots."""

    def __init__(
        self,
        db: Batch12SqliteDatabase,
        *,
        signing_secret: str,
        rate_limiter: TenantTokenBucketLimiter | None = None,
        circuit_breaker: TenantCircuitBreaker | None = None,
    ) -> None:
        if not signing_secret or not signing_secret.strip():
            raise DomainValidationError("signing_secret must be non-empty")
        self._db = db
        self._signing_secret = signing_secret
        self._shared = Batch12SharedRepository(db, signing_secret=signing_secret)
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> None:
        _require_non_empty_str(tenant_id, field_name="tenant_id")
        self._circuit_breaker.assert_closed(tenant_id)
        self._rate_limiter.consume(tenant_id)

    def _catalog_audit_checksum(
        self,
        *,
        catalog_id: str,
        tenant_id: str,
        actor_id: str,
        table_name: str,
        shard_count: int,
        range_granularity: str,
        retention_days: int,
        backup_endpoint: str,
        status: str,
        version: int,
        updated_at: str,
    ) -> str:
        canonical = canonical_json(
            {
                "id": catalog_id,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "table_name": table_name,
                "shard_count": shard_count,
                "range_granularity": range_granularity,
                "retention_days": retention_days,
                "backup_endpoint": backup_endpoint,
                "status": status,
                "version": version,
                "updated_at": updated_at,
            }
        )
        return hmac_sha256_hex(self._signing_secret, canonical)

    def _snapshot_hmac_message(
        self,
        *,
        snapshot_id: str,
        catalog_id: str,
        tenant_id: str,
        partition_key: str,
        shard_index: int,
        size_bytes: int,
        payload_sha256: str,
        created_at: str,
    ) -> str:
        return (
            f"{snapshot_id}|{catalog_id}|{tenant_id}|{partition_key}|"
            f"{shard_index}|{size_bytes}|{payload_sha256}|{created_at}"
        )

    @staticmethod
    def _row_to_catalog(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "table_name": row["table_name"],
            "shard_count": int(row["shard_count"]),
            "range_granularity": row["range_granularity"],
            "retention_days": int(row["retention_days"]),
            "backup_endpoint": row["backup_endpoint"],
            "status": row["status"],
            "version": int(row["version"]),
            "audit_checksum": row["audit_checksum"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_snapshot(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "catalog_id": row["catalog_id"],
            "tenant_id": row["tenant_id"],
            "partition_key": row["partition_key"],
            "shard_index": int(row["shard_index"]),
            "size_bytes": int(row["size_bytes"]),
            "payload_sha256": row["payload_sha256"],
            "snapshot_hmac": row["snapshot_hmac"],
            "restore_verified": bool(row["restore_verified"]),
            "created_at": row["created_at"],
        }

    def record_upstream_failure(self, tenant_id: str) -> bool:
        return self._circuit_breaker.record_failure(tenant_id)

    def create_catalog(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        table_name: str,
        shard_count: int = 16,
        range_granularity: str = "monthly",
        retention_days: int = 90,
        backup_endpoint: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        actor_id = _require_non_empty_str(actor_id, field_name="actor_id")
        table_name = _require_non_empty_str(table_name, field_name="table_name")
        shard_count = _validate_shard_count(shard_count)
        range_granularity = _validate_range_granularity(range_granularity)
        retention_days = _validate_retention_days(retention_days)
        validated_endpoint = validate_public_https_url(
            backup_endpoint, field_name="backup_endpoint"
        )

        idem_payload = {
            "actor_id": actor_id,
            "table_name": table_name,
            "shard_count": shard_count,
            "range_granularity": range_granularity,
            "retention_days": retention_days,
            "backup_endpoint": validated_endpoint,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f17.create_catalog",
                idempotency_key=idempotency_key,
                payload=idem_payload,
            )
            if hit is not None:
                return hit.response

            catalog_id = f"cat_{secrets.token_hex(12)}"
            now = utc_now_iso()
            status = "active"
            version = 1
            audit_checksum = self._catalog_audit_checksum(
                catalog_id=catalog_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                table_name=table_name,
                shard_count=shard_count,
                range_granularity=range_granularity,
                retention_days=retention_days,
                backup_endpoint=validated_endpoint,
                status=status,
                version=version,
                updated_at=now,
            )

            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_storage_partition_catalog_f17 (
                        id, tenant_id, actor_id, table_name, shard_count,
                        range_granularity, retention_days, backup_endpoint,
                        status, version, audit_checksum, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        catalog_id,
                        tenant_id,
                        actor_id,
                        table_name,
                        shard_count,
                        range_granularity,
                        retention_days,
                        validated_endpoint,
                        status,
                        version,
                        audit_checksum,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    f"Partition catalog for table '{table_name}' already exists for tenant '{tenant_id}'",
                    code="DUPLICATE_TABLE_NAME",
                ) from exc

            result = {
                "id": catalog_id,
                "tenant_id": tenant_id,
                "table_name": table_name,
                "shard_count": shard_count,
                "range_granularity": range_granularity,
                "retention_days": retention_days,
                "backup_endpoint": validated_endpoint,
                "status": status,
                "version": version,
                "audit_checksum": audit_checksum,
                "created_at": now,
                "updated_at": now,
            }

            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=F17_FEATURE_CODE,
                operation="create_catalog",
                units=1.0,
                metadata={"catalog_id": catalog_id, "table_name": table_name},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F17_EVENT_TYPE,
                source=F17_EVENT_SOURCE,
                subject=catalog_id,
                data={"action": "catalog_created", "catalog": result},
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f17.create_catalog",
                idempotency_key=idempotency_key,
                payload=idem_payload,
                response=result,
                status_code=201,
            )
            self._circuit_breaker.record_success(tenant_id)
            return result

    def list_catalogs(self, tenant_id: str) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_storage_partition_catalog_f17
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (tenant_id,),
            ).fetchall()
        self._circuit_breaker.record_success(tenant_id)
        return [self._row_to_catalog(row) for row in rows]

    def get_catalog(self, tenant_id: str, catalog_id: str) -> dict[str, Any]:
        self._guard(tenant_id)
        _require_non_empty_str(catalog_id, field_name="catalog_id")
        with closing(self._db.connect()) as conn, conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Partition catalog '{catalog_id}' not found for tenant '{tenant_id}'"
            )
        self._circuit_breaker.record_success(tenant_id)
        return self._row_to_catalog(row)

    def update_catalog(
        self,
        tenant_id: str,
        actor_id: str,
        catalog_id: str,
        *,
        expected_version: int,
        retention_days: int | None = None,
        backup_endpoint: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        actor_id = _require_non_empty_str(actor_id, field_name="actor_id")
        _require_non_empty_str(catalog_id, field_name="catalog_id")

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Partition catalog '{catalog_id}' not found for tenant '{tenant_id}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version for catalog '{catalog_id}': expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )

            new_retention = (
                int(row["retention_days"])
                if retention_days is None
                else _validate_retention_days(retention_days)
            )
            new_endpoint = (
                row["backup_endpoint"]
                if backup_endpoint is None
                else validate_public_https_url(
                    backup_endpoint, field_name="backup_endpoint"
                )
            )
            new_status = (
                row["status"] if status is None else _validate_catalog_status(status)
            )
            new_version = current_version + 1
            now = utc_now_iso()
            audit_checksum = self._catalog_audit_checksum(
                catalog_id=catalog_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                table_name=row["table_name"],
                shard_count=int(row["shard_count"]),
                range_granularity=row["range_granularity"],
                retention_days=new_retention,
                backup_endpoint=new_endpoint,
                status=new_status,
                version=new_version,
                updated_at=now,
            )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_storage_partition_catalog_f17
                SET retention_days = ?,
                    backup_endpoint = ?,
                    status = ?,
                    version = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_retention,
                    new_endpoint,
                    new_status,
                    new_version,
                    audit_checksum,
                    now,
                    catalog_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_storage_partition_catalog_f17
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (catalog_id, tenant_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Concurrent modification detected for catalog '{catalog_id}'",
                    current_version=int(latest["version"]) if latest else -1,
                )
            created_at = row["created_at"]
            table_name = row["table_name"]
            shard_count = int(row["shard_count"])
            range_granularity = row["range_granularity"]

            result = {
                "id": catalog_id,
                "tenant_id": tenant_id,
                "table_name": table_name,
                "shard_count": shard_count,
                "range_granularity": range_granularity,
                "retention_days": new_retention,
                "backup_endpoint": new_endpoint,
                "status": new_status,
                "version": new_version,
                "audit_checksum": audit_checksum,
                "created_at": created_at,
                "updated_at": now,
            }
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=F17_FEATURE_CODE,
                operation="update_catalog",
                units=1.0,
                metadata={"catalog_id": catalog_id, "version": new_version},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F17_EVENT_TYPE,
                source=F17_EVENT_SOURCE,
                subject=catalog_id,
                data={"action": "catalog_updated", "catalog": result},
            )
            self._circuit_breaker.record_success(tenant_id)
            return result

    def delete_catalog(
        self,
        tenant_id: str,
        actor_id: str,
        catalog_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        actor_id = _require_non_empty_str(actor_id, field_name="actor_id")
        _require_non_empty_str(catalog_id, field_name="catalog_id")

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT version, table_name FROM supervideodownloader_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Partition catalog '{catalog_id}' not found for tenant '{tenant_id}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Stale version for catalog '{catalog_id}': expected {expected_version}, got {current_version}",
                    current_version=current_version,
                )
            if conn.execute(
                """SELECT 1 FROM svd_b12_f17_local_objects o
                   JOIN svd_b12_f17_backup_snapshots s ON s.id=o.snapshot_id AND s.tenant_id=o.tenant_id
                   WHERE s.catalog_id=? AND s.tenant_id=? LIMIT 1""",
                (catalog_id, tenant_id),
            ).fetchone():
                raise DomainValidationError(
                    "Local backup objects require a separate retention workflow.",
                    code="BACKUP_HELD",
                )
            snap_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM svd_b12_f17_backup_snapshots
                WHERE catalog_id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            deleted_snapshots = int(snap_count_row["cnt"]) if snap_count_row else 0

            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (catalog_id, tenant_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_storage_partition_catalog_f17
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (catalog_id, tenant_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Concurrent modification detected for catalog '{catalog_id}'",
                    current_version=int(latest["version"]) if latest else -1,
                )
            table_name = row["table_name"]

            result = {
                "deleted": True,
                "id": catalog_id,
                "tenant_id": tenant_id,
                "table_name": table_name,
                "version": expected_version,
                "deleted_snapshots": deleted_snapshots,
            }
            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=F17_FEATURE_CODE,
                operation="delete_catalog",
                units=1.0,
                metadata={
                    "catalog_id": catalog_id,
                    "deleted_snapshots": deleted_snapshots,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F17_EVENT_TYPE,
                source=F17_EVENT_SOURCE,
                subject=catalog_id,
                data={"action": "catalog_deleted", **result},
            )
            self._circuit_breaker.record_success(tenant_id)
            return result

    def create_backup_snapshot(
        self,
        tenant_id: str,
        actor_id: str,
        catalog_id: str,
        *,
        partition_key: str,
        payload_bytes_b64: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        actor_id = _require_non_empty_str(actor_id, field_name="actor_id")
        _require_non_empty_str(catalog_id, field_name="catalog_id")
        partition_key = _require_non_empty_str(
            partition_key, field_name="partition_key"
        )
        payload_bytes = _decode_base64_payload(
            payload_bytes_b64, field_name="payload_bytes_b64"
        )
        payload_sha256 = sha256_hex(payload_bytes)
        size_bytes = len(payload_bytes)

        idem_payload = {
            "actor_id": actor_id,
            "catalog_id": catalog_id,
            "partition_key": partition_key,
            "payload_sha256": payload_sha256,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f17.create_backup_snapshot",
                idempotency_key=idempotency_key,
                payload=idem_payload,
            )
            if hit is not None:
                return hit.response

            catalog = conn.execute(
                """
                SELECT id, shard_count, status FROM supervideodownloader_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if catalog is None:
                raise ResourceNotFoundError(
                    f"Partition catalog '{catalog_id}' not found for tenant '{tenant_id}'"
                )

            if catalog["status"] != "active":
                raise DomainValidationError(
                    "Catalog must be active to create snapshots."
                )
            shard_count = int(catalog["shard_count"])
            shard_index = _compute_shard_index(tenant_id, partition_key, shard_count)
            snapshot_id = f"snp_{secrets.token_hex(12)}"
            created_at = utc_now_iso()
            sig_message = self._snapshot_hmac_message(
                snapshot_id=snapshot_id,
                catalog_id=catalog_id,
                tenant_id=tenant_id,
                partition_key=partition_key,
                shard_index=shard_index,
                size_bytes=size_bytes,
                payload_sha256=payload_sha256,
                created_at=created_at,
            )
            snapshot_hmac = hmac_sha256_hex(self._signing_secret, sig_message)

            conn.execute(
                """
                INSERT INTO svd_b12_f17_backup_snapshots (
                    id, catalog_id, tenant_id, partition_key, shard_index,
                    size_bytes, payload_sha256, snapshot_hmac, restore_verified, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    snapshot_id,
                    catalog_id,
                    tenant_id,
                    partition_key,
                    shard_index,
                    size_bytes,
                    payload_sha256,
                    snapshot_hmac,
                    created_at,
                ),
            )

            result = {
                "id": snapshot_id,
                "catalog_id": catalog_id,
                "tenant_id": tenant_id,
                "partition_key": partition_key,
                "shard_index": shard_index,
                "size_bytes": size_bytes,
                "payload_sha256": payload_sha256,
                "snapshot_hmac": snapshot_hmac,
                "restore_verified": False,
                "created_at": created_at,
            }

            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=F17_FEATURE_CODE,
                operation="create_backup_snapshot",
                units=1.0,
                metadata={
                    "catalog_id": catalog_id,
                    "snapshot_id": snapshot_id,
                    "shard_index": shard_index,
                    "size_bytes": size_bytes,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F17_EVENT_TYPE,
                source=F17_EVENT_SOURCE,
                subject=snapshot_id,
                data={"action": "snapshot_created", "snapshot": result},
            )
            self._shared.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                scope="f17.create_backup_snapshot",
                idempotency_key=idempotency_key,
                payload=idem_payload,
                response=result,
                status_code=201,
            )
            self._circuit_breaker.record_success(tenant_id)
            return result

    def verify_restore_drill(
        self,
        tenant_id: str,
        actor_id: str,
        snapshot_id: str,
        *,
        candidate_payload_b64: str,
    ) -> dict[str, Any]:
        self._guard(tenant_id)
        actor_id = _require_non_empty_str(actor_id, field_name="actor_id")
        _require_non_empty_str(snapshot_id, field_name="snapshot_id")
        candidate_bytes = _decode_base64_payload(
            candidate_payload_b64, field_name="candidate_payload_b64"
        )
        candidate_sha256 = sha256_hex(candidate_bytes)

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM svd_b12_f17_backup_snapshots
                WHERE id = ? AND tenant_id = ?
                """,
                (snapshot_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Backup snapshot '{snapshot_id}' not found for tenant '{tenant_id}'"
                )

            sig_message = self._snapshot_hmac_message(
                snapshot_id=row["id"],
                catalog_id=row["catalog_id"],
                tenant_id=row["tenant_id"],
                partition_key=row["partition_key"],
                shard_index=int(row["shard_index"]),
                size_bytes=int(row["size_bytes"]),
                payload_sha256=row["payload_sha256"],
                created_at=row["created_at"],
            )
            if not verify_hmac_sha256(
                self._signing_secret, sig_message, row["snapshot_hmac"]
            ):
                raise DomainValidationError(
                    "Stored snapshot HMAC verification failed",
                    code="CHECKSUM_MISMATCH",
                )

            if len(candidate_bytes) != row["size_bytes"] or not hmac.compare_digest(
                row["payload_sha256"], candidate_sha256
            ):
                raise DomainValidationError(
                    "Restore drill candidate payload SHA-256 does not match snapshot",
                    code="CHECKSUM_MISMATCH",
                )

            if row["restore_verified"]:
                return self._row_to_snapshot(row) | {
                    "candidate_sha256": candidate_sha256,
                    "verification_mode": "candidate_checksum_only",
                }
            conn.execute(
                """
                UPDATE svd_b12_f17_backup_snapshots
                SET restore_verified = 1
                WHERE id = ? AND tenant_id = ?
                """,
                (snapshot_id, tenant_id),
            )

            verified_at = utc_now_iso()
            result = self._row_to_snapshot(row)
            result["restore_verified"] = True
            result["candidate_sha256"] = candidate_sha256
            result["verification_mode"] = "candidate_checksum_only"
            result["verified_at"] = verified_at

            self._shared.record_usage(
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=F17_FEATURE_CODE,
                operation="verify_restore_drill",
                units=1.0,
                metadata={"snapshot_id": snapshot_id, "verified": True},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=tenant_id,
                event_type=F17_EVENT_TYPE,
                source=F17_EVENT_SOURCE,
                subject=snapshot_id,
                data={"action": "restore_drill_verified", "snapshot": result},
            )
            self._circuit_breaker.record_success(tenant_id)
            return result

    def list_snapshots(
        self, tenant_id: str, catalog_id: str | None = None
    ) -> list[dict[str, Any]]:
        self._guard(tenant_id)
        with closing(self._db.connect()) as conn, conn:
            if catalog_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_f17_backup_snapshots
                    WHERE tenant_id = ? AND catalog_id = ?
                    ORDER BY created_at DESC, id DESC
                    """,
                    (tenant_id, catalog_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM svd_b12_f17_backup_snapshots
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC, id DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        self._circuit_breaker.record_success(tenant_id)
        return [self._row_to_snapshot(row) for row in rows]
