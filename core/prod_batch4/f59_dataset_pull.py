"""R13-F59: AI Dataset Parquet/WebDataset Pull service."""

from __future__ import annotations

import io
import json
import random
import secrets
import tarfile
from typing import Any

from core.prod_batch4.repositories import (
    Batch4SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F59"
EVENT_TYPE = "com.aether.r13.ai_dataset_parquet_webdataset_pull.v1"
ALLOWED_COMMERCIAL_LICENSES = frozenset(
    {"apache-2.0", "mit", "cc-by-4.0", "bsd-3-clause", "cc0-1.0"}
)
BLOCKED_LICENSES = frozenset(
    {"cc-by-nc-4.0", "cc-by-nc-sa-4.0", "non-commercial", "proprietary"}
)
VALID_FORMATS = frozenset({"parquet", "webdataset_tar"})


def build_tar_offset_index(payload_bytes: bytes) -> dict[str, dict[str, int]]:
    """Extract member byte offsets and sizes from a TAR payload, or fall back to raw_shard."""
    try:
        with tarfile.open(fileobj=io.BytesIO(payload_bytes), mode="r:*") as archive:
            index = {
                member.name: {
                    "offset": int(member.offset_data),
                    "size": int(member.size),
                }
                for member in archive.getmembers()
            }
    except (tarfile.TarError, OSError, EOFError):
        return {"raw_shard": {"offset": 0, "size": len(payload_bytes)}}
    if not index:
        return {"raw_shard": {"offset": 0, "size": len(payload_bytes)}}
    return index


def validate_parquet_magic(payload_bytes: bytes) -> bool:
    """Return True when payload starts and ends with the 4-byte Parquet PAR1 magic."""
    return (
        len(payload_bytes) >= 8
        and payload_bytes[:4] == b"PAR1"
        and payload_bytes[-4:] == b"PAR1"
    )


def plan_epoch_prefetch_order(*, total_shards: int, epoch: int, seed: int) -> list[int]:
    """Deterministic R38 epoch-order prefetcher using Fisher-Yates shuffle."""
    if total_shards < 0:
        raise DomainValidationError("total_shards must be non-negative.")
    if epoch < 0:
        raise DomainValidationError("epoch must be non-negative.")
    order = list(range(total_shards))
    rng = random.Random(f"{seed}:{epoch}")
    for idx in range(total_shards - 1, 0, -1):
        swap_idx = rng.randint(0, idx)
        order[idx], order[swap_idx] = order[swap_idx], order[idx]
    return order


class AiDatasetPullService:
    """Tenant-scoped Parquet and WebDataset TAR pull, shard indexer, and prefetcher."""

    def __init__(
        self,
        db: Batch4SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self.db = db
        self.limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    @staticmethod
    def _row_to_pull(row: Any) -> dict[str, Any]:
        return {
            "pull_id": str(row["pull_id"]),
            "tenant_id": str(row["tenant_id"]),
            "dataset_name": str(row["dataset_name"]),
            "dataset_format": str(row["dataset_format"]),
            "license_spdx": str(row["license_spdx"]),
            "total_shards": int(row["total_shards"]),
            "shards_indexed": int(row["shards_indexed"]),
            "bytes_pulled": int(row["bytes_pulled"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_shard(row: Any) -> dict[str, Any]:
        return {
            "shard_id": str(row["shard_id"]),
            "pull_id": str(row["pull_id"]),
            "tenant_id": str(row["tenant_id"]),
            "shard_index": int(row["shard_index"]),
            "shard_format": str(row["shard_format"]),
            "byte_length": int(row["byte_length"]),
            "sha256_hex": str(row["sha256_hex"]),
            "tar_index": json.loads(str(row["tar_index_json"])),
            "created_at": str(row["created_at"]),
        }

    def create_pull(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        dataset_name: str,
        dataset_format: str,
        license_spdx: str,
        total_shards: int,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.limiter.consume(tenant_id)
        cleaned_name = dataset_name.strip()
        if not cleaned_name:
            raise DomainValidationError("dataset_name must be non-empty.")

        cleaned_format = dataset_format.strip().lower()
        if cleaned_format not in VALID_FORMATS:
            raise DomainValidationError(
                f"Unsupported dataset_format '{dataset_format}'. "
                f"Must be one of {sorted(VALID_FORMATS)}."
            )

        if total_shards <= 0:
            raise DomainValidationError("total_shards must be greater than zero.")

        normalized_license = license_spdx.strip().lower()
        if (
            normalized_license in BLOCKED_LICENSES
            or normalized_license not in ALLOWED_COMMERCIAL_LICENSES
        ):
            raise DomainValidationError(
                f"Dataset license '{license_spdx}' is not permitted for commercial pull.",
                code="LICENSE_BLOCKED",
            )

        request_payload = {
            "dataset_name": cleaned_name,
            "dataset_format": cleaned_format,
            "license_spdx": normalized_license,
            "total_shards": total_shards,
        }
        hit = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        pull_id = f"dp_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO svd_b4_dataset_pulls (
                pull_id, tenant_id, dataset_name, dataset_format, license_spdx,
                total_shards, shards_indexed, bytes_pulled, status, version,
                deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'ready', 1, 0, ?, ?)
            """,
            (
                pull_id,
                tenant_id,
                cleaned_name,
                cleaned_format,
                normalized_license,
                total_shards,
                now,
                now,
            ),
        )
        self.db.conn.commit()

        record = self.get_pull(tenant_id, pull_id)
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=pull_id,
            actor_id=actor_id,
            bytes_transferred=0,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"dataset_pull/{pull_id}",
            data={
                "action": "created",
                "pull_id": pull_id,
                "actor_id": actor_id,
                "dataset_name": cleaned_name,
                "dataset_format": cleaned_format,
                "license_spdx": normalized_license,
                "total_shards": total_shards,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_pulls(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self.db.conn.execute(
            """
            SELECT pull_id, tenant_id, dataset_name, dataset_format, license_spdx,
                   total_shards, shards_indexed, bytes_pulled, status, version,
                   created_at, updated_at
            FROM svd_b4_dataset_pulls
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_pull(r) for r in rows]

    def get_pull(self, tenant_id: str, pull_id: str) -> dict[str, Any]:
        row = self.db.conn.execute(
            """
            SELECT pull_id, tenant_id, dataset_name, dataset_format, license_spdx,
                   total_shards, shards_indexed, bytes_pulled, status, version,
                   created_at, updated_at
            FROM svd_b4_dataset_pulls
            WHERE tenant_id = ? AND pull_id = ? AND deleted = 0
            """,
            (tenant_id, pull_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Dataset pull '{pull_id}' not found.")
        return self._row_to_pull(row)

    def ingest_shard(
        self,
        tenant_id: str,
        actor_id: str,
        pull_id: str,
        *,
        shard_index: int,
        payload_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        self.limiter.consume(tenant_id)
        pull = self.get_pull(tenant_id, pull_id)
        if pull["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for dataset pull '{pull_id}'.",
                current_version=pull["version"],
            )

        if shard_index < 0 or shard_index >= pull["total_shards"]:
            raise DomainValidationError(
                f"shard_index {shard_index} out of range [0, {pull['total_shards'] - 1}]."
            )

        if not payload_bytes:
            raise DomainValidationError("payload_bytes must be non-empty.")

        existing = self.db.conn.execute(
            """
            SELECT shard_id
            FROM svd_b4_dataset_shards
            WHERE tenant_id = ? AND pull_id = ? AND shard_index = ?
            """,
            (tenant_id, pull_id, shard_index),
        ).fetchone()
        if existing is not None:
            raise DomainValidationError(
                f"Shard index {shard_index} already exists for dataset pull '{pull_id}'.",
                code="DUPLICATE_SHARD",
            )

        dataset_format = pull["dataset_format"]
        if dataset_format == "parquet" and not validate_parquet_magic(payload_bytes):
            raise DomainValidationError(
                "Parquet shard missing PAR1 magic header/footer.",
                code="INVALID_PARQUET_SHARD",
            )

        if dataset_format == "webdataset_tar":
            tar_index = build_tar_offset_index(payload_bytes)
        else:
            tar_index = {"parquet_magic": {"offset": 0, "size": len(payload_bytes)}}

        shard_id = f"ds_{secrets.token_hex(8)}"
        byte_length = len(payload_bytes)
        digest = sha256_hex(payload_bytes)
        now = utc_now_iso()

        self.db.conn.execute(
            """
            INSERT INTO svd_b4_dataset_shards (
                shard_id, pull_id, tenant_id, shard_index, shard_format,
                byte_length, sha256_hex, tar_index_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                shard_id,
                pull_id,
                tenant_id,
                shard_index,
                dataset_format,
                byte_length,
                digest,
                canonical_json(tar_index),
                now,
            ),
        )

        new_shards_indexed = pull["shards_indexed"] + 1
        new_bytes_pulled = pull["bytes_pulled"] + byte_length
        new_status = (
            "completed" if new_shards_indexed >= pull["total_shards"] else "ingesting"
        )

        cur = self.db.conn.execute(
            """
            UPDATE svd_b4_dataset_pulls
            SET shards_indexed = ?, bytes_pulled = ?, status = ?,
                version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND pull_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_shards_indexed,
                new_bytes_pulled,
                new_status,
                now,
                tenant_id,
                pull_id,
                expected_version,
            ),
        )
        if cur.rowcount == 0:
            self.db.conn.rollback()
            current = self.get_pull(tenant_id, pull_id)
            raise OptimisticLockError(
                f"Version mismatch for dataset pull '{pull_id}'.",
                current_version=current["version"],
            )
        self.db.conn.commit()

        shard_row = self.db.conn.execute(
            """
            SELECT shard_id, pull_id, tenant_id, shard_index, shard_format,
                   byte_length, sha256_hex, tar_index_json, created_at
            FROM svd_b4_dataset_shards
            WHERE tenant_id = ? AND shard_id = ?
            """,
            (tenant_id, shard_id),
        ).fetchone()
        shard_record = self._row_to_shard(shard_row)
        updated_pull = self.get_pull(tenant_id, pull_id)

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=pull_id,
            actor_id=actor_id,
            bytes_transferred=byte_length,
            units_consumed=1,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"dataset_pull/{pull_id}/shard/{shard_index}",
            data={
                "action": "shard_ingested",
                "pull_id": pull_id,
                "shard_id": shard_id,
                "shard_index": shard_index,
                "shard_format": dataset_format,
                "byte_length": byte_length,
                "sha256_hex": digest,
                "status": new_status,
                "actor_id": actor_id,
            },
        )
        return {**updated_pull, "shard": shard_record}

    def list_shards(self, tenant_id: str, pull_id: str) -> list[dict[str, Any]]:
        self.get_pull(tenant_id, pull_id)
        rows = self.db.conn.execute(
            """
            SELECT shard_id, pull_id, tenant_id, shard_index, shard_format,
                   byte_length, sha256_hex, tar_index_json, created_at
            FROM svd_b4_dataset_shards
            WHERE tenant_id = ? AND pull_id = ?
            ORDER BY shard_index ASC
            """,
            (tenant_id, pull_id),
        ).fetchall()
        return [self._row_to_shard(r) for r in rows]

    def plan_epoch_prefetch(
        self,
        tenant_id: str,
        pull_id: str,
        *,
        epoch: int,
        seed: int = 42,
    ) -> dict[str, Any]:
        if epoch < 0:
            raise DomainValidationError("epoch must be non-negative.")
        pull = self.get_pull(tenant_id, pull_id)
        return {
            "pull_id": pull_id,
            "epoch": epoch,
            "seed": seed,
            "shard_order": plan_epoch_prefetch_order(
                total_shards=pull["total_shards"],
                epoch=epoch,
                seed=seed,
            ),
        }

    def delete_pull(
        self,
        tenant_id: str,
        actor_id: str,
        pull_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        pull = self.get_pull(tenant_id, pull_id)
        if pull["version"] != expected_version:
            raise OptimisticLockError(
                f"Version mismatch for dataset pull '{pull_id}'.",
                current_version=pull["version"],
            )

        self.db.conn.execute(
            """
            DELETE FROM svd_b4_dataset_shards
            WHERE tenant_id = ? AND pull_id = ?
            """,
            (tenant_id, pull_id),
        )
        now = utc_now_iso()
        cur = self.db.conn.execute(
            """
            UPDATE svd_b4_dataset_pulls
            SET deleted = 1, status = 'deleted', version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND pull_id = ? AND version = ? AND deleted = 0
            """,
            (now, tenant_id, pull_id, expected_version),
        )
        if cur.rowcount == 0:
            self.db.conn.rollback()
            current = self.get_pull(tenant_id, pull_id)
            raise OptimisticLockError(
                f"Version mismatch for dataset pull '{pull_id}'.",
                current_version=current["version"],
            )
        self.db.conn.commit()

        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"dataset_pull/{pull_id}",
            data={
                "action": "deleted",
                "pull_id": pull_id,
                "actor_id": actor_id,
            },
        )
        return {"deleted": True, "pull_id": pull_id}
