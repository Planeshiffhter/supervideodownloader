"""Production Batch 11 Feature R13-F14: R24 Hybrid Lexical-Vector Search Adapter.

Live parameterized SQLite implementation using:
- ``supervideodownloader_search_sync_checkpoints_f14``
- ``svd_b11_f14_search_documents``
- ``Batch11SharedRepository`` (idempotency, immutable usage ledger, CloudEvents 1.0 outbox)

Uses deterministic BM25 (k1=1.5, b=0.75) lexical scoring, cosine similarity dense vector
scoring, and Reciprocal Rank Fusion (RRF) with strict tenant isolation.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import sqlite3
from collections import Counter
from contextlib import closing
from typing import Any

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
    sha256_hex,
    utc_now_iso,
)

F14_EVENT_TYPE = "com.aether.r13.r24_hybrid_lexical_vector_search_adapter.v1"
F14_FEATURE_CODE = "R13-F14"
F14_EVENT_SOURCE = "/supervideodownloader/batch11/f14"

_ALLOWED_CHECKPOINT_STATUSES = frozenset({"active", "paused", "rebuilding", "archived"})
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_BM25_K1 = 1.5
_BM25_B = 0.75


def _require_non_empty_str(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _validate_int_range(
    value: int, field_name: str, *, min_val: int, max_val: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DomainValidationError(f"{field_name} must be an integer")
    if value < min_val or value > max_val:
        raise DomainValidationError(
            f"{field_name} must be between {min_val} and {max_val}, got {value}"
        )
    return value


def _validate_embedding(
    embedding: list[float], *, expected_dims: int, field_name: str = "embedding"
) -> list[float]:
    if not isinstance(embedding, list):
        raise DomainValidationError(f"{field_name} must be a list of finite numbers")
    if len(embedding) != expected_dims:
        raise DomainValidationError(
            f"{field_name} length must equal vector_dims ({expected_dims}), got {len(embedding)}"
        )
    validated: list[float] = []
    for idx, item in enumerate(embedding):
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise DomainValidationError(f"{field_name}[{idx}] must be a finite number")
        try:
            fval = float(item)
        except OverflowError as error:
            raise DomainValidationError(
                f"{field_name}[{idx}] must be finite"
            ) from error
        if not math.isfinite(fval):
            raise DomainValidationError(
                f"{field_name}[{idx}] must be finite (no NaN/Inf)"
            )
        validated.append(fval)
    return validated


_PRIVATE_FETCH_ID = re.compile(r"f02_[0-9a-f]{24}(?:\.part)?", re.IGNORECASE)
_PRIVATE_TRANSFER_ID = re.compile(
    r"(?:f01_tx_[0-9a-f]{16}(?:\.bin)?|\.f01_tx_[0-9a-f]{16}\.pending)", re.IGNORECASE
)
_PRIVATE_QUARANTINE_ID = re.compile(
    r"(?:qr_[0-9a-f]{24}(?:\.held)?|\.qr_[0-9a-f]{24}\.pending)", re.IGNORECASE
)
_SHA256_ID = re.compile(r"[0-9a-f]{64}", re.IGNORECASE)
_ARTIFACT_KEYS = frozenset(
    {
        "artifact_id",
        "artifact_name",
        "artifact_sha256",
        "verified_artifact_sha256",
        "artifact_digest",
        "fetch_id",
        "transfer_id",
        "private_artifact",
        "release_status",
        "quarantined",
        "scan_record_id",
        "quarantine_record_id",
        "retention_record_id",
        "retained_artifact",
        "retained_bytes",
        "retention_state",
    }
)


def _private_metadata(metadata: dict[str, Any]) -> bool:
    # Structured provenance stays private even inside nested metadata. Bound
    # traversal for legacy rows or unusually large caller-provided objects.
    pending = [metadata]
    visited = 0
    while pending:
        value = pending.pop()
        visited += 1
        if visited > 4096:
            return True
        if isinstance(value, dict):
            if (
                _ARTIFACT_KEYS.intersection(value)
                or value.get("source_kind", "workspace") != "workspace"
                or value.get("source_feature") in ("R13-F01", "R13-F02", "R13-F08")
            ):
                return True
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return False


def _held_artifact(
    conn: sqlite3.Connection, tenant: str, external_id: str, metadata: dict[str, Any]
) -> bool:
    """Fail closed for known or explicitly declared transfer-origin documents.

    The reserved private artifact identities and stored scan/retention records
    are not workspace inputs. This is not general content recognition.
    """
    parts = [part for part in re.split(r"[/\\]", external_id) if part]
    basename = parts[-1] if parts else external_id
    if any(
        pattern.fullmatch(part)
        for part in parts
        for pattern in (_PRIVATE_FETCH_ID, _PRIVATE_TRANSFER_ID, _PRIVATE_QUARANTINE_ID)
    ) or _private_metadata(metadata):
        return True
    # Before or after scanning, known digests remain held. Standalone builds
    # may omit a source catalog, but reserved IDs are rejected unconditionally.
    digest = basename.lower() if _SHA256_ID.fullmatch(basename) else None
    if digest is not None:
        for table, field in (
            ("supervideodownloader_core_f01_state_f01", "$.artifact_sha256"),
            ("supervideodownloader_core_f02_state_f02", "$.verified_artifact_sha256"),
        ):
            if (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()
                and conn.execute(
                    f"""SELECT 1 FROM {table} WHERE tenant_id=?
                    AND lower(CASE WHEN json_valid(payload_json)
                    THEN json_extract(payload_json, ?) END)=? LIMIT 1""",
                    (tenant, field, digest),
                ).fetchone()
            ):
                return True
    if (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='svd_b10_f08_quarantine_records'"
        ).fetchone()
        and conn.execute(
            """SELECT 1 FROM svd_b10_f08_quarantine_records
           WHERE tenant_id=? AND (record_id IN (?,?) OR artifact_name IN (?,?)
           OR artifact_sha256 IN (?,?) OR (? IS NOT NULL AND lower(artifact_sha256)=?))
           LIMIT 1""",
            (
                tenant,
                external_id,
                basename,
                external_id,
                basename,
                external_id,
                basename,
                digest,
                digest,
            ),
        ).fetchone()
    ):
        return True
    if (
        digest is not None
        and conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='svd_b10_f08_retained_objects'"
        ).fetchone()
        and conn.execute(
            """SELECT 1 FROM svd_b10_f08_retained_objects
           WHERE tenant_id=? AND lower(artifact_sha256)=? LIMIT 1""",
            (tenant, digest),
        ).fetchone()
    ):
        return True
    return False


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    # Scale first to keep finite extreme inputs from overflowing dot/norm.
    scale_a = max(abs(v) for v in vec_a)
    scale_b = max(abs(v) for v in vec_b)
    if not scale_a or not scale_b:
        return 0.0
    a = [v / scale_a for v in vec_a]
    b = [v / scale_b for v in vec_b]
    score = math.fsum(x * y for x, y in zip(a, b, strict=True)) / (
        math.sqrt(math.fsum(x * x for x in a)) * math.sqrt(math.fsum(y * y for y in b))
    )
    return max(-1.0, min(1.0, score))


class HybridSearchAdapterService:
    """Tenant-isolated hybrid BM25 + cosine vector search service with RRF."""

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
        self._rate_limiter = rate_limiter or TenantTokenBucketLimiter()
        self._circuit_breaker = circuit_breaker or TenantCircuitBreaker()

    def _guard(self, tenant_id: str) -> str:
        clean_tenant = _require_non_empty_str(tenant_id, "tenant_id")
        self._circuit_breaker.assert_closed(clean_tenant)
        self._rate_limiter.consume(clean_tenant)
        return clean_tenant

    def _checkpoint_token(
        self,
        *,
        tenant_id: str,
        checkpoint_id: str,
        index_name: str,
        synced_doc_count: int,
        version: int,
        ts: str,
    ) -> str:
        payload = f"{tenant_id}|{checkpoint_id}|{index_name}|{synced_doc_count}|{version}|{ts}"
        return hmac_sha256_hex(self._signing_secret, payload)

    def _checkpoint_checksum(
        self,
        *,
        checkpoint_id: str,
        tenant_id: str,
        index_name: str,
        rrf_k: int,
        vector_dims: int,
        synced_doc_count: int,
        checkpoint_token: str,
        status: str,
        version: int,
        updated_at: str,
    ) -> str:
        body = canonical_json(
            {
                "id": checkpoint_id,
                "tenant_id": tenant_id,
                "index_name": index_name,
                "rrf_k": rrf_k,
                "vector_dims": vector_dims,
                "synced_doc_count": synced_doc_count,
                "checkpoint_token": checkpoint_token,
                "status": status,
                "version": version,
                "updated_at": updated_at,
            }
        )
        return hmac_sha256_hex(self._signing_secret, body)

    @staticmethod
    def _row_to_checkpoint(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "index_name": str(row["index_name"]),
            "rrf_k": int(row["rrf_k"]),
            "vector_dims": int(row["vector_dims"]),
            "synced_doc_count": int(row["synced_doc_count"]),
            "checkpoint_token": str(row["checkpoint_token"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "audit_checksum": str(row["audit_checksum"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_checkpoint(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        index_name: str,
        rrf_k: int = 60,
        vector_dims: int = 4,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty_str(actor_id, "actor_id")
        clean_index = _require_non_empty_str(index_name, "index_name")
        valid_rrf_k = _validate_int_range(rrf_k, "rrf_k", min_val=1, max_val=1000)
        valid_dims = _validate_int_range(
            vector_dims, "vector_dims", min_val=2, max_val=1536
        )

        req_payload = {
            "actor_id": clean_actor,
            "index_name": clean_index,
            "rrf_k": valid_rrf_k,
            "vector_dims": valid_dims,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope="f14.create_checkpoint",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                if (
                    conn.execute(
                        """SELECT 1 FROM supervideodownloader_search_sync_checkpoints_f14
                       WHERE id=? AND tenant_id=?""",
                        (hit.response["id"], clean_tenant),
                    ).fetchone()
                    is None
                ):
                    raise ResourceNotFoundError("Checkpoint no longer exists.")
                self._circuit_breaker.record_success(clean_tenant)
                return hit.response

            checkpoint_id = f"chk_f14_{secrets.token_hex(12)}"
            now = utc_now_iso()
            version = 1
            synced_doc_count = 0
            status = "active"
            token = self._checkpoint_token(
                tenant_id=clean_tenant,
                checkpoint_id=checkpoint_id,
                index_name=clean_index,
                synced_doc_count=synced_doc_count,
                version=version,
                ts=now,
            )
            checksum = self._checkpoint_checksum(
                checkpoint_id=checkpoint_id,
                tenant_id=clean_tenant,
                index_name=clean_index,
                rrf_k=valid_rrf_k,
                vector_dims=valid_dims,
                synced_doc_count=synced_doc_count,
                checkpoint_token=token,
                status=status,
                version=version,
                updated_at=now,
            )

            try:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_search_sync_checkpoints_f14
                        (id, tenant_id, actor_id, index_name, rrf_k, vector_dims,
                         synced_doc_count, checkpoint_token, status, version,
                         audit_checksum, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint_id,
                        clean_tenant,
                        clean_actor,
                        clean_index,
                        valid_rrf_k,
                        valid_dims,
                        synced_doc_count,
                        token,
                        status,
                        version,
                        checksum,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    f"Search checkpoint for index '{clean_index}' already exists for tenant",
                    code="DUPLICATE_INDEX_NAME",
                ) from exc

            result = {
                "id": checkpoint_id,
                "tenant_id": clean_tenant,
                "index_name": clean_index,
                "rrf_k": valid_rrf_k,
                "vector_dims": valid_dims,
                "synced_doc_count": synced_doc_count,
                "checkpoint_token": token,
                "status": status,
                "version": version,
                "audit_checksum": checksum,
                "created_at": now,
                "updated_at": now,
            }

            self._shared.save_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope="f14.create_checkpoint",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F14_FEATURE_CODE,
                operation="create_checkpoint",
                units=1.0,
                cost_micro_usd=100,
                metadata={"checkpoint_id": checkpoint_id, "index_name": clean_index},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=clean_tenant,
                event_type=F14_EVENT_TYPE,
                source=F14_EVENT_SOURCE,
                subject=f"checkpoints/{checkpoint_id}",
                data={
                    "action": "checkpoint.created",
                    "checkpoint_id": checkpoint_id,
                    "index_name": clean_index,
                    "rrf_k": valid_rrf_k,
                    "vector_dims": valid_dims,
                    "version": version,
                },
            )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def list_checkpoints(self, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = self._guard(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id ASC
                """,
                (clean_tenant,),
            ).fetchall()
        self._circuit_breaker.record_success(clean_tenant)
        return [self._row_to_checkpoint(r) for r in rows]

    def get_checkpoint(self, tenant_id: str, checkpoint_id: str) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_id = _require_non_empty_str(checkpoint_id, "checkpoint_id")
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_id, clean_tenant),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Search checkpoint '{clean_id}' not found for tenant '{clean_tenant}'"
            )
        self._circuit_breaker.record_success(clean_tenant)
        return self._row_to_checkpoint(row)

    def update_checkpoint(
        self,
        tenant_id: str,
        actor_id: str,
        checkpoint_id: str,
        *,
        expected_version: int,
        rrf_k: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty_str(actor_id, "actor_id")
        clean_id = _require_non_empty_str(checkpoint_id, "checkpoint_id")
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise DomainValidationError("expected_version must be a positive integer")

        valid_rrf_k: int | None = None
        if rrf_k is not None:
            valid_rrf_k = _validate_int_range(rrf_k, "rrf_k", min_val=1, max_val=1000)

        valid_status: str | None = None
        if status is not None:
            clean_status = _require_non_empty_str(status, "status").lower()
            if clean_status not in _ALLOWED_CHECKPOINT_STATUSES:
                raise DomainValidationError(
                    f"status must be one of {sorted(_ALLOWED_CHECKPOINT_STATUSES)}"
                )
            valid_status = clean_status

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_id, clean_tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Search checkpoint '{clean_id}' not found for tenant '{clean_tenant}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on checkpoint '{clean_id}': expected {expected_version}, found {current_version}",
                    current_version=current_version,
                )

            new_rrf_k = valid_rrf_k if valid_rrf_k is not None else int(row["rrf_k"])
            new_status = (
                valid_status if valid_status is not None else str(row["status"])
            )
            new_version = current_version + 1
            now = utc_now_iso()
            synced_doc_count = int(row["synced_doc_count"])
            index_name = str(row["index_name"])
            vector_dims = int(row["vector_dims"])
            token = str(row["checkpoint_token"])
            checksum = self._checkpoint_checksum(
                checkpoint_id=clean_id,
                tenant_id=clean_tenant,
                index_name=index_name,
                rrf_k=new_rrf_k,
                vector_dims=vector_dims,
                synced_doc_count=synced_doc_count,
                checkpoint_token=token,
                status=new_status,
                version=new_version,
                updated_at=now,
            )

            cur = conn.execute(
                """
                UPDATE supervideodownloader_search_sync_checkpoints_f14
                SET rrf_k = ?, status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_rrf_k,
                    new_status,
                    new_version,
                    checksum,
                    now,
                    clean_id,
                    clean_tenant,
                    expected_version,
                ),
            )
            if cur.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version
                    FROM supervideodownloader_search_sync_checkpoints_f14
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (clean_id, clean_tenant),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else -1
                raise OptimisticLockError(
                    f"Version conflict on checkpoint '{clean_id}'",
                    current_version=latest_version,
                )
            updated_row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_id, clean_tenant),
            ).fetchone()

            result = self._row_to_checkpoint(updated_row)
            self._shared.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F14_FEATURE_CODE,
                operation="update_checkpoint",
                units=1.0,
                cost_micro_usd=50,
                metadata={"checkpoint_id": clean_id, "version": new_version},
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=clean_tenant,
                event_type=F14_EVENT_TYPE,
                source=F14_EVENT_SOURCE,
                subject=f"checkpoints/{clean_id}",
                data={
                    "action": "checkpoint.updated",
                    "checkpoint_id": clean_id,
                    "rrf_k": new_rrf_k,
                    "status": new_status,
                    "version": new_version,
                },
            )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def delete_checkpoint(
        self,
        tenant_id: str,
        actor_id: str,
        checkpoint_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty_str(actor_id, "actor_id")
        clean_id = _require_non_empty_str(checkpoint_id, "checkpoint_id")
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise DomainValidationError("expected_version must be a positive integer")

        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT version
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_id, clean_tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Search checkpoint '{clean_id}' not found for tenant '{clean_tenant}'"
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on checkpoint '{clean_id}': expected {expected_version}, found {current_version}",
                    current_version=current_version,
                )

            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM svd_b11_f14_search_documents
                WHERE tenant_id = ? AND checkpoint_id = ?
                """,
                (clean_tenant, clean_id),
            ).fetchone()
            deleted_doc_count = int(count_row["cnt"]) if count_row else 0

            cur = conn.execute(
                """
                DELETE FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (clean_id, clean_tenant, expected_version),
            )
            if cur.rowcount != 1:
                latest = conn.execute(
                    """
                    SELECT version
                    FROM supervideodownloader_search_sync_checkpoints_f14
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (clean_id, clean_tenant),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else -1
                raise OptimisticLockError(
                    f"Version conflict on checkpoint '{clean_id}'",
                    current_version=latest_version,
                )

            result = {
                "deleted": True,
                "id": clean_id,
                "tenant_id": clean_tenant,
                "version": expected_version,
                "deleted_doc_count": deleted_doc_count,
            }
            self._shared.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F14_FEATURE_CODE,
                operation="delete_checkpoint",
                units=1.0,
                cost_micro_usd=50,
                metadata={
                    "checkpoint_id": clean_id,
                    "deleted_doc_count": deleted_doc_count,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=clean_tenant,
                event_type=F14_EVENT_TYPE,
                source=F14_EVENT_SOURCE,
                subject=f"checkpoints/{clean_id}",
                data={
                    "action": "checkpoint.deleted",
                    "checkpoint_id": clean_id,
                    "deleted_doc_count": deleted_doc_count,
                },
            )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def index_document(
        self,
        tenant_id: str,
        actor_id: str,
        checkpoint_id: str,
        *,
        external_doc_id: str,
        title: str,
        body_text: str,
        embedding: list[float],
        metadata: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty_str(actor_id, "actor_id")
        clean_chk_id = _require_non_empty_str(checkpoint_id, "checkpoint_id")
        clean_ext_id = _require_non_empty_str(external_doc_id, "external_doc_id")
        clean_title = _require_non_empty_str(title, "title")
        clean_body = _require_non_empty_str(body_text, "body_text")
        if metadata is not None and not isinstance(metadata, dict):
            raise DomainValidationError("metadata must be an object")
        meta = dict(metadata) if metadata is not None else {}

        req_payload = {
            "actor_id": clean_actor,
            "checkpoint_id": clean_chk_id,
            "external_doc_id": clean_ext_id,
            "title": clean_title,
            "body_text": clean_body,
            "embedding": embedding,
            "metadata": meta,
        }
        with closing(self._db.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if _held_artifact(conn, clean_tenant, clean_ext_id, meta):
                raise DomainValidationError(
                    "Transfer-origin artifacts require release authorization.",
                    code="ARTIFACT_HELD",
                )
            chk_row = conn.execute(
                """
                SELECT *
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_chk_id, clean_tenant),
            ).fetchone()
            if chk_row is None:
                raise ResourceNotFoundError(
                    f"Search checkpoint '{clean_chk_id}' not found for tenant '{clean_tenant}'"
                )

            if chk_row["status"] != "active":
                raise DomainValidationError("Search checkpoint is not active.")
            hit = self._shared.check_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope="f14.index_document",
                idempotency_key=idempotency_key,
                payload=req_payload,
            )
            if hit is not None:
                return hit.response

            vector_dims = int(chk_row["vector_dims"])
            valid_embedding = _validate_embedding(
                embedding, expected_dims=vector_dims, field_name="embedding"
            )

            content_payload = canonical_json(
                {
                    "external_doc_id": clean_ext_id,
                    "title": clean_title,
                    "body_text": clean_body,
                    "embedding": valid_embedding,
                    "metadata": meta,
                }
            )
            content_hash = sha256_hex(content_payload.encode("utf-8"))
            doc_id = f"doc_f14_{secrets.token_hex(12)}"
            now = utc_now_iso()

            conn.execute(
                """
                INSERT INTO svd_b11_f14_search_documents
                    (id, checkpoint_id, tenant_id, external_doc_id, title, body_text,
                     embedding_json, metadata_json, content_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    clean_chk_id,
                    clean_tenant,
                    clean_ext_id,
                    clean_title,
                    clean_body,
                    canonical_json(valid_embedding),
                    canonical_json(meta),
                    content_hash,
                    now,
                ),
            )

            new_doc_count = int(chk_row["synced_doc_count"]) + 1
            chk_version = int(chk_row["version"])
            new_token = self._checkpoint_token(
                tenant_id=clean_tenant,
                checkpoint_id=clean_chk_id,
                index_name=str(chk_row["index_name"]),
                synced_doc_count=new_doc_count,
                version=chk_version,
                ts=now,
            )
            new_checksum = self._checkpoint_checksum(
                checkpoint_id=clean_chk_id,
                tenant_id=clean_tenant,
                index_name=str(chk_row["index_name"]),
                rrf_k=int(chk_row["rrf_k"]),
                vector_dims=vector_dims,
                synced_doc_count=new_doc_count,
                checkpoint_token=new_token,
                status=str(chk_row["status"]),
                version=chk_version,
                updated_at=now,
            )

            conn.execute(
                """
                UPDATE supervideodownloader_search_sync_checkpoints_f14
                SET synced_doc_count = ?, checkpoint_token = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    new_doc_count,
                    new_token,
                    new_checksum,
                    now,
                    clean_chk_id,
                    clean_tenant,
                ),
            )
            result = {
                "id": doc_id,
                "checkpoint_id": clean_chk_id,
                "tenant_id": clean_tenant,
                "external_doc_id": clean_ext_id,
                "title": clean_title,
                "content_hash": content_hash,
                "created_at": now,
            }

            self._shared.save_idempotency(
                connection=conn,
                tenant_id=clean_tenant,
                scope="f14.index_document",
                idempotency_key=idempotency_key,
                payload=req_payload,
                response=result,
                status_code=201,
            )
            self._shared.record_usage(
                connection=conn,
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F14_FEATURE_CODE,
                operation="index_document",
                units=1.0,
                cost_micro_usd=25,
                metadata={
                    "checkpoint_id": clean_chk_id,
                    "document_id": doc_id,
                    "external_doc_id": clean_ext_id,
                },
            )
            self._shared.emit_cloudevent(
                connection=conn,
                tenant_id=clean_tenant,
                event_type=F14_EVENT_TYPE,
                source=F14_EVENT_SOURCE,
                subject=f"checkpoints/{clean_chk_id}/documents/{doc_id}",
                data={
                    "action": "document.indexed",
                    "checkpoint_id": clean_chk_id,
                    "document_id": doc_id,
                    "external_doc_id": clean_ext_id,
                    "content_hash": content_hash,
                    "synced_doc_count": new_doc_count,
                },
            )
        self._circuit_breaker.record_success(clean_tenant)
        return result

    def hybrid_search(
        self,
        tenant_id: str,
        actor_id: str,
        checkpoint_id: str,
        *,
        query_text: str,
        query_embedding: list[float],
        top_k: int = 10,
    ) -> dict[str, Any]:
        clean_tenant = self._guard(tenant_id)
        clean_actor = _require_non_empty_str(actor_id, "actor_id")
        clean_chk_id = _require_non_empty_str(checkpoint_id, "checkpoint_id")
        valid_top_k = _validate_int_range(top_k, "top_k", min_val=1, max_val=100)

        with closing(self._db.connect()) as conn:
            conn.execute("BEGIN")
            chk_row = conn.execute(
                """
                SELECT id, tenant_id, rrf_k, vector_dims, status
                FROM supervideodownloader_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (clean_chk_id, clean_tenant),
            ).fetchone()
            if chk_row is None:
                raise ResourceNotFoundError(
                    f"Search checkpoint '{clean_chk_id}' not found for tenant '{clean_tenant}'"
                )

            if chk_row["status"] != "active":
                raise DomainValidationError("Search checkpoint is not active.")
            rrf_k = int(chk_row["rrf_k"])
            vector_dims = int(chk_row["vector_dims"])
            valid_query_vec = _validate_embedding(
                query_embedding, expected_dims=vector_dims, field_name="query_embedding"
            )

            doc_rows = conn.execute(
                """
                SELECT id, external_doc_id, title, body_text, embedding_json, metadata_json, content_hash
                FROM svd_b11_f14_search_documents
                WHERE tenant_id = ? AND checkpoint_id = ?
                ORDER BY id ASC
                """,
                (clean_tenant, clean_chk_id),
            ).fetchall()
            visible_rows = []
            visible_vectors = []
            for row in doc_rows:
                try:
                    meta = json.loads(row["metadata_json"])
                    vec = _validate_embedding(
                        json.loads(row["embedding_json"]), expected_dims=vector_dims
                    )
                except (ValueError, TypeError, RecursionError, DomainValidationError):
                    continue
                if isinstance(meta, dict) and not _held_artifact(
                    conn, clean_tenant, row["external_doc_id"], meta
                ):
                    visible_rows.append(row)
                    visible_vectors.append(vec)
            doc_rows = visible_rows

        total_candidates = len(doc_rows)
        if total_candidates == 0:
            self._shared.record_usage(
                tenant_id=clean_tenant,
                actor_id=clean_actor,
                feature_code=F14_FEATURE_CODE,
                operation="hybrid_search",
                units=1.0,
                cost_micro_usd=10,
                metadata={"checkpoint_id": clean_chk_id, "total_candidates": 0},
            )
            self._shared.emit_cloudevent(
                tenant_id=clean_tenant,
                event_type=F14_EVENT_TYPE,
                source=F14_EVENT_SOURCE,
                subject=f"checkpoints/{clean_chk_id}",
                data={
                    "action": "search.executed",
                    "checkpoint_id": clean_chk_id,
                    "total_candidates": 0,
                    "returned": 0,
                },
            )
            self._circuit_breaker.record_success(clean_tenant)
            return {
                "checkpoint_id": clean_chk_id,
                "tenant_id": clean_tenant,
                "rrf_k": rrf_k,
                "total_candidates": 0,
                "results": [],
            }

        query_terms = list(dict.fromkeys(_tokenize(query_text or "")))
        doc_term_counts: list[Counter[str]] = []
        doc_lengths: list[int] = []
        df: Counter[str] = Counter()

        for row in doc_rows:
            tokens = _tokenize(f"{row['title']} {row['body_text']}")
            counts = Counter(tokens)
            doc_term_counts.append(counts)
            doc_lengths.append(len(tokens))
            for term in counts:
                df[term] += 1

        avgdl = (sum(doc_lengths) / total_candidates) if total_candidates > 0 else 1.0
        if avgdl == 0.0:
            avgdl = 1.0

        idf_map: dict[str, float] = {}
        for term in query_terms:
            n_df = df.get(term, 0)
            idf_map[term] = math.log(
                (total_candidates - n_df + 0.5) / (n_df + 0.5) + 1.0
            )

        scored: list[dict[str, Any]] = []
        for idx, row in enumerate(doc_rows):
            counts = doc_term_counts[idx]
            dl = doc_lengths[idx]
            bm25 = 0.0
            for term in query_terms:
                tf = counts.get(term, 0)
                if tf > 0:
                    denom = tf + _BM25_K1 * (1.0 - _BM25_B + _BM25_B * (dl / avgdl))
                    bm25 += idf_map[term] * ((tf * (_BM25_K1 + 1.0)) / denom)

            vec_score = _cosine_similarity(valid_query_vec, visible_vectors[idx])
            scored.append(
                {
                    "id": str(row["id"]),
                    "external_doc_id": str(row["external_doc_id"]),
                    "title": str(row["title"]),
                    "bm25_score": bm25,
                    "vector_score": vec_score,
                    "content_hash": str(row["content_hash"]),
                    "metadata": json.loads(row["metadata_json"]),
                }
            )

        lex_ordered = sorted(scored, key=lambda item: (-item["bm25_score"], item["id"]))
        lex_ranks = {item["id"]: rank for rank, item in enumerate(lex_ordered, start=1)}

        vec_ordered = sorted(
            scored, key=lambda item: (-item["vector_score"], item["id"])
        )
        vec_ranks = {item["id"]: rank for rank, item in enumerate(vec_ordered, start=1)}

        for item in scored:
            l_rank = lex_ranks[item["id"]]
            v_rank = vec_ranks[item["id"]]
            item["lex_rank"] = l_rank
            item["vec_rank"] = v_rank
            item["rrf_score"] = (1.0 / (rrf_k + l_rank)) + (1.0 / (rrf_k + v_rank))

        ranked = sorted(
            scored,
            key=lambda item: (
                -item["rrf_score"],
                -item["bm25_score"],
                -item["vector_score"],
                item["id"],
            ),
        )
        results = ranked[:valid_top_k]

        self._shared.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_code=F14_FEATURE_CODE,
            operation="hybrid_search",
            units=1.0,
            cost_micro_usd=10 + total_candidates,
            metadata={
                "checkpoint_id": clean_chk_id,
                "total_candidates": total_candidates,
                "returned": len(results),
            },
        )
        self._shared.emit_cloudevent(
            tenant_id=clean_tenant,
            event_type=F14_EVENT_TYPE,
            source=F14_EVENT_SOURCE,
            subject=f"checkpoints/{clean_chk_id}",
            data={
                "action": "search.executed",
                "checkpoint_id": clean_chk_id,
                "total_candidates": total_candidates,
                "returned": len(results),
                "rrf_k": rrf_k,
            },
        )
        self._circuit_breaker.record_success(clean_tenant)
        return {
            "checkpoint_id": clean_chk_id,
            "tenant_id": clean_tenant,
            "rrf_k": rrf_k,
            "total_candidates": total_candidates,
            "results": results,
        }

    def record_upstream_failure(self, tenant_id: str) -> bool:
        clean_tenant = _require_non_empty_str(tenant_id, "tenant_id")
        return self._circuit_breaker.record_failure(clean_tenant)
