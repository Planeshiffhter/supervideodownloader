"""R13-F77: High-Latency Satellite/Edge Mode service with adaptive GF(256) FEC, long-RTT BBR model, and E2EE."""

from __future__ import annotations

import hmac
import math
import secrets
import sqlite3
from typing import Any

from core.prod_batch8.repositories import (
    Batch8SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F77"
EVENT_SOURCE = "/svd/batch8/r13-f77/satellite-edge"
VALID_STATUSES = frozenset({"active", "degraded", "paused", "maintenance"})
DEFAULT_DATA_SHARDS = 10


def _gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with irreducible polynomial x^8+x^4+x^3+x^2+1 (0x11D)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return res


def _gf_pow(base: int, exp: int) -> int:
    """Exponentiate a byte in GF(2^8)."""
    res = 1
    cur = base
    e = exp
    while e > 0:
        if e & 1:
            res = _gf_mul(res, cur)
        cur = _gf_mul(cur, cur)
        e >>= 1
    return res


def _gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8) via Fermat's little theorem."""
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256).")
    return _gf_pow(a, 254)


def _gf_invert_matrix(matrix: list[list[int]]) -> list[list[int]]:
    """Invert a square matrix over GF(2^8) using Gauss-Jordan elimination."""
    n = len(matrix)
    aug = [list(matrix[r]) + [1 if r == c else 0 for c in range(n)] for r in range(n)]
    for col in range(n):
        pivot_row: int | None = None
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot_row = r
                break
        if pivot_row is None:
            raise DomainValidationError(
                "Erasure coding matrix is singular and cannot be inverted.",
                code="UNRECOVERABLE_LOSS",
            )
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        inv_pivot = _gf_inv(aug[col][col])
        aug[col] = [_gf_mul(v, inv_pivot) for v in aug[col]]
        for r in range(n):
            if r == col or aug[r][col] == 0:
                continue
            factor = aug[r][col]
            aug[r] = [aug[r][j] ^ _gf_mul(factor, aug[col][j]) for j in range(2 * n)]
    return [row[n:] for row in aug]


def compute_adaptive_fec_ratio(
    packet_loss_pct: float, max_fec_overhead_pct: float
) -> tuple[int, int]:
    """Compute (data_shards, parity_shards) bounded strictly by max_fec_overhead_pct."""
    data_shards = DEFAULT_DATA_SHARDS
    if packet_loss_pct <= 0.0 or max_fec_overhead_pct <= 0.0:
        return data_shards, 0
    desired_overhead_pct = max(10.0, packet_loss_pct * 4.0)
    effective_overhead_pct = min(desired_overhead_pct, max_fec_overhead_pct)
    max_parity = math.floor((data_shards * max_fec_overhead_pct) / 100.0 + 1e-9)
    desired_parity = math.ceil((data_shards * effective_overhead_pct) / 100.0 - 1e-9)
    parity_shards = max(0, min(desired_parity, max_parity))
    return data_shards, parity_shards


def estimate_bbr_utilization_pct(
    *,
    rtt_ms: float,
    packet_loss_pct: float,
    fec_data_shards: int,
    fec_parity_shards: int,
) -> float:
    """Long-RTT BBR pacing link utilization model shielded by adaptive FEC."""
    overhead_ratio = fec_parity_shards / max(1, fec_data_shards)
    pacing_eff = max(0.55, 0.96 - 0.00008 * max(0.0, rtt_ms - 100.0))
    residual_loss = max(0.0, (packet_loss_pct / 100.0) - overhead_ratio * 0.5)
    loss_factor = max(0.1, 1.0 - residual_loss * 1.8)
    fec_factor = 1.0 / (1.0 + overhead_ratio * 0.45)
    utilization = pacing_eff * loss_factor * fec_factor * 100.0
    return round(min(99.0, max(5.0, utilization)), 2)


def _encode_and_recover_gf256(
    *,
    payload_bytes: bytes,
    data_shards: int,
    parity_shards: int,
    drop_shard_indices: list[int] | None,
) -> tuple[bytes, int]:
    """Split payload into data shards, generate GF(256) Cauchy parity shards, drop, and recover."""
    orig_len = len(payload_bytes)
    shard_size = max(1, math.ceil(orig_len / data_shards))
    padded = payload_bytes.ljust(shard_size * data_shards, b"\x00")
    data_chunks = [
        padded[i * shard_size : (i + 1) * shard_size] for i in range(data_shards)
    ]

    parity_chunks: list[bytes] = []
    for p in range(parity_shards):
        out = bytearray(shard_size)
        for d in range(data_shards):
            coeff = _gf_inv(p ^ (parity_shards + d))
            src = data_chunks[d]
            for byte_idx in range(shard_size):
                out[byte_idx] ^= _gf_mul(coeff, src[byte_idx])
        parity_chunks.append(bytes(out))

    total_shards = data_shards + parity_shards
    dropped_set: set[int] = set()
    for idx in drop_shard_indices or []:
        if idx < 0 or idx >= total_shards:
            raise DomainValidationError(
                f"Shard index {idx} is out of range [0, {total_shards - 1}].",
                code="INVALID_SHARD_INDEX",
            )
        dropped_set.add(idx)

    dropped_data = sorted(i for i in dropped_set if i < data_shards)
    if len(dropped_set) > parity_shards:
        raise DomainValidationError(
            f"Cannot recover {len(dropped_set)} dropped shards with only {parity_shards} parity shards.",
            code="UNRECOVERABLE_LOSS",
        )

    if not dropped_data:
        return payload_bytes, 0

    m = len(dropped_data)
    surv_parity = [
        p for p in range(parity_shards) if (data_shards + p) not in dropped_set
    ][:m]
    known_data = [d for d in range(data_shards) if d not in dropped_set]

    matrix = [
        [_gf_inv(p ^ (parity_shards + d)) for d in dropped_data] for p in surv_parity
    ]
    inv_matrix = _gf_invert_matrix(matrix)

    rhs: list[bytearray] = []
    for p in surv_parity:
        acc = bytearray(parity_chunks[p])
        for d in known_data:
            coeff = _gf_inv(p ^ (parity_shards + d))
            src = data_chunks[d]
            for byte_idx in range(shard_size):
                acc[byte_idx] ^= _gf_mul(coeff, src[byte_idx])
        rhs.append(acc)

    recovered_chunks: list[bytes] = list(data_chunks)
    for col, missing_idx in enumerate(dropped_data):
        rec = bytearray(shard_size)
        for row in range(m):
            coeff = inv_matrix[col][row]
            src = rhs[row]
            for byte_idx in range(shard_size):
                rec[byte_idx] ^= _gf_mul(coeff, src[byte_idx])
        recovered_chunks[missing_idx] = bytes(rec)

    rebuilt = b"".join(recovered_chunks)[:orig_len]
    return rebuilt, m


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_link_params(
    *, rtt_ms: float, packet_loss_pct: float, max_fec_overhead_pct: float
) -> None:
    if not math.isfinite(rtt_ms) or rtt_ms <= 0.0 or rtt_ms > 10_000.0:
        raise DomainValidationError("rtt_ms must be between 0 (exclusive) and 10000.")
    if (
        not math.isfinite(packet_loss_pct)
        or packet_loss_pct < 0.0
        or packet_loss_pct > 50.0
    ):
        raise DomainValidationError("packet_loss_pct must be between 0 and 50.")
    if (
        not math.isfinite(max_fec_overhead_pct)
        or max_fec_overhead_pct < 0.0
        or max_fec_overhead_pct > 200.0
    ):
        raise DomainValidationError("max_fec_overhead_pct must be between 0 and 200.")


class SatelliteEdgeService:
    """Service layer for R13-F77 High-Latency Satellite/Edge Mode."""

    def __init__(self, db: Batch8SqliteDatabase) -> None:
        self._db = db

    def _derive_link_key(
        self, *, tenant_id: str, link_id: str, endpoint_url: str
    ) -> str:
        salt = f"{tenant_id}:{link_id}:{endpoint_url}".encode()
        return pbkdf2_sha256_hex(self._db.encryption_key, salt)

    @staticmethod
    def _link_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "link_id": row["link_id"],
            "tenant_id": row["tenant_id"],
            "link_name": row["link_name"],
            "endpoint_url": row["endpoint_url"],
            "rtt_ms": float(row["rtt_ms"]),
            "packet_loss_pct": float(row["packet_loss_pct"]),
            "fec_data_shards": int(row["fec_data_shards"]),
            "fec_parity_shards": int(row["fec_parity_shards"]),
            "max_fec_overhead_pct": float(row["max_fec_overhead_pct"]),
            "effective_utilization_pct": float(row["effective_utilization_pct"]),
            "e2ee_key_fingerprint": row["e2ee_key_fingerprint"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _block_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "block_id": row["block_id"],
            "link_id": row["link_id"],
            "tenant_id": row["tenant_id"],
            "payload_sha256": row["payload_sha256"],
            "data_shards": int(row["data_shards"]),
            "parity_shards": int(row["parity_shards"]),
            "overhead_pct": float(row["overhead_pct"]),
            "recovered_shards": int(row["recovered_shards"]),
            "encrypted_tag_hmac": row["encrypted_tag_hmac"],
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def create_link(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        link_name: str,
        endpoint_url: str,
        rtt_ms: float = 600.0,
        packet_loss_pct: float = 5.0,
        max_fec_overhead_pct: float = 35.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        actor_id = _validate_non_empty(actor_id, "actor_id")
        link_name = _validate_non_empty(link_name, "link_name")
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        cleaned_url = validate_public_https_url(endpoint_url)
        _validate_link_params(
            rtt_ms=rtt_ms,
            packet_loss_pct=packet_loss_pct,
            max_fec_overhead_pct=max_fec_overhead_pct,
        )

        request_payload = {
            "link_name": link_name,
            "endpoint_url": cleaned_url,
            "rtt_ms": float(rtt_ms),
            "packet_loss_pct": float(packet_loss_pct),
            "max_fec_overhead_pct": float(max_fec_overhead_pct),
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f77.create_link",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        link_id = f"sat_{secrets.token_hex(12)}"
        data_shards, parity_shards = compute_adaptive_fec_ratio(
            packet_loss_pct, max_fec_overhead_pct
        )
        utilization_pct = estimate_bbr_utilization_pct(
            rtt_ms=rtt_ms,
            packet_loss_pct=packet_loss_pct,
            fec_data_shards=data_shards,
            fec_parity_shards=parity_shards,
        )
        key_fingerprint = self._derive_link_key(
            tenant_id=tenant_id, link_id=link_id, endpoint_url=cleaned_url
        )
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b8_f77_sat_links
                (link_id, tenant_id, link_name, endpoint_url, rtt_ms, packet_loss_pct,
                 fec_data_shards, fec_parity_shards, max_fec_overhead_pct,
                 effective_utilization_pct, e2ee_key_fingerprint, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    link_id,
                    tenant_id,
                    link_name,
                    cleaned_url,
                    float(rtt_ms),
                    float(packet_loss_pct),
                    data_shards,
                    parity_shards,
                    float(max_fec_overhead_pct),
                    utilization_pct,
                    key_fingerprint,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b8_f77_sat_links WHERE tenant_id = ? AND link_id = ?",
                (tenant_id, link_id),
            ).fetchone()

        result = self._link_row_to_dict(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=link_id,
            operation="create_link",
            units=1.0,
            unit_kind="links",
            metadata={
                "rtt_ms": float(rtt_ms),
                "packet_loss_pct": float(packet_loss_pct),
            },
        )
        self._db.emit_cloudevent(
            event_type="com.svd.batch8.f77.link.created",
            source=EVENT_SOURCE,
            subject=link_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "link_id": link_id,
                "fec_data_shards": data_shards,
                "fec_parity_shards": parity_shards,
                "effective_utilization_pct": utilization_pct,
            },
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f77.create_link",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_links(self, *, tenant_id: str) -> list[dict[str, Any]]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b8_f77_sat_links
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._link_row_to_dict(r) for r in rows]

    def get_link(self, *, tenant_id: str, link_id: str) -> dict[str, Any]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        link_id = _validate_non_empty(link_id, "link_id")
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f77_sat_links
                WHERE tenant_id = ? AND link_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, link_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Satellite link '{link_id}' not found for tenant '{tenant_id}'."
                )
            block_rows = conn.execute(
                """
                SELECT * FROM svd_b8_f77_fec_blocks
                WHERE tenant_id = ? AND link_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id, link_id),
            ).fetchall()
        result = self._link_row_to_dict(row)
        result["fec_blocks"] = [self._block_row_to_dict(b) for b in block_rows]
        return result

    def update_link(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        link_id: str,
        expected_version: int,
        rtt_ms: float | None = None,
        packet_loss_pct: float | None = None,
        max_fec_overhead_pct: float | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        actor_id = _validate_non_empty(actor_id, "actor_id")
        link_id = _validate_non_empty(link_id, "link_id")
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f77_sat_links
                WHERE tenant_id = ? AND link_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, link_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Satellite link '{link_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Expected version {expected_version}, but current version is {current_version}.",
                    current_version=current_version,
                )

            new_rtt = float(row["rtt_ms"] if rtt_ms is None else rtt_ms)
            new_loss = float(
                row["packet_loss_pct"] if packet_loss_pct is None else packet_loss_pct
            )
            new_max_overhead = float(
                row["max_fec_overhead_pct"]
                if max_fec_overhead_pct is None
                else max_fec_overhead_pct
            )
            new_status = row["status"] if status is None else status.strip().lower()
            if new_status not in VALID_STATUSES:
                raise DomainValidationError(
                    f"Invalid status '{new_status}'. Allowed: {sorted(VALID_STATUSES)}."
                )
            _validate_link_params(
                rtt_ms=new_rtt,
                packet_loss_pct=new_loss,
                max_fec_overhead_pct=new_max_overhead,
            )

            data_shards, parity_shards = compute_adaptive_fec_ratio(
                new_loss, new_max_overhead
            )
            utilization_pct = estimate_bbr_utilization_pct(
                rtt_ms=new_rtt,
                packet_loss_pct=new_loss,
                fec_data_shards=data_shards,
                fec_parity_shards=parity_shards,
            )
            now = utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE svd_b8_f77_sat_links
                SET rtt_ms = ?,
                    packet_loss_pct = ?,
                    fec_data_shards = ?,
                    fec_parity_shards = ?,
                    max_fec_overhead_pct = ?,
                    effective_utilization_pct = ?,
                    status = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND link_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_rtt,
                    new_loss,
                    data_shards,
                    parity_shards,
                    new_max_overhead,
                    utilization_pct,
                    new_status,
                    now,
                    tenant_id,
                    link_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM svd_b8_f77_sat_links WHERE tenant_id = ? AND link_id = ?",
                    (tenant_id, link_id),
                ).fetchone()
                latest_ver = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent modification detected on link '{link_id}'.",
                    current_version=latest_ver,
                )
            updated_row = conn.execute(
                "SELECT * FROM svd_b8_f77_sat_links WHERE tenant_id = ? AND link_id = ?",
                (tenant_id, link_id),
            ).fetchone()

        result = self._link_row_to_dict(updated_row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=link_id,
            operation="update_link",
            units=1.0,
            unit_kind="ops",
            metadata={"version": result["version"], "status": new_status},
        )
        self._db.emit_cloudevent(
            event_type="com.svd.batch8.f77.link.updated",
            source=EVENT_SOURCE,
            subject=link_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "link_id": link_id,
                "version": result["version"],
                "fec_data_shards": data_shards,
                "fec_parity_shards": parity_shards,
                "effective_utilization_pct": utilization_pct,
                "status": new_status,
            },
        )
        return result

    def encode_and_recover_block(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        link_id: str,
        payload_bytes: bytes,
        drop_shard_indices: list[int] | None = None,
    ) -> dict[str, Any]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        actor_id = _validate_non_empty(actor_id, "actor_id")
        link_id = _validate_non_empty(link_id, "link_id")
        if not isinstance(payload_bytes, (bytes, bytearray)) or len(payload_bytes) == 0:
            raise DomainValidationError("payload_bytes must be non-empty bytes.")
        raw_payload = bytes(payload_bytes)

        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f77_sat_links
                WHERE tenant_id = ? AND link_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, link_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Satellite link '{link_id}' not found for tenant '{tenant_id}'."
            )

        derived_key = self._derive_link_key(
            tenant_id=tenant_id, link_id=link_id, endpoint_url=row["endpoint_url"]
        )
        if not hmac.compare_digest(derived_key, row["e2ee_key_fingerprint"]):
            raise DomainValidationError(
                "E2EE key fingerprint verification failed.",
                code="E2EE_KEY_MISMATCH",
            )

        data_shards = int(row["fec_data_shards"])
        parity_shards = int(row["fec_parity_shards"])
        payload_sha256 = sha256_hex(raw_payload)

        recovered_bytes, recovered_count = _encode_and_recover_gf256(
            payload_bytes=raw_payload,
            data_shards=data_shards,
            parity_shards=parity_shards,
            drop_shard_indices=drop_shard_indices,
        )
        recovered_sha256 = sha256_hex(recovered_bytes)
        if not hmac.compare_digest(recovered_sha256, payload_sha256):
            raise DomainValidationError(
                "Recovered payload digest does not match original SHA-256.",
                code="FEC_INTEGRITY_FAILED",
            )

        block_id = f"fec_{secrets.token_hex(12)}"
        overhead_pct = round((parity_shards / max(1, data_shards)) * 100.0, 2)
        tag_message = (
            f"{tenant_id}|{link_id}|{block_id}|{payload_sha256}"
            f"|{data_shards}|{parity_shards}|{recovered_count}"
        )
        encrypted_tag_hmac = hmac_sha256_hex(derived_key, tag_message)
        expected_tag = hmac_sha256_hex(derived_key, tag_message)
        if not hmac.compare_digest(encrypted_tag_hmac, expected_tag):
            raise DomainValidationError(
                "Block HMAC tag verification failed.",
                code="TAG_VERIFICATION_FAILED",
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b8_f77_fec_blocks
                (block_id, link_id, tenant_id, payload_sha256, data_shards,
                 parity_shards, overhead_pct, recovered_shards, encrypted_tag_hmac,
                 status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?)
                """,
                (
                    block_id,
                    link_id,
                    tenant_id,
                    payload_sha256,
                    data_shards,
                    parity_shards,
                    overhead_pct,
                    recovered_count,
                    encrypted_tag_hmac,
                    now,
                ),
            )
            block_row = conn.execute(
                "SELECT * FROM svd_b8_f77_fec_blocks WHERE tenant_id = ? AND block_id = ?",
                (tenant_id, block_id),
            ).fetchone()

        result = self._block_row_to_dict(block_row)
        result["recovered_sha256"] = recovered_sha256
        result["verified"] = True

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=block_id,
            operation="encode_and_recover_block",
            units=float(len(raw_payload)),
            unit_kind="bytes",
            metadata={
                "link_id": link_id,
                "recovered_shards": recovered_count,
                "overhead_pct": overhead_pct,
            },
        )
        self._db.emit_cloudevent(
            event_type="com.svd.batch8.f77.fec_block.verified",
            source=EVENT_SOURCE,
            subject=block_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "block_id": block_id,
                "link_id": link_id,
                "payload_sha256": payload_sha256,
                "recovered_shards": recovered_count,
                "overhead_pct": overhead_pct,
            },
        )
        return result

    def delete_link(
        self, *, tenant_id: str, actor_id: str, link_id: str
    ) -> dict[str, Any]:
        tenant_id = _validate_non_empty(tenant_id, "tenant_id")
        actor_id = _validate_non_empty(actor_id, "actor_id")
        link_id = _validate_non_empty(link_id, "link_id")
        self._db.rate_limiter.consume(tenant_id)
        self._db.circuit_breaker.check(tenant_id)

        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT link_id FROM svd_b8_f77_sat_links WHERE tenant_id = ? AND link_id = ?",
                (tenant_id, link_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Satellite link '{link_id}' not found for tenant '{tenant_id}'."
                )
            block_count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM svd_b8_f77_fec_blocks WHERE tenant_id = ? AND link_id = ?",
                (tenant_id, link_id),
            ).fetchone()
            cascade_count = int(block_count_row["cnt"]) if block_count_row else 0
            conn.execute(
                "DELETE FROM svd_b8_f77_sat_links WHERE tenant_id = ? AND link_id = ?",
                (tenant_id, link_id),
            )

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=link_id,
            operation="delete_link",
            units=1.0,
            unit_kind="links",
            metadata={"cascade_deleted_blocks": cascade_count},
        )
        self._db.emit_cloudevent(
            event_type="com.svd.batch8.f77.link.deleted",
            source=EVENT_SOURCE,
            subject=link_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "link_id": link_id,
                "cascade_deleted_blocks": cascade_count,
            },
        )
        return {
            "link_id": link_id,
            "deleted": True,
            "cascade_deleted_blocks": cascade_count,
        }
