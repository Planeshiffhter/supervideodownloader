"""R13-F64: Immutable Transfer Audit Ledger (WORM hash-chained + RFC 3161 TSA)."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from datetime import UTC, datetime
from typing import Any

from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F64"
EVENT_SOURCE = "urn:svd:batch5:r13-f64:audit-ledger"
GENESIS_HASH = "0" * 64
_HEX_CHARS = frozenset("0123456789abcdef")
_ALLOWED_STATUSES = frozenset({"active", "sealed"})


def _row_to_ledger(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "ledger_stream_id": row["ledger_stream_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "retention_years": int(row["retention_years"]),
        "tsa_authority": row["tsa_authority"],
        "max_clock_skew_ms": int(row["max_clock_skew_ms"]),
        "entry_count": int(row["entry_count"]),
        "head_hash": row["head_hash"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_entry(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "entry_id": row["entry_id"],
        "ledger_stream_id": row["ledger_stream_id"],
        "tenant_id": row["tenant_id"],
        "seq_no": int(row["seq_no"]),
        "transfer_ref": row["transfer_ref"],
        "sha256_manifest": row["sha256_manifest"],
        "bytes_transferred": int(row["bytes_transferred"]),
        "custody_actor": row["custody_actor"],
        "prev_hash": row["prev_hash"],
        "entry_hash": row["entry_hash"],
        "tsa_token": row["tsa_token"],
        "tsa_timestamp": row["tsa_timestamp"],
        "worm_retain_until": row["worm_retain_until"],
        "created_at": row["created_at"],
    }


def _compute_entry_hash(
    *,
    prev_hash: str,
    seq_no: int,
    transfer_ref: str,
    sha256_manifest: str,
    bytes_transferred: int,
    custody_actor: str,
    tsa_timestamp: str,
) -> str:
    material = (
        f"{prev_hash}|{seq_no}|{transfer_ref}|{sha256_manifest}|"
        f"{bytes_transferred}|{custody_actor}|{tsa_timestamp}"
    )
    return sha256_hex(material.encode("utf-8"))


def _compute_tsa_token(
    *,
    signing_secret: str,
    tsa_authority: str,
    ledger_stream_id: str,
    seq_no: int,
    entry_hash: str,
    tsa_timestamp: str,
) -> str:
    material = (
        f"{tsa_authority}|{ledger_stream_id}|{seq_no}|{entry_hash}|{tsa_timestamp}"
    )
    return "rfc3161v1:" + hmac_sha256_hex(signing_secret, material)


def _add_years_iso(base_iso: str, years: int) -> str:
    dt = datetime.fromisoformat(base_iso).astimezone(UTC)
    target_year = dt.year + years
    try:
        future = dt.replace(year=target_year)
    except ValueError:
        future = dt.replace(year=target_year, day=28)
    return future.isoformat().replace("+00:00", "Z")


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_retention_years(retention_years: int) -> int:
    if (
        isinstance(retention_years, bool)
        or not isinstance(retention_years, int)
        or not (7 <= retention_years <= 30)
    ):
        raise DomainValidationError(
            "retention_years must be an integer between 7 and 30 "
            "(WORM 7-year minimum retention).",
            code="INVALID_RETENTION_YEARS",
        )
    return retention_years


def _validate_clock_skew_ms(max_clock_skew_ms: int) -> int:
    if (
        isinstance(max_clock_skew_ms, bool)
        or not isinstance(max_clock_skew_ms, int)
        or not (100 <= max_clock_skew_ms <= 60000)
    ):
        raise DomainValidationError(
            "max_clock_skew_ms must be an integer between 100 and 60000.",
            code="INVALID_CLOCK_SKEW_LIMIT",
        )
    return max_clock_skew_ms


def _validate_sha256_manifest(sha256_manifest: str) -> str:
    if (
        not isinstance(sha256_manifest, str)
        or len(sha256_manifest) != 64
        or not all(ch in _HEX_CHARS for ch in sha256_manifest)
    ):
        raise DomainValidationError(
            "sha256_manifest must be a 64-character lowercase hex SHA-256 string.",
            code="INVALID_SHA256_MANIFEST",
        )
    return sha256_manifest


class ImmutableAuditLedgerService:
    """Tenant-scoped WORM hash-chained audit ledger with RFC 3161 TSA tokens."""

    def __init__(self, db: Batch5SqliteDatabase) -> None:
        self.db = db

    def create_ledger(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        retention_years: int = 7,
        tsa_authority: str = "rfc3161-svd-local-tsa",
        max_clock_skew_ms: int = 5000,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_name = _validate_non_empty(name, "name")
        clean_authority = _validate_non_empty(tsa_authority, "tsa_authority")
        valid_retention = _validate_retention_years(retention_years)
        valid_skew = _validate_clock_skew_ms(max_clock_skew_ms)

        request_payload = {
            "actor_id": clean_actor,
            "name": clean_name,
            "retention_years": valid_retention,
            "tsa_authority": clean_authority,
            "max_clock_skew_ms": valid_skew,
        }
        cached = self.db.check_idempotency(
            tenant_id=clean_tenant,
            scope="f64.create_ledger",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        ledger_stream_id = f"aud_{secrets.token_hex(12)}"
        now = utc_now_iso()
        ledger = {
            "ledger_stream_id": ledger_stream_id,
            "tenant_id": clean_tenant,
            "owner_actor_id": clean_actor,
            "name": clean_name,
            "retention_years": valid_retention,
            "tsa_authority": clean_authority,
            "max_clock_skew_ms": valid_skew,
            "entry_count": 0,
            "head_hash": GENESIS_HASH,
            "status": "active",
            "version": 1,
            "created_at": now,
            "updated_at": now,
        }
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b5_audit_ledgers (
                    ledger_stream_id, tenant_id, owner_actor_id, name,
                    retention_years, tsa_authority, max_clock_skew_ms,
                    entry_count, head_hash, status, version,
                    created_at, updated_at, deleted_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    ledger_stream_id,
                    clean_tenant,
                    clean_actor,
                    clean_name,
                    valid_retention,
                    clean_authority,
                    valid_skew,
                    GENESIS_HASH,
                    now,
                    now,
                ),
            )

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=ledger_stream_id,
            operation="create_ledger",
            units=1.0,
            unit_kind="ledgers",
            metadata={"retention_years": valid_retention},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f64.ledger.created",
            source=EVENT_SOURCE,
            subject=ledger_stream_id,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "ledger_stream_id": ledger_stream_id,
                "name": clean_name,
                "retention_years": valid_retention,
                "tsa_authority": clean_authority,
                "head_hash": GENESIS_HASH,
            },
        )
        self.db.save_idempotency(
            tenant_id=clean_tenant,
            scope="f64.create_ledger",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=ledger,
        )
        return 201, ledger

    def list_ledgers(self, *, tenant_id: str) -> list[dict[str, Any]]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_audit_ledgers
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC, ledger_stream_id DESC
                """,
                (clean_tenant,),
            ).fetchall()
        return [_row_to_ledger(row) for row in rows]

    def get_ledger(self, *, tenant_id: str, ledger_stream_id: str) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_stream = _validate_non_empty(ledger_stream_id, "ledger_stream_id")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b5_audit_ledgers
                WHERE tenant_id = ? AND ledger_stream_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_stream),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Audit ledger '{clean_stream}' not found for tenant."
            )
        return _row_to_ledger(row)

    def update_ledger(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        ledger_stream_id: str,
        expected_version: int,
        name: str | None = None,
        max_clock_skew_ms: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        current = self.get_ledger(
            tenant_id=clean_tenant, ledger_stream_id=ledger_stream_id
        )
        if current["version"] != expected_version:
            raise OptimisticLockError(
                "Audit ledger was modified by another request.",
                current_version=current["version"],
            )

        new_name = (
            _validate_non_empty(name, "name") if name is not None else current["name"]
        )
        new_skew = (
            _validate_clock_skew_ms(max_clock_skew_ms)
            if max_clock_skew_ms is not None
            else current["max_clock_skew_ms"]
        )
        if status is not None:
            if status not in _ALLOWED_STATUSES:
                raise DomainValidationError(
                    f"status must be one of {sorted(_ALLOWED_STATUSES)}.",
                    code="INVALID_LEDGER_STATUS",
                )
            new_status = status
        else:
            new_status = current["status"]

        now = utc_now_iso()
        new_version = expected_version + 1
        with self.db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b5_audit_ledgers
                SET name = ?, max_clock_skew_ms = ?, status = ?,
                    version = ?, updated_at = ?
                WHERE tenant_id = ? AND ledger_stream_id = ?
                  AND deleted_at IS NULL AND version = ?
                """,
                (
                    new_name,
                    new_skew,
                    new_status,
                    new_version,
                    now,
                    clean_tenant,
                    current["ledger_stream_id"],
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b5_audit_ledgers
                    WHERE tenant_id = ? AND ledger_stream_id = ?
                      AND deleted_at IS NULL
                    """,
                    (clean_tenant, current["ledger_stream_id"]),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"Audit ledger '{ledger_stream_id}' not found."
                    )
                raise OptimisticLockError(
                    "Audit ledger was modified by another request.",
                    current_version=int(latest["version"]),
                )

        updated = {
            **current,
            "name": new_name,
            "max_clock_skew_ms": new_skew,
            "status": new_status,
            "version": new_version,
            "updated_at": now,
        }
        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=current["ledger_stream_id"],
            operation="update_ledger",
            units=1.0,
            unit_kind="ops",
            metadata={"status": new_status, "version": new_version},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f64.ledger.updated",
            source=EVENT_SOURCE,
            subject=current["ledger_stream_id"],
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "ledger_stream_id": current["ledger_stream_id"],
                "name": new_name,
                "max_clock_skew_ms": new_skew,
                "status": new_status,
                "version": new_version,
            },
        )
        return updated

    def delete_ledger(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        ledger_stream_id: str,
        expected_version: int,
        force_purge: bool = False,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        current = self.get_ledger(
            tenant_id=clean_tenant, ledger_stream_id=ledger_stream_id
        )
        if current["version"] != expected_version:
            raise OptimisticLockError(
                "Audit ledger was modified by another request.",
                current_version=current["version"],
            )
        if current["entry_count"] > 0 and not force_purge:
            raise DomainValidationError(
                "WORM ledger contains active retention entries; pass "
                "force_purge=true only for authorized compliance erasure.",
                code="WORM_RETENTION_LOCKED",
            )

        now = utc_now_iso()
        new_version = expected_version + 1
        with self.db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b5_audit_ledgers
                SET status = 'deleted', entry_count = 0, version = ?,
                    updated_at = ?, deleted_at = ?
                WHERE tenant_id = ? AND ledger_stream_id = ?
                  AND deleted_at IS NULL AND version = ?
                """,
                (
                    new_version,
                    now,
                    now,
                    clean_tenant,
                    current["ledger_stream_id"],
                    expected_version,
                ),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b5_audit_ledgers
                    WHERE tenant_id = ? AND ledger_stream_id = ?
                      AND deleted_at IS NULL
                    """,
                    (clean_tenant, current["ledger_stream_id"]),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"Audit ledger '{ledger_stream_id}' not found."
                    )
                raise OptimisticLockError(
                    "Audit ledger was modified by another request.",
                    current_version=int(latest["version"]),
                )
            purged_cur = conn.execute(
                """
                DELETE FROM svd_b5_audit_entries
                WHERE tenant_id = ? AND ledger_stream_id = ?
                """,
                (clean_tenant, current["ledger_stream_id"]),
            )
            purged_count = int(purged_cur.rowcount)

        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=current["ledger_stream_id"],
            operation="delete_ledger",
            units=1.0,
            unit_kind="ops",
            metadata={"force_purge": bool(force_purge), "purged_entries": purged_count},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f64.ledger.deleted",
            source=EVENT_SOURCE,
            subject=current["ledger_stream_id"],
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "ledger_stream_id": current["ledger_stream_id"],
                "force_purge": bool(force_purge),
                "purged_entries": purged_count,
                "version": new_version,
            },
        )
        return {
            "ledger_stream_id": current["ledger_stream_id"],
            "tenant_id": clean_tenant,
            "deleted": True,
            "force_purge": bool(force_purge),
            "purged_entries": purged_count,
            "version": new_version,
            "deleted_at": now,
        }

    def append_entry(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        ledger_stream_id: str,
        transfer_ref: str,
        sha256_manifest: str,
        bytes_transferred: int,
        custody_actor: str,
        tsa_clock_skew_ms: int = 0,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_actor = _validate_non_empty(actor_id, "actor_id")
        clean_stream = _validate_non_empty(ledger_stream_id, "ledger_stream_id")
        clean_ref = _validate_non_empty(transfer_ref, "transfer_ref")
        valid_manifest = _validate_sha256_manifest(sha256_manifest)
        clean_custody = _validate_non_empty(custody_actor, "custody_actor")
        if (
            isinstance(bytes_transferred, bool)
            or not isinstance(bytes_transferred, int)
            or bytes_transferred < 0
        ):
            raise DomainValidationError(
                "bytes_transferred must be a non-negative integer.",
                code="INVALID_BYTES_TRANSFERRED",
            )
        if isinstance(tsa_clock_skew_ms, bool) or not isinstance(
            tsa_clock_skew_ms, int
        ):
            raise DomainValidationError(
                "tsa_clock_skew_ms must be an integer.",
                code="INVALID_CLOCK_SKEW",
            )

        entry_id = f"ent_{secrets.token_hex(12)}"
        conn = self.db.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM svd_b5_audit_ledgers
                WHERE tenant_id = ? AND ledger_stream_id = ? AND deleted_at IS NULL
                """,
                (clean_tenant, clean_stream),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Audit ledger '{clean_stream}' not found for tenant."
                )
            ledger = _row_to_ledger(row)
            if ledger["status"] == "sealed":
                raise DomainValidationError(
                    f"Audit ledger '{clean_stream}' is sealed and rejects new entries.",
                    code="LEDGER_SEALED",
                )
            if abs(tsa_clock_skew_ms) > ledger["max_clock_skew_ms"]:
                raise DomainValidationError(
                    f"TSA clock skew {tsa_clock_skew_ms}ms exceeds ledger limit "
                    f"{ledger['max_clock_skew_ms']}ms.",
                    code="CLOCK_SKEW_EXCEEDED",
                )

            seq_no = ledger["entry_count"] + 1
            prev_hash = ledger["head_hash"]
            tsa_timestamp = utc_now_iso()
            worm_retain_until = _add_years_iso(tsa_timestamp, ledger["retention_years"])
            entry_hash = _compute_entry_hash(
                prev_hash=prev_hash,
                seq_no=seq_no,
                transfer_ref=clean_ref,
                sha256_manifest=valid_manifest,
                bytes_transferred=bytes_transferred,
                custody_actor=clean_custody,
                tsa_timestamp=tsa_timestamp,
            )
            tsa_token = _compute_tsa_token(
                signing_secret=self.db.signing_secret,
                tsa_authority=ledger["tsa_authority"],
                ledger_stream_id=clean_stream,
                seq_no=seq_no,
                entry_hash=entry_hash,
                tsa_timestamp=tsa_timestamp,
            )

            conn.execute(
                """
                INSERT INTO svd_b5_audit_entries (
                    entry_id, ledger_stream_id, tenant_id, seq_no, transfer_ref,
                    sha256_manifest, bytes_transferred, custody_actor,
                    prev_hash, entry_hash, tsa_token, tsa_timestamp,
                    worm_retain_until, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    clean_stream,
                    clean_tenant,
                    seq_no,
                    clean_ref,
                    valid_manifest,
                    bytes_transferred,
                    clean_custody,
                    prev_hash,
                    entry_hash,
                    tsa_token,
                    tsa_timestamp,
                    worm_retain_until,
                    tsa_timestamp,
                ),
            )
            conn.execute(
                """
                UPDATE svd_b5_audit_ledgers
                SET entry_count = ?, head_hash = ?, updated_at = ?
                WHERE tenant_id = ? AND ledger_stream_id = ?
                """,
                (seq_no, entry_hash, tsa_timestamp, clean_tenant, clean_stream),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        entry = {
            "entry_id": entry_id,
            "ledger_stream_id": clean_stream,
            "tenant_id": clean_tenant,
            "seq_no": seq_no,
            "transfer_ref": clean_ref,
            "sha256_manifest": valid_manifest,
            "bytes_transferred": bytes_transferred,
            "custody_actor": clean_custody,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "tsa_token": tsa_token,
            "tsa_timestamp": tsa_timestamp,
            "worm_retain_until": worm_retain_until,
            "created_at": tsa_timestamp,
        }
        self.db.record_usage(
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            feature_id=FEATURE_ID,
            resource_id=clean_stream,
            operation="append_entry",
            units=float(bytes_transferred),
            unit_kind="bytes",
            metadata={"seq_no": seq_no, "entry_id": entry_id},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f64.entry.appended",
            source=EVENT_SOURCE,
            subject=clean_stream,
            tenant_id=clean_tenant,
            actor_id=clean_actor,
            data={
                "ledger_stream_id": clean_stream,
                "entry_id": entry_id,
                "seq_no": seq_no,
                "transfer_ref": clean_ref,
                "entry_hash": entry_hash,
                "prev_hash": prev_hash,
                "tsa_timestamp": tsa_timestamp,
            },
        )
        return entry

    def verify_chain(self, *, tenant_id: str, ledger_stream_id: str) -> dict[str, Any]:
        clean_tenant = _validate_non_empty(tenant_id, "tenant_id")
        clean_stream = _validate_non_empty(ledger_stream_id, "ledger_stream_id")
        ledger = self.get_ledger(tenant_id=clean_tenant, ledger_stream_id=clean_stream)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b5_audit_entries
                WHERE tenant_id = ? AND ledger_stream_id = ?
                ORDER BY seq_no ASC
                """,
                (clean_tenant, clean_stream),
            ).fetchall()

        expected_prev = GENESIS_HASH
        expected_seq = 1
        tampered_seq_nos: list[int] = []
        for row in rows:
            entry = _row_to_entry(row)
            seq_no = entry["seq_no"]
            recomputed_hash = _compute_entry_hash(
                prev_hash=entry["prev_hash"],
                seq_no=seq_no,
                transfer_ref=entry["transfer_ref"],
                sha256_manifest=entry["sha256_manifest"],
                bytes_transferred=entry["bytes_transferred"],
                custody_actor=entry["custody_actor"],
                tsa_timestamp=entry["tsa_timestamp"],
            )
            recomputed_token = _compute_tsa_token(
                signing_secret=self.db.signing_secret,
                tsa_authority=ledger["tsa_authority"],
                ledger_stream_id=clean_stream,
                seq_no=seq_no,
                entry_hash=entry["entry_hash"],
                tsa_timestamp=entry["tsa_timestamp"],
            )
            link_ok = hmac.compare_digest(entry["prev_hash"], expected_prev)
            hash_ok = hmac.compare_digest(entry["entry_hash"], recomputed_hash)
            token_ok = hmac.compare_digest(entry["tsa_token"], recomputed_token)
            if seq_no != expected_seq or not (link_ok and hash_ok and token_ok):
                tampered_seq_nos.append(seq_no)
            expected_prev = entry["entry_hash"]
            expected_seq = seq_no + 1

        head_matches = hmac.compare_digest(expected_prev, ledger["head_hash"])
        verified = (
            len(tampered_seq_nos) == 0
            and head_matches
            and len(rows) == ledger["entry_count"]
        )
        return {
            "ledger_stream_id": clean_stream,
            "verified": verified,
            "chain_length": len(rows),
            "head_hash": ledger["head_hash"],
            "tampered_seq_nos": tampered_seq_nos,
            "tsa_authority": ledger["tsa_authority"],
            "verified_at": utc_now_iso(),
        }
