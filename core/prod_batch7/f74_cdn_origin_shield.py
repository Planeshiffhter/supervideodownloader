"""R13-F74: CDN Origin Shield & Edge Cache service for Batch 7."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlencode

from .repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F74"
EVENT_SOURCE = "/svd/batch7/r13-f74/cdn-origin-shield"
SUPPORTED_POPS = {"iad", "sjc", "fra", "lhr", "sin", "nrt", "bom", "syd"}
DEFAULT_POPS = ["iad", "fra", "sin", "nrt"]
VALID_STATUSES = {"active", "paused"}
BYTE_RANGE_RE = re.compile(r"^bytes=(\d+)-(\d+)$")


def _validate_name(name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise DomainValidationError("Shield name must be a non-empty string.")
    return name.strip()


def _validate_ttl(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise DomainValidationError("TTL seconds must be an integer.")
    if ttl_seconds < 30 or ttl_seconds > 86400:
        raise DomainValidationError("TTL seconds must be between 30 and 86400.")
    return ttl_seconds


def _validate_pop_regions(pop_regions: list[str] | None) -> list[str]:
    if pop_regions is None:
        return list(DEFAULT_POPS)
    if not isinstance(pop_regions, list) or not pop_regions:
        raise DomainValidationError(
            "pop_regions must be a non-empty list of PoP codes."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in pop_regions:
        if not isinstance(raw, str):
            raise DomainValidationError(
                "Each PoP region must be a string.", code="INVALID_POP_REGION"
            )
        pop = raw.strip().lower()
        if pop not in SUPPORTED_POPS:
            raise DomainValidationError(
                f"Unsupported PoP region '{raw}'.", code="INVALID_POP_REGION"
            )
        if pop not in seen:
            seen.add(pop)
            normalized.append(pop)
    return normalized


def _validate_object_path(object_path: str) -> str:
    if not isinstance(object_path, str) or not object_path.startswith("/"):
        raise DomainValidationError(
            "object_path must start with '/'.", code="INVALID_OBJECT_PATH"
        )
    if (
        "\\" in object_path
        or "\x00" in object_path
        or any(segment == ".." for segment in object_path.split("/"))
    ):
        raise DomainValidationError(
            "object_path must not contain path traversal segments.",
            code="INVALID_OBJECT_PATH",
        )
    return object_path


def _validate_byte_range(byte_range: str) -> str:
    if not isinstance(byte_range, str):
        raise DomainValidationError(
            "byte_range must be a string.", code="INVALID_BYTE_RANGE"
        )
    match = BYTE_RANGE_RE.match(byte_range)
    if not match:
        raise DomainValidationError(
            "byte_range must match 'bytes=<start>-<end>'.",
            code="INVALID_BYTE_RANGE",
        )
    start = int(match.group(1))
    end = int(match.group(2))
    if start > end:
        raise DomainValidationError(
            "byte_range start must be less than or equal to end.",
            code="INVALID_BYTE_RANGE",
        )
    return byte_range


def _row_to_shield(row: Any) -> dict[str, Any]:
    return {
        "shield_id": row["shield_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "origin_url": row["origin_url"],
        "pop_regions": json.loads(row["pop_regions_json"]),
        "default_ttl_seconds": int(row["default_ttl_seconds"]),
        "egress_rate_per_gb_usd": float(row["egress_rate_per_gb_usd"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deleted_at": row["deleted_at"],
    }


class CdnOriginShieldService:
    """Multi-tenant CDN origin shield, signed byte-range URL, and PoP cache service."""

    def __init__(self, db: Batch7SqliteDatabase) -> None:
        self._db = db

    def _compute_signature(
        self,
        *,
        tenant_id: str,
        shield_id: str,
        pop_region: str,
        object_path: str,
        byte_range: str,
        expires_epoch: int,
    ) -> str:
        payload = (
            f"{tenant_id}|{shield_id}|{pop_region}|"
            f"{object_path}|{byte_range}|{expires_epoch}"
        )
        return hmac_sha256_hex(self._db.signing_secret, payload)

    def create_shield(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        origin_url: str,
        pop_regions: list[str] | None = None,
        default_ttl_seconds: int = 300,
        egress_rate_per_gb_usd: float = 0.04,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        cleaned_name = _validate_name(name)
        cleaned_origin = validate_public_https_url(origin_url)
        normalized_pops = _validate_pop_regions(pop_regions)
        valid_ttl = _validate_ttl(default_ttl_seconds)
        if (
            isinstance(egress_rate_per_gb_usd, bool)
            or float(egress_rate_per_gb_usd) <= 0.0
        ):
            raise DomainValidationError("egress_rate_per_gb_usd must be > 0.")
        rate_usd = float(egress_rate_per_gb_usd)

        self._db.rate_limiter.consume(tenant_id)

        request_payload = {
            "name": cleaned_name,
            "origin_url": cleaned_origin,
            "pop_regions": normalized_pops,
            "default_ttl_seconds": valid_ttl,
            "egress_rate_per_gb_usd": rate_usd,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            scope="f74.create_shield",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        shield_id = f"shd_{secrets.token_hex(12)}"
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_cdn_shields
                (shield_id, tenant_id, owner_actor_id, name, origin_url,
                 pop_regions_json, default_ttl_seconds, egress_rate_per_gb_usd,
                 status, version, created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    shield_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    cleaned_origin,
                    json.dumps(normalized_pops),
                    valid_ttl,
                    rate_usd,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_cdn_shields WHERE shield_id = ?",
                (shield_id,),
            ).fetchone()

        shield = _row_to_shield(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=shield_id,
            operation="create_shield",
            units=1.0,
            unit_kind="ops",
            cost_usd=0.0,
            metadata={"pop_regions": normalized_pops},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f74.cdn_shield.created",
            source=EVENT_SOURCE,
            subject=shield_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "shield_id": shield_id,
                "name": cleaned_name,
                "origin_url": cleaned_origin,
                "pop_regions": normalized_pops,
                "default_ttl_seconds": valid_ttl,
                "egress_rate_per_gb_usd": rate_usd,
            },
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            scope="f74.create_shield",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=shield,
        )
        return 201, shield

    def list_shields(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_cdn_shields
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_shield(row) for row in rows]

    def get_shield(self, *, tenant_id: str, shield_id: str) -> dict[str, Any]:
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b7_cdn_shields
                WHERE tenant_id = ? AND shield_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, shield_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"CDN shield '{shield_id}' not found.")
        return _row_to_shield(row)

    def update_shield(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        shield_id: str,
        expected_version: int,
        name: str | None = None,
        default_ttl_seconds: int | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        current = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
        self._db.rate_limiter.consume(tenant_id)

        new_name = current["name"] if name is None else _validate_name(name)
        new_ttl = (
            current["default_ttl_seconds"]
            if default_ttl_seconds is None
            else _validate_ttl(default_ttl_seconds)
        )
        new_status = current["status"] if status is None else status.strip().lower()
        if new_status not in VALID_STATUSES:
            raise DomainValidationError(
                f"Invalid shield status '{status}'. Must be one of {sorted(VALID_STATUSES)}."
            )

        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on shield '{shield_id}': expected {expected_version}, "
                f"current {current['version']}.",
                current_version=current["version"],
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE svd_b7_cdn_shields
                SET name = ?, default_ttl_seconds = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND shield_id = ? AND version = ?
                  AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_ttl,
                    new_status,
                    now,
                    tenant_id,
                    shield_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
                raise OptimisticLockError(
                    f"Version conflict on shield '{shield_id}'.",
                    current_version=latest["version"],
                )
            row = conn.execute(
                "SELECT * FROM svd_b7_cdn_shields WHERE shield_id = ?",
                (shield_id,),
            ).fetchone()

        updated = _row_to_shield(row)
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=shield_id,
            operation="update_shield",
            units=1.0,
            unit_kind="ops",
            cost_usd=0.0,
            metadata={"version": updated["version"]},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f74.cdn_shield.updated",
            source=EVENT_SOURCE,
            subject=shield_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "shield_id": shield_id,
                "name": updated["name"],
                "default_ttl_seconds": updated["default_ttl_seconds"],
                "status": updated["status"],
                "version": updated["version"],
            },
        )
        return updated

    def delete_shield(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        shield_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
        self._db.rate_limiter.consume(tenant_id)

        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Version conflict on shield '{shield_id}': expected {expected_version}, "
                f"current {current['version']}.",
                current_version=current["version"],
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            del_cursor = conn.execute(
                """
                DELETE FROM svd_b7_cdn_pop_entries
                WHERE tenant_id = ? AND shield_id = ?
                """,
                (tenant_id, shield_id),
            )
            deleted_entries = int(del_cursor.rowcount)
            upd_cursor = conn.execute(
                """
                UPDATE svd_b7_cdn_shields
                SET status = 'deleted', version = version + 1,
                    updated_at = ?, deleted_at = ?
                WHERE tenant_id = ? AND shield_id = ? AND version = ?
                  AND deleted_at IS NULL
                """,
                (now, now, tenant_id, shield_id, expected_version),
            )
            if upd_cursor.rowcount == 0:
                latest = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
                raise OptimisticLockError(
                    f"Version conflict on shield '{shield_id}'.",
                    current_version=latest["version"],
                )

        new_version = current["version"] + 1
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=shield_id,
            operation="delete_shield",
            units=1.0,
            unit_kind="ops",
            cost_usd=0.0,
            metadata={"deleted_pop_entries": deleted_entries},
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f74.cdn_shield.deleted",
            source=EVENT_SOURCE,
            subject=shield_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "shield_id": shield_id,
                "deleted_pop_entries": deleted_entries,
                "version": new_version,
                "deleted_at": now,
            },
        )
        return {
            "shield_id": shield_id,
            "deleted": True,
            "deleted_pop_entries": deleted_entries,
            "version": new_version,
            "deleted_at": now,
        }

    def sign_range_url(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        shield_id: str,
        object_path: str,
        byte_range: str,
        pop_region: str,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        shield = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
        self._db.rate_limiter.consume(tenant_id)

        pop = pop_region.strip().lower()
        if pop not in shield["pop_regions"]:
            raise DomainValidationError(
                f"PoP region '{pop_region}' is not enabled for shield '{shield_id}'.",
                code="INVALID_POP_REGION",
            )
        cleaned_path = _validate_object_path(object_path)
        cleaned_range = _validate_byte_range(byte_range)
        effective_ttl = (
            shield["default_ttl_seconds"]
            if ttl_seconds is None
            else _validate_ttl(ttl_seconds)
        )
        expires_epoch = int(time.time()) + effective_ttl
        sig = self._compute_signature(
            tenant_id=tenant_id,
            shield_id=shield_id,
            pop_region=pop,
            object_path=cleaned_path,
            byte_range=cleaned_range,
            expires_epoch=expires_epoch,
        )
        query = urlencode(
            {"range": cleaned_range, "expires": expires_epoch, "sig": sig}
        )
        signed_url = (
            f"https://{pop}.edge.svdcdn.example/shields/{shield_id}"
            f"{cleaned_path}?{query}"
        )
        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=shield_id,
            operation="sign_range_url",
            units=1.0,
            unit_kind="ops",
            cost_usd=0.0,
            metadata={"pop_region": pop, "byte_range": cleaned_range},
        )
        return {
            "shield_id": shield_id,
            "pop_region": pop,
            "object_path": cleaned_path,
            "byte_range": cleaned_range,
            "expires_epoch": expires_epoch,
            "signature_hmac": sig,
            "signed_url": signed_url,
        }

    def prewarm_and_serve(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        shield_id: str,
        object_path: str,
        byte_range: str,
        pop_region: str,
        expires_epoch: int,
        signature_hmac: str,
        transfer_gb: float = 1.0,
    ) -> dict[str, Any]:
        shield = self.get_shield(tenant_id=tenant_id, shield_id=shield_id)
        self._db.rate_limiter.consume(tenant_id)

        pop = pop_region.strip().lower()
        if pop not in shield["pop_regions"]:
            raise DomainValidationError(
                f"PoP region '{pop_region}' is not enabled for shield '{shield_id}'.",
                code="INVALID_POP_REGION",
            )
        cleaned_path = _validate_object_path(object_path)
        cleaned_range = _validate_byte_range(byte_range)
        if isinstance(transfer_gb, bool) or float(transfer_gb) <= 0.0:
            raise DomainValidationError("transfer_gb must be > 0.")
        gb = float(transfer_gb)

        if int(expires_epoch) <= int(time.time()):
            raise DomainValidationError(
                "Signed URL has expired.", code="SIGNED_URL_EXPIRED"
            )
        expected_sig = self._compute_signature(
            tenant_id=tenant_id,
            shield_id=shield_id,
            pop_region=pop,
            object_path=cleaned_path,
            byte_range=cleaned_range,
            expires_epoch=int(expires_epoch),
        )
        if not hmac.compare_digest(expected_sig, signature_hmac):
            raise DomainValidationError(
                "Signed URL signature verification failed.",
                code="INVALID_SIGNED_URL",
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            existing = conn.execute(
                """
                SELECT pop_entry_id, hit_count, warmed_at
                FROM svd_b7_cdn_pop_entries
                WHERE tenant_id = ? AND shield_id = ? AND pop_region = ?
                  AND object_path = ? AND byte_range = ?
                """,
                (tenant_id, shield_id, pop, cleaned_path, cleaned_range),
            ).fetchone()
            if existing is not None:
                pop_entry_id = existing["pop_entry_id"]
                hit_count = int(existing["hit_count"]) + 1
                warmed_at = existing["warmed_at"]
                cache_status = "POP_HIT"
                conn.execute(
                    """
                    UPDATE svd_b7_cdn_pop_entries
                    SET hit_count = ?
                    WHERE pop_entry_id = ?
                    """,
                    (hit_count, pop_entry_id),
                )
            else:
                pop_entry_id = f"pop_{secrets.token_hex(12)}"
                hit_count = 0
                warmed_at = now
                cache_status = "TIERED_ORIGIN_WARMED"
                conn.execute(
                    """
                    INSERT INTO svd_b7_cdn_pop_entries
                    (pop_entry_id, shield_id, tenant_id, pop_region,
                     object_path, byte_range, hit_count, warmed_at)
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        pop_entry_id,
                        shield_id,
                        tenant_id,
                        pop,
                        cleaned_path,
                        cleaned_range,
                        warmed_at,
                    ),
                )

            stats = conn.execute(
                """
                SELECT COUNT(*) AS entry_count,
                       COALESCE(SUM(hit_count), 0) AS total_hits
                FROM svd_b7_cdn_pop_entries
                WHERE tenant_id = ? AND shield_id = ?
                """,
                (tenant_id, shield_id),
            ).fetchone()

        entry_count = int(stats["entry_count"])
        total_hits = int(stats["total_hits"])
        total_requests = entry_count + total_hits
        pop_hit_ratio = (
            round(total_hits / total_requests, 4) if total_requests > 0 else 0.0
        )
        egress_rate = float(shield["egress_rate_per_gb_usd"])
        cost_usd = round(gb * egress_rate, 6)

        self._db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=shield_id,
            operation="pop_serve",
            units=gb,
            unit_kind="gb",
            cost_usd=cost_usd,
            metadata={
                "cache_status": cache_status,
                "pop_region": pop,
                "hit_count": hit_count,
                "pop_hit_ratio": pop_hit_ratio,
            },
        )
        self._db.emit_cloudevent(
            event_type="svd.r13_f74.pop.served",
            source=EVENT_SOURCE,
            subject=shield_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "shield_id": shield_id,
                "pop_entry_id": pop_entry_id,
                "pop_region": pop,
                "object_path": cleaned_path,
                "byte_range": cleaned_range,
                "cache_status": cache_status,
                "hit_count": hit_count,
                "pop_hit_ratio": pop_hit_ratio,
                "transfer_gb": gb,
                "egress_rate_per_gb_usd": egress_rate,
                "cost_usd": cost_usd,
            },
        )
        return {
            "shield_id": shield_id,
            "pop_entry_id": pop_entry_id,
            "pop_region": pop,
            "object_path": cleaned_path,
            "byte_range": cleaned_range,
            "cache_status": cache_status,
            "hit_count": hit_count,
            "pop_hit_ratio": pop_hit_ratio,
            "transfer_gb": gb,
            "egress_rate_per_gb_usd": egress_rate,
            "cost_usd": cost_usd,
            "warmed_at": warmed_at,
        }
