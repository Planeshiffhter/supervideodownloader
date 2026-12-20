"""R13-F52: Branded Portal & Watch-Folder — Live SQLite service with real watch-folder scanning, EICAR abuse gate, byte quota enforcement, R22 ReBAC, and R38 metadata autofill."""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any

from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F52"
EVENT_TYPE = "com.aether.r13.branded_portal_watch_folder.v1"
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,48}$")
_SUBDIR_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_/-]{1,64}$")
EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
VALID_REBAC_POLICIES = frozenset({"tenant_member", "portal_contributor", "org_admin"})


def autofill_intake_metadata(filename: str, *, brand_name: str) -> list[str]:
    """R38 deterministic intake metadata autofill based on filename & brand."""
    lower = filename.lower()
    tags = [f"brand:{brand_name.lower().replace(' ', '_')}"]
    ext_map = {
        ".mp4": "media:video_mp4",
        ".mov": "media:video_prores",
        ".mkv": "media:video_mkv",
        ".wav": "media:audio_pcm",
        ".safetensors": "ai:weights_safetensors",
        ".gguf": "ai:weights_gguf",
        ".pdf": "doc:pdf",
    }
    for ext, tag in ext_map.items():
        if lower.endswith(ext):
            tags.append(tag)
    if "4k" in lower:
        tags.append("res:4k")
    if "master" in lower or "final" in lower:
        tags.append("stage:master")
    return sorted(set(tags))


class BrandedPortalWatchFolderService:
    """Live SQLite-backed R13-F52 branded intake portal and OS watch-folder scanner."""

    def __init__(
        self,
        db: Batch3SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        quota = int(row["quota_bytes"])
        used = int(row["bytes_used"])
        return {
            "portal_id": str(row["portal_id"]),
            "tenant_id": str(row["tenant_id"]),
            "portal_slug": str(row["portal_slug"]),
            "brand_name": str(row["brand_name"]),
            "watch_subdir": str(row["watch_subdir"]),
            "quota_bytes": quota,
            "bytes_used": used,
            "quota_remaining_bytes": max(0, quota - used),
            "uploads_accepted": int(row["uploads_accepted"]),
            "uploads_blocked": int(row["uploads_blocked"]),
            "rebac_policy": str(row["rebac_policy"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def get_watch_folder_path(self, tenant_id: str, portal_id: str) -> Path:
        portal = self.get_portal(tenant_id, portal_id)
        base = (self._db.storage_root / "portals" / tenant_id).resolve()
        target = (base / portal["watch_subdir"]).resolve()
        if not str(target).startswith(str(base)):
            raise DomainValidationError(
                "Watch-folder path escapes tenant root.", code="PATH_TRAVERSAL"
            )
        target.mkdir(parents=True, exist_ok=True)
        return target

    def create_portal(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        portal_slug: str,
        brand_name: str,
        watch_subdir: str,
        quota_bytes: int,
        rebac_policy: str = "tenant_member",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        clean_slug = portal_slug.strip().lower()
        if not _SLUG_RE.fullmatch(clean_slug):
            raise DomainValidationError(
                "portal_slug must be 3-49 lowercase alphanumeric/hyphen characters."
            )
        clean_brand = brand_name.strip()
        if not clean_brand:
            raise DomainValidationError("brand_name must be a non-empty string.")
        clean_subdir = watch_subdir.strip().strip("/")
        if (
            not clean_subdir
            or ".." in clean_subdir
            or not _SUBDIR_RE.fullmatch(clean_subdir)
        ):
            raise DomainValidationError(
                "watch_subdir must be a safe relative directory name without '..'."
            )
        if quota_bytes <= 0:
            raise DomainValidationError("quota_bytes must be a positive integer.")
        clean_policy = rebac_policy.strip().lower()
        if clean_policy not in VALID_REBAC_POLICIES:
            raise DomainValidationError(
                f"rebac_policy must be one of {sorted(VALID_REBAC_POLICIES)}."
            )

        req_payload = {
            "portal_slug": clean_slug,
            "brand_name": clean_brand,
            "watch_subdir": clean_subdir,
            "quota_bytes": quota_bytes,
            "rebac_policy": clean_policy,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        portal_id = f"prt_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b3_portals (
                portal_id, tenant_id, portal_slug, brand_name, watch_subdir,
                quota_bytes, bytes_used, uploads_accepted, uploads_blocked,
                rebac_policy, status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?, 'active', 1, 0, ?, ?)
            """,
            (
                portal_id,
                tenant_id,
                clean_slug,
                clean_brand,
                clean_subdir,
                quota_bytes,
                clean_policy,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self.get_watch_folder_path(tenant_id, portal_id)
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=portal_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_portal(tenant_id, portal_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=portal_id,
            data={"action": "created", "portal_slug": clean_slug},
        )
        self._db.save_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            response_status=201,
            response_body=record,
        )
        return 201, record

    def list_portals(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b3_portals
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_portal(self, tenant_id: str, portal_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b3_portals
            WHERE tenant_id = ? AND portal_id = ? AND deleted = 0
            """,
            (tenant_id, portal_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"Branded portal '{portal_id}' not found.")
        return self._row_to_dict(row)

    def ingest_upload(
        self,
        tenant_id: str,
        actor_id: str,
        portal_id: str,
        *,
        filename: str,
        payload_bytes: bytes,
        expected_version: int,
    ) -> dict[str, Any]:
        """Accept or quarantine an intake upload with EICAR malware check, quota guard, and R38 autofill."""
        self._limiter.consume(tenant_id)
        current = self.get_portal(tenant_id, portal_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        clean_name = Path(filename.strip()).name
        if not clean_name or clean_name in {".", ".."} or not payload_bytes:
            raise DomainValidationError(
                "filename must be a valid basename and payload must be non-empty."
            )

        byte_len = len(payload_bytes)
        digest = sha256_hex(payload_bytes)
        tags = autofill_intake_metadata(clean_name, brand_name=current["brand_name"])
        now = utc_now_iso()
        upload_record_id = f"up_{secrets.token_hex(8)}"

        is_malware = EICAR_SIGNATURE in payload_bytes or payload_bytes.startswith(
            (b"\x7fELF", b"MZ")
        )
        exceeds_quota = (current["bytes_used"] + byte_len) > current["quota_bytes"]

        if is_malware:
            verdict = "quarantined_malware"
        elif exceeds_quota:
            verdict = "blocked_quota"
        else:
            verdict = "accepted"

        new_used = (
            current["bytes_used"] + byte_len
            if verdict == "accepted"
            else current["bytes_used"]
        )
        new_accepted = current["uploads_accepted"] + (1 if verdict == "accepted" else 0)
        new_blocked = current["uploads_blocked"] + (0 if verdict == "accepted" else 1)

        if verdict == "accepted":
            watch_dir = self.get_watch_folder_path(tenant_id, portal_id)
            (watch_dir / clean_name).write_bytes(payload_bytes)

        self._db.conn.execute(
            """
            INSERT INTO svd_b3_portal_uploads (
                upload_record_id, portal_id, tenant_id, filename, byte_length,
                sha256_hex, scan_verdict, auto_tags_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                upload_record_id,
                portal_id,
                tenant_id,
                clean_name,
                byte_len,
                digest,
                verdict,
                json.dumps(tags),
                now,
            ),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b3_portals
            SET bytes_used = ?, uploads_accepted = ?, uploads_blocked = ?,
                version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND portal_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_used,
                new_accepted,
                new_blocked,
                now,
                tenant_id,
                portal_id,
                expected_version,
            ),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=portal_id,
            actor_id=actor_id,
            bytes_transferred=byte_len if verdict == "accepted" else 0,
            units_consumed=1,
        )
        updated = self.get_portal(tenant_id, portal_id)
        updated["latest_upload"] = {
            "upload_record_id": upload_record_id,
            "filename": clean_name,
            "byte_length": byte_len,
            "sha256_hex": digest,
            "scan_verdict": verdict,
            "auto_tags": tags,
        }
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=portal_id,
            data={
                "action": "upload_processed",
                "filename": clean_name,
                "scan_verdict": verdict,
            },
        )
        return updated

    def scan_watch_folder(
        self,
        tenant_id: str,
        actor_id: str,
        portal_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Scan the portal's real OS watch-folder directory and ingest any unindexed files."""
        watch_dir = self.get_watch_folder_path(tenant_id, portal_id)
        existing_hashes = {
            str(r["sha256_hex"])
            for r in self._db.conn.execute(
                "SELECT sha256_hex FROM svd_b3_portal_uploads WHERE tenant_id = ? AND portal_id = ?",
                (tenant_id, portal_id),
            ).fetchall()
        }
        version = expected_version
        ingested_count = 0
        latest = self.get_portal(tenant_id, portal_id)
        for path in sorted(watch_dir.iterdir()):
            if not path.is_file():
                continue
            raw = path.read_bytes()
            if not raw or sha256_hex(raw) in existing_hashes:
                continue
            latest = self.ingest_upload(
                tenant_id,
                actor_id,
                portal_id,
                filename=path.name,
                payload_bytes=raw,
                expected_version=version,
            )
            version = latest["version"]
            ingested_count += 1
        latest["watch_folder_new_files"] = ingested_count
        return latest

    def list_uploads(self, tenant_id: str, portal_id: str) -> list[dict[str, Any]]:
        self.get_portal(tenant_id, portal_id)
        rows = self._db.conn.execute(
            """
            SELECT upload_record_id, filename, byte_length, sha256_hex,
                   scan_verdict, auto_tags_json, created_at
            FROM svd_b3_portal_uploads
            WHERE tenant_id = ? AND portal_id = ?
            ORDER BY created_at DESC
            """,
            (tenant_id, portal_id),
        ).fetchall()
        return [
            {
                "upload_record_id": str(r["upload_record_id"]),
                "filename": str(r["filename"]),
                "byte_length": int(r["byte_length"]),
                "sha256_hex": str(r["sha256_hex"]),
                "scan_verdict": str(r["scan_verdict"]),
                "auto_tags": json.loads(str(r["auto_tags_json"])),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def delete_portal(
        self,
        tenant_id: str,
        actor_id: str,
        portal_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_portal(tenant_id, portal_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b3_portal_uploads WHERE tenant_id = ? AND portal_id = ?",
            (tenant_id, portal_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b3_portals
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND portal_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, portal_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=portal_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "portal_id": portal_id}
