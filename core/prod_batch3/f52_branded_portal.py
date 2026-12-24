"""R13-F52 private intake and operator watch-folder receipts."""

from __future__ import annotations

import json
import os
import stat
import re
import secrets
from pathlib import Path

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
_SUBDIR_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,64}$")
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


MAX_FILE = 1024 * 1024
MAX_QUOTA = 64 * MAX_FILE
MAX_RECEIPTS = 1024
MAX_SCAN_ENTRIES = 128
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}")


def _valid_name(name):
    return (
        isinstance(name, str)
        and bool(_NAME.fullmatch(name))
        and not name.endswith((".", " "))
    )


def _invalid(message, code="INVALID_INTAKE"):
    return DomainValidationError(message, code=code)


def _directory_fd(path):
    """Open every absolute component without following symlinks."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or not hasattr(os, "O_NOFOLLOW"):
        raise _invalid("A private absolute operator directory is required.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


class BrandedPortalWatchFolderService:
    """Owner-scoped private held data, not a public portal or malware clearance."""

    def __init__(self, db: Batch3SqliteDatabase, *, limiter=None):
        self._db = db
        # Shared in-memory limiter is not a production distributed policy.
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row(self, tenant, actor, portal_id):
        row = self._db.conn.execute(
            """SELECT p.* FROM svd_b3_portals p JOIN svd_b3_f52_owners o USING(portal_id)
            WHERE p.portal_id=? AND p.tenant_id=? AND o.tenant_id=? AND o.actor_id=? AND p.deleted=0""",
            (portal_id, tenant, tenant, actor),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Private intake portal not found.")
        return row

    @staticmethod
    def _report(row):
        return {
            "portal_id": row["portal_id"],
            "tenant_id": row["tenant_id"],
            "portal_slug": row["portal_slug"],
            "brand_name": row["brand_name"],
            "watch_subdir": row["watch_subdir"],
            "quota_bytes": row["quota_bytes"],
            "bytes_used": row["bytes_used"],
            "quota_remaining_bytes": row["quota_bytes"] - row["bytes_used"],
            "uploads_held": row["uploads_accepted"],
            "uploads_blocked": row["uploads_blocked"],
            "status": "private_hold",
            "version": row["version"],
            "release_authorized": False,
        }

    def create_portal(
        self,
        tenant_id,
        actor_id,
        *,
        portal_slug,
        brand_name,
        watch_subdir,
        quota_bytes,
        rebac_policy="tenant_member",
        idempotency_key=None,
    ):
        if (
            not isinstance(portal_slug, str)
            or not _SLUG_RE.fullmatch(portal_slug)
            or not isinstance(brand_name, str)
            or not 1 <= len(brand_name.strip()) <= 80
            or any(ord(c) < 32 for c in brand_name)
            or not isinstance(watch_subdir, str)
            or not _SUBDIR_RE.fullmatch(watch_subdir)
            or type(quota_bytes) is not int
            or not 1 <= quota_bytes <= MAX_QUOTA
            or not isinstance(rebac_policy, str)
            or rebac_policy not in VALID_REBAC_POLICIES
            or not tenant_id
            or not actor_id
        ):
            raise _invalid("Invalid bounded portal fields.")
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", idempotency_key)
        ):
            raise _invalid("Invalid idempotency key.")
        payload = dict(
            actor_id=actor_id,
            portal_slug=portal_slug,
            brand_name=brand_name.strip(),
            watch_subdir=watch_subdir,
            quota_bytes=quota_bytes,
            rebac_policy=rebac_policy,
        )
        with self._db.transaction():
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
            )
            if hit:
                self._row(tenant_id, actor_id, hit.body["portal_id"])
                return hit.status, hit.body
            if self._db.conn.execute(
                "SELECT 1 FROM svd_b3_f52_owners WHERE tenant_id=? AND actor_id=? AND portal_slug=?",
                (tenant_id, actor_id, portal_slug),
            ).fetchone():
                raise _invalid("Portal slug already provisioned.", "PORTAL_CONFLICT")
            portal_id = "prt_" + secrets.token_hex(16)
            now = utc_now_iso()
            self._db.conn.execute(
                """INSERT INTO svd_b3_portals
                (portal_id,tenant_id,portal_slug,brand_name,watch_subdir,quota_bytes,rebac_policy,status,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,'private_hold',?,?)""",
                (
                    portal_id,
                    tenant_id,
                    portal_slug,
                    brand_name.strip(),
                    watch_subdir,
                    quota_bytes,
                    "org_admin",
                    now,
                    now,
                ),
            )
            self._db.conn.execute(
                "INSERT INTO svd_b3_f52_owners VALUES(?,?,?,?)",
                (portal_id, tenant_id, actor_id, portal_slug),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=portal_id,
                data={"action": "private_portal_created"},
            )
            result = self._report(self._row(tenant_id, actor_id, portal_id))
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=payload,
                response_status=201,
                response_body=result,
            )
            return 201, result

    def list_portals(self, tenant_id, actor_id=None):
        if not actor_id:
            return []
        return [
            self._report(row)
            for row in self._db.conn.execute(
                """SELECT p.* FROM svd_b3_portals p JOIN svd_b3_f52_owners o USING(portal_id)
            WHERE p.tenant_id=? AND o.tenant_id=? AND o.actor_id=? AND p.deleted=0 ORDER BY p.created_at DESC LIMIT 100""",
                (tenant_id, tenant_id, actor_id),
            )
        ]

    def get_portal(self, tenant_id, portal_id, *, actor_id=None):
        return self._report(self._row(tenant_id, actor_id, portal_id))

    def get_watch_folder_path(self, tenant_id, portal_id, *, actor_id=None):
        row = self._row(tenant_id, actor_id, portal_id)
        # No caller-controlled filesystem components, no creation or symlink resolution.
        return self._db.storage_root.absolute() / row["portal_id"]

    @staticmethod
    def _upload(row):
        return {
            "upload_record_id": row["upload_record_id"],
            "filename": row["filename"],
            "byte_length": row["byte_length"],
            "sha256_hex": row["sha256_hex"],
            "scan_verdict": row["scan_verdict"],
            "auto_tags": json.loads(row["auto_tags_json"]),
            "release_authorized": False,
        }

    def ingest_upload(
        self,
        tenant_id,
        actor_id,
        portal_id,
        *,
        filename,
        payload_bytes,
        expected_version,
    ):
        if (
            not _valid_name(filename)
            or not isinstance(payload_bytes, bytes)
            or not 1 <= len(payload_bytes) <= MAX_FILE
            or type(expected_version) is not int
            or expected_version < 1
        ):
            raise _invalid("Invalid basename, fixture bytes, or version.")
        size = len(payload_bytes)
        digest = sha256_hex(payload_bytes)
        with self._db.transaction():
            current = self._row(tenant_id, actor_id, portal_id)
            old = self._db.conn.execute(
                """SELECT u.* FROM svd_b3_portal_uploads u JOIN svd_b3_f52_held h ON h.upload_id=u.upload_record_id
                WHERE h.portal_id=? AND h.filename=?""",
                (portal_id, filename),
            ).fetchone()
            if old:
                if old["sha256_hex"] != digest or old["byte_length"] != size:
                    raise _invalid(
                        "Filename has a different immutable receipt.", "UPLOAD_CONFLICT"
                    )
                return dict(
                    self._report(current),
                    latest_upload=self._upload(old),
                    replayed=True,
                )
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    "Version conflict.", current_version=current["version"]
                )
            if current["uploads_accepted"] + current["uploads_blocked"] >= MAX_RECEIPTS:
                raise _invalid("Receipt capacity reached.")
            # This is only a conservative marker rejection, not a malware clearance.
            if EICAR_SIGNATURE in payload_bytes or payload_bytes.startswith(
                (b"\x7fELF", b"MZ")
            ):
                verdict = "blocked_marker"
            elif current["bytes_used"] + size > current["quota_bytes"]:
                verdict = "blocked_quota"
            else:
                verdict = "held_pending_scan"
            held = verdict == "held_pending_scan"
            upload_id = "up_" + secrets.token_hex(16)
            now = utc_now_iso()
            tags = autofill_intake_metadata(filename, brand_name=current["brand_name"])
            self._db.conn.execute(
                "INSERT INTO svd_b3_portal_uploads VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    upload_id,
                    portal_id,
                    tenant_id,
                    filename,
                    size,
                    digest,
                    verdict,
                    json.dumps(tags),
                    now,
                ),
            )
            self._db.conn.execute(
                "INSERT INTO svd_b3_f52_held VALUES(?,?,?,?)",
                (upload_id, portal_id, filename, payload_bytes if held else None),
            )
            self._db.conn.execute(
                """UPDATE svd_b3_portals SET bytes_used=bytes_used+?,uploads_accepted=uploads_accepted+?,
                uploads_blocked=uploads_blocked+?,version=version+1,updated_at=? WHERE portal_id=?""",
                (size if held else 0, int(held), int(not held), now, portal_id),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=upload_id,
                actor_id=actor_id,
                bytes_transferred=0,
                units_consumed=0,
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=portal_id,
                data={
                    "action": "private_intake_receipt",
                    "upload_id": upload_id,
                    "verdict": verdict,
                },
            )
            receipt = self._db.conn.execute(
                "SELECT * FROM svd_b3_portal_uploads WHERE upload_record_id=?",
                (upload_id,),
            ).fetchone()
            return dict(
                self._report(self._row(tenant_id, actor_id, portal_id)),
                latest_upload=self._upload(receipt),
                replayed=False,
            )

    def list_uploads(self, tenant_id, portal_id, *, actor_id=None):
        self._row(tenant_id, actor_id, portal_id)
        return [
            self._upload(row)
            for row in self._db.conn.execute(
                "SELECT * FROM svd_b3_portal_uploads WHERE portal_id=? ORDER BY created_at,upload_record_id",
                (portal_id,),
            )
        ]

    def scan_watch_folder(self, tenant_id, actor_id, portal_id, *, expected_version):
        current = self._row(tenant_id, actor_id, portal_id)
        if type(expected_version) is not int or current["version"] != expected_version:
            raise OptimisticLockError(
                "Version conflict.", current_version=current["version"]
            )
        # Operator creates this private directory explicitly; no arbitrary path is accepted.
        directory = self.get_watch_folder_path(tenant_id, portal_id, actor_id=actor_id)
        fd = _directory_fd(directory)
        scanned = skipped = 0
        version = expected_version
        try:
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise _invalid("Operator folder must be owner-private (0700).")
            with os.scandir(fd) as entries:
                names = []
                for entry in entries:
                    names.append(entry.name)
                    if len(names) > MAX_SCAN_ENTRIES:
                        raise _invalid("Watch folder exceeds scan entry limit.")
            for name in sorted(names):
                if not _valid_name(name):
                    skipped += 1
                    continue
                try:
                    named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
                        skipped += 1
                        continue
                    child = os.open(
                        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd
                    )
                except OSError:
                    skipped += 1
                    continue
                try:
                    before = os.fstat(child)
                    if (
                        (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)
                        or not stat.S_ISREG(before.st_mode)
                        or before.st_nlink != 1
                        or before.st_uid != os.getuid()
                        or not 1 <= before.st_size <= MAX_FILE
                    ):
                        skipped += 1
                        continue
                    data = bytearray()
                    while len(data) <= MAX_FILE:
                        chunk = os.read(child, min(65536, MAX_FILE + 1 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                    after = os.fstat(child)
                    if len(data) != before.st_size or (
                        before.st_dev,
                        before.st_ino,
                        before.st_size,
                        before.st_mtime_ns,
                        before.st_ctime_ns,
                        before.st_nlink,
                    ) != (
                        after.st_dev,
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                        after.st_ctime_ns,
                        after.st_nlink,
                    ):
                        skipped += 1
                        continue
                finally:
                    os.close(child)
                result = self.ingest_upload(
                    tenant_id,
                    actor_id,
                    portal_id,
                    filename=name,
                    payload_bytes=bytes(data),
                    expected_version=version,
                )
                version = result["version"]
                scanned += not result["replayed"]
        finally:
            os.close(fd)
        return dict(
            self.get_portal(tenant_id, portal_id, actor_id=actor_id),
            watch_folder_new_files=scanned,
            watch_folder_skipped=skipped,
        )

    def delete_portal(self, tenant_id, actor_id, portal_id, *, expected_version):
        with self._db.transaction():
            current = self._row(tenant_id, actor_id, portal_id)
            if (
                type(expected_version) is not int
                or current["version"] != expected_version
            ):
                raise OptimisticLockError(
                    "Version conflict.", current_version=current["version"]
                )
            self._db.conn.execute(
                "DELETE FROM svd_b3_portal_uploads WHERE portal_id=?", (portal_id,)
            )
            self._db.conn.execute(
                "UPDATE svd_b3_portals SET deleted=1,bytes_used=0,version=version+1,updated_at=? WHERE portal_id=?",
                (utc_now_iso(), portal_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=portal_id,
                data={"action": "private_portal_retired"},
            )
            return {"deleted": True, "portal_id": portal_id}
