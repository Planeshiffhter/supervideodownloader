"""R13-F39: local draft build metadata and independent bounded artifact digest review."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import stat
from pathlib import Path
from urllib.parse import urlsplit

from core.prod_batch16.repositories import (
    Batch16SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
    verify_hmac_sha256,
)

FEATURE_CODE = "R13-F39"
CLOUDEVENT_TYPE = "com.aether.r13.standalone_desktop_application.v1"
TABLE = "supervideodownloader_desktop_builds_f39"
ALLOWED_TARGET_OS = frozenset({"linux", "macos", "windows"})
ALLOWED_ARCH = frozenset({"x64", "arm64"})
VERSION = re.compile(
    r"v?(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?"
)
SHA = re.compile(r"[0-9a-f]{64}")
MAX_ARTIFACT = 64 * 1024 * 1024


def metadata_url(value):
    """Inert declared release location, never opened by this feature."""
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 512
        or any(ord(c) < 33 or ord(c) > 126 for c in value)
    ):
        raise DomainValidationError("Invalid declared URL.")
    try:
        p = urlsplit(value)
        if (
            p.scheme != "https"
            or not p.hostname
            or p.username is not None
            or p.password is not None
            or p.port not in {None, 443}
            or "?" in value
            or "#" in value
            or not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", p.hostname)
            or not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)*/?", p.path)
            or any(part in {".", ".."} for part in p.path.split("/"))
        ):
            raise ValueError()
        return validate_public_https_url(
            "https://" + p.hostname.lower() + p.path, field_name="auto_update_url"
        )
    except ValueError as exc:
        raise DomainValidationError("Invalid declared HTTPS location.") from exc


def normalized(target_os, arch, version_tag, binary_sha256, auto_update_url):
    if (
        not isinstance(target_os, str)
        or target_os not in ALLOWED_TARGET_OS
        or not isinstance(arch, str)
        or arch not in ALLOWED_ARCH
    ):
        raise DomainValidationError("Unsupported target.")
    if (
        not isinstance(version_tag, str)
        or len(version_tag) > 64
        or not VERSION.fullmatch(version_tag)
    ):
        raise DomainValidationError("Invalid build version.")
    if not isinstance(binary_sha256, str) or not SHA.fullmatch(binary_sha256):
        raise DomainValidationError("Invalid SHA-256 digest.")
    return dict(
        target_os=target_os,
        arch=arch,
        version_tag=version_tag,
        binary_sha256=binary_sha256,
        auto_update_url=metadata_url(auto_update_url),
    )


def signing_message(row):
    return canonical_json(
        {
            "kind": "local_build_metadata_v1",
            **{
                key: row[key]
                for key in (
                    "build_id",
                    "tenant_id",
                    "actor_id",
                    "target_os",
                    "arch",
                    "version_tag",
                    "binary_sha256",
                    "auto_update_url",
                )
            },
        }
    )


def file_digest(path):
    """Hash only an explicitly selected ordinary local file; never execute it."""
    path = Path(path)
    fd = None
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_ARTIFACT:
            raise DomainValidationError("Select a regular file of at most 64 MiB.")
        fd = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0),
        )
        opened = os.fstat(fd)

        def identity(s):
            return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

        if not stat.S_ISREG(opened.st_mode) or identity(opened) != identity(before):
            raise DomainValidationError("Selected file changed.")
        digest = hashlib.sha256()
        remaining = opened.st_size
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                raise DomainValidationError("Selected file truncated.")
            digest.update(block)
            remaining -= len(block)
        if (
            os.read(fd, 1)
            or identity(os.fstat(fd)) != identity(opened)
            or identity(path.lstat()) != identity(opened)
        ):
            raise DomainValidationError("Selected file changed.")
        return digest.hexdigest(), opened.st_size
    except OSError as exc:
        raise DomainValidationError("Cannot read selected local file.") from exc
    finally:
        if fd is not None:
            os.close(fd)


class StandaloneDesktopAppService:
    """Local catalog review only; no signing, distribution, execution or updater."""

    def __init__(self, db: Batch16SqliteDatabase):
        self.db = db

    @staticmethod
    def _find(conn, tenant, ident, actor=None):
        row = conn.execute(
            f"SELECT * FROM {TABLE} WHERE tenant_id=? AND build_id=?", (tenant, ident)
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError("Build not found.")
        return row

    def _valid(self, row):
        if row["status"] != "draft":
            return False
        try:
            fields = normalized(
                *[
                    row[k]
                    for k in (
                        "target_os",
                        "arch",
                        "version_tag",
                        "binary_sha256",
                        "auto_update_url",
                    )
                ]
            )
            return all(row[k] == v for k, v in fields.items()) and verify_hmac_sha256(
                self.db.signing_secret, signing_message(row), row["signature_hmac"]
            )
        except (DomainValidationError, TypeError, ValueError):
            return False

    def _doc(self, row):
        result = {
            k: row[k]
            for k in (
                "build_id",
                "tenant_id",
                "actor_id",
                "target_os",
                "arch",
                "version_tag",
                "binary_sha256",
                "version",
                "created_at",
                "updated_at",
            )
        }
        valid = self._valid(row)
        result.update(
            status="draft" if valid else "legacy_unverified",
            auto_update_url=row["auto_update_url"] if valid else None,
            metadata_integrity=valid,
            installer_signature_verified=False,
            artifact_digest_verified=False,
            update_authorized=False,
        )
        return result

    def list_builds(self, tenant_id):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM {TABLE} WHERE tenant_id=? ORDER BY created_at DESC,build_id LIMIT 256",
                (tenant_id,),
            ).fetchall()
        return [self._doc(r) for r in rows]

    def get_build(self, tenant_id, build_id, actor_id=None):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return self._doc(self._find(conn, tenant_id, build_id, actor_id))

    def _record(self, conn, tenant, actor, ident, operation):
        self.db.append_usage_ledger(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=ident,
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant,
            actor_id=actor,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=ident,
            data={"action": operation, "update_authorized": False},
            connection=conn,
        )

    def register_build(
        self,
        *,
        tenant_id,
        actor_id,
        target_os,
        arch,
        version_tag,
        binary_sha256,
        auto_update_url,
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        fields = normalized(
            target_os, arch, version_tag, binary_sha256, auto_update_url
        )
        fp = dict(actor_id=actor_id, **fields)
        ident = "bld_" + secrets.token_hex(12)
        values = dict(build_id=ident, tenant_id=tenant_id, **fp)
        digest = hmac_sha256_hex(self.db.signing_secret, signing_message(values))
        now = utc_now_iso()
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload={"operation": "draft", **fp},
                connection=conn,
            )
            if cached:
                row = self._find(conn, tenant_id, cached[1]["build_id"], actor_id)
                if not self._valid(row):
                    raise DomainValidationError("Build metadata no longer verified.")
                return cached
            try:
                conn.execute(
                    f"INSERT INTO {TABLE} (build_id,tenant_id,actor_id,target_os,arch,version_tag,binary_sha256,signature_hmac,auto_update_url,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,'draft',1,?,?)",
                    (
                        ident,
                        tenant_id,
                        actor_id,
                        target_os,
                        arch,
                        version_tag,
                        binary_sha256,
                        digest,
                        fields["auto_update_url"],
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError("Build version already exists.") from exc
            self._record(conn, tenant_id, actor_id, ident, "build.draft_created")
            doc = self._doc(self._find(conn, tenant_id, ident, actor_id))
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload={"operation": "draft", **fp},
                status_code=201,
                response_payload=doc,
                connection=conn,
            )
            return 201, doc

    def verify_build(self, tenant_id, build_id, actor_id=None):
        return self.get_build(tenant_id, build_id, actor_id) | {"verified": False}

    def verify_local_artifact(self, *, tenant_id, actor_id, build_id, path):
        before = self.get_build(tenant_id, build_id, actor_id)
        if not before["metadata_integrity"]:
            raise DomainValidationError("Build metadata is unverified.")
        digest, size = file_digest(path)
        after = self.get_build(tenant_id, build_id, actor_id)
        if after != before:
            raise DomainValidationError("Build changed during local review.")
        return {
            "build_id": build_id,
            "byte_count": size,
            "digest_sha256": digest,
            "artifact_digest_verified": digest == before["binary_sha256"],
            "installer_signature_verified": False,
            "update_authorized": False,
        }

    def delete_build(self, *, tenant_id, actor_id, build_id, expected_version):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            row = self._find(conn, tenant_id, build_id, actor_id)
            if type(expected_version) is not int or row["version"] != expected_version:
                raise OptimisticLockError(
                    "Version mismatch.", current_version=row["version"]
                )
            conn.execute(
                f"DELETE FROM {TABLE} WHERE tenant_id=? AND build_id=?",
                (tenant_id, build_id),
            )
            self._record(conn, tenant_id, actor_id, build_id, "build.deleted")
        return {
            "build_id": build_id,
            "tenant_id": tenant_id,
            "deleted": True,
            "deleted_version": expected_version,
        }
