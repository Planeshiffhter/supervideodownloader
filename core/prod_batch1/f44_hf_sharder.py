"""Feature R13-F44: HuggingFace & Safetensors Sharder (4-layer production service)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from core.prod_batch1.repositories import (
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    utc_now_iso,
)

__all__ = [
    "ALLOWED_SHARD_EXTENSIONS",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "MIRROR_ALLOWLIST",
    "HuggingFaceSharderService",
    "RateLimitExceededError",
]

FEATURE_ID = "R13-F44"
CLOUDEVENT_TYPE = "com.aether.r13.huggingface_safetensors_sharder.v1"
MIRROR_ALLOWLIST: tuple[str, ...] = (
    "https://huggingface.co",
    "https://hf-mirror.com",
    "https://cdn-lfs.hf.co",
)
ALLOWED_SHARD_EXTENSIONS: tuple[str, ...] = (".safetensors", ".bin", ".gguf")

_REPO_ID_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
)
_REVISION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FILENAME_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")


def _validate_identifier(value: str, *, field_name: str, code: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(f"{field_name} must be a string.", code=code)
    cleaned = value.strip()
    if not cleaned or not _IDENTIFIER_RE.fullmatch(cleaned):
        raise DomainValidationError(
            f"{field_name} must be a valid non-empty identifier.",
            code=code,
        )
    return cleaned


def _validate_repo_id(repo_id: str) -> str:
    if not isinstance(repo_id, str):
        raise DomainValidationError("repo_id must be a string.", code="INVALID_REPO_ID")
    cleaned = repo_id.strip()
    if ".." in cleaned or not _REPO_ID_RE.fullmatch(cleaned):
        raise DomainValidationError(
            "repo_id must follow 'org/model' format without path traversal.",
            code="INVALID_REPO_ID",
        )
    return cleaned


def _validate_revision(revision: str) -> str:
    if not isinstance(revision, str):
        raise DomainValidationError(
            "revision must be a string.", code="INVALID_REVISION"
        )
    cleaned = revision.strip()
    if (
        not cleaned
        or ".." in cleaned
        or cleaned.endswith("/")
        or "//" in cleaned
        or not _REVISION_RE.fullmatch(cleaned)
    ):
        raise DomainValidationError(
            "revision must be a valid git ref or commit hash.",
            code="INVALID_REVISION",
        )
    return cleaned


def _validate_shard_filename(shard_filename: str) -> str:
    if not isinstance(shard_filename, str):
        raise DomainValidationError(
            "shard_filename must be a string.",
            code="INVALID_SHARD_FILENAME",
        )
    cleaned = shard_filename.strip()
    if not cleaned:
        raise DomainValidationError(
            "shard_filename must not be empty.",
            code="INVALID_SHARD_FILENAME",
        )
    if (
        "\x00" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
    ):
        raise DomainValidationError(
            "shard_filename contains forbidden path traversal characters.",
            code="PATH_TRAVERSAL_BLOCKED",
        )
    segments = cleaned.split("/")
    for segment in segments:
        if segment in {"", ".", ".."}:
            raise DomainValidationError(
                "shard_filename contains forbidden relative path segments.",
                code="PATH_TRAVERSAL_BLOCKED",
            )
        if not _FILENAME_SEGMENT_RE.fullmatch(segment):
            raise DomainValidationError(
                f"shard_filename segment '{segment}' contains invalid characters.",
                code="INVALID_SHARD_FILENAME",
            )
    if not cleaned.lower().endswith(ALLOWED_SHARD_EXTENSIONS):
        raise DomainValidationError(
            "shard_filename must end with .safetensors, .bin, or .gguf.",
            code="INVALID_SHARD_FILENAME",
        )
    return cleaned


def _validate_sha256_hex(expected_sha256: str) -> str:
    if not isinstance(expected_sha256, str):
        raise DomainValidationError(
            "expected_sha256 must be a 64-character hex string.",
            code="INVALID_SHA256",
        )
    cleaned = expected_sha256.strip().lower()
    if not _SHA256_HEX_RE.fullmatch(cleaned):
        raise DomainValidationError(
            "expected_sha256 must be a strict 64-character hexadecimal SHA-256 digest.",
            code="INVALID_SHA256",
        )
    return cleaned


def _validate_expected_version(expected_version: int) -> int:
    if (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 1
    ):
        raise DomainValidationError(
            "expected_version must be a positive integer.",
            code="INVALID_VERSION",
        )
    return expected_version


def _next_mirror(current_mirror: str) -> str:
    if current_mirror in MIRROR_ALLOWLIST:
        idx = MIRROR_ALLOWLIST.index(current_mirror)
        return MIRROR_ALLOWLIST[(idx + 1) % len(MIRROR_ALLOWLIST)]
    return MIRROR_ALLOWLIST[0]


SELECT = """SELECT s.*,e.actor_id,e.byte_count,e.evidence_source,e.safetensors_structure_checked
FROM svd_b1_hf_shards s LEFT JOIN svd_b1_f44_shard_evidence e ON s.tenant_id=e.tenant_id AND s.job_id=e.job_id"""


def _row_to_dict(row):
    owned = row["actor_id"] is not None
    doc = {
        k: row[k]
        for k in (
            "job_id",
            "tenant_id",
            "repo_id",
            "revision",
            "shard_filename",
            "expected_sha256",
            "active_mirror",
            "failover_count",
            "version",
            "created_at",
            "updated_at",
        )
    }
    doc.update(
        status=row["status"] if owned else "legacy_unverified",
        verified_sha256=row["verified_sha256"]
        if owned and row["status"] == "verified_held"
        else None,
        deleted=bool(row["deleted"]),
        byte_count=row["byte_count"] if owned else None,
        evidence_source=row["evidence_source"] if owned else None,
        safetensors_structure_checked=bool(row["safetensors_structure_checked"])
        if owned
        else False,
        mirror_advisory=True,
        network_transfer_verified=False,
        release_authorized=False,
    )
    return doc


class HuggingFaceSharderService:
    """Private local shard integrity review. No fetch, model load, or release."""

    def __init__(self, db, limiter=None, breaker=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    @staticmethod
    def _find(conn, tenant, ident, actor=None):
        row = conn.execute(
            SELECT + " WHERE s.tenant_id=? AND s.job_id=? AND s.deleted=0",
            (tenant, ident),
        ).fetchone()
        if row is None or (actor is not None and row["actor_id"] != actor):
            raise ResourceNotFoundError(
                "Shard job not found.", code="SHARD_JOB_NOT_FOUND"
            )
        return row

    @staticmethod
    def _version(row, expected):
        _validate_expected_version(expected)
        if row["version"] != expected:
            raise OptimisticLockError(
                "Shard version conflict.", current_version=row["version"]
            )

    def select_mirror(self, tenant_id, *, current_mirror=None, upstream_status=None):
        """Select a metadata-only candidate, never automatically use it."""
        tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        degraded = self._breaker.is_degraded(tenant)
        if current_mirror is None:
            return (
                MIRROR_ALLOWLIST[1]
                if degraded or upstream_status == 429
                else MIRROR_ALLOWLIST[0]
            )
        if current_mirror not in MIRROR_ALLOWLIST:
            raise DomainValidationError(
                "Mirror is not an approved candidate.", code="MIRROR_NOT_ALLOWED"
            )
        return (
            _next_mirror(current_mirror)
            if degraded or upstream_status == 429
            else current_mirror
        )

    def _record(self, tenant, actor, ident, action, **data):
        self._db.emit_cloudevent(
            tenant_id=tenant,
            event_type=CLOUDEVENT_TYPE,
            subject=f"hf_shard/{ident}",
            data={
                "action": action,
                "actor_id": actor,
                "release_authorized": False,
                **data,
            },
        )

    def create_shard_job(
        self,
        tenant_id,
        actor_id,
        *,
        repo_id,
        revision,
        shard_filename,
        expected_sha256,
        idempotency_key=None,
    ):
        tenant = _validate_identifier(
            tenant_id, field_name="tenant_id", code="INVALID_TENANT"
        )
        actor = _validate_identifier(
            actor_id, field_name="actor_id", code="INVALID_ACTOR"
        )
        self._limiter.consume(tenant)
        repo = _validate_repo_id(repo_id)
        rev = _validate_revision(revision)
        name = _validate_shard_filename(shard_filename)
        expected = _validate_sha256_hex(expected_sha256)
        fp = dict(
            actor_id=actor,
            repo_id=repo,
            revision=rev,
            shard_filename=name,
            expected_sha256=expected,
        )
        ident = "hf_" + secrets.token_hex(8)
        now = utc_now_iso()
        with self._db.transaction() as conn:
            replay = self._db.check_idempotency(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=fp,
            )
            if replay:
                row = self._find(conn, tenant, replay.body["job_id"], actor)
                if row["version"] != replay.body["version"]:
                    raise DomainValidationError("Original receipt is superseded.")
                return replay.status, replay.body
            mirror = self.select_mirror(tenant)
            count = int(mirror != MIRROR_ALLOWLIST[0])
            conn.execute(
                "INSERT INTO svd_b1_hf_shards (job_id,tenant_id,repo_id,revision,shard_filename,expected_sha256,verified_sha256,active_mirror,failover_count,status,version,deleted,created_at,updated_at) VALUES (?,?,?,?,?,?,NULL,?,?,'queued',1,0,?,?)",
                (ident, tenant, repo, rev, name, expected, mirror, count, now, now),
            )
            conn.execute(
                "INSERT INTO svd_b1_f44_shard_evidence (tenant_id,job_id,actor_id) VALUES (?,?,?)",
                (tenant, ident, actor),
            )
            self._db.append_usage_ledger(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                resource_id=ident,
                actor_id=actor,
                units_consumed=0,
            )
            self._record(tenant, actor, ident, "shard_job_created")
            doc = _row_to_dict(self._find(conn, tenant, ident, actor))
            self._db.save_idempotency(
                tenant_id=tenant,
                feature_id=FEATURE_ID,
                idempotency_key=idempotency_key,
                request_payload=fp,
                response_status=201,
                response_body=doc,
            )
            return 201, doc

    def list_shard_jobs(self, tenant_id, actor_id=None):
        with self._db.transaction() as conn:
            sql = SELECT + " WHERE s.tenant_id=? AND s.deleted=0"
            params = [tenant_id]
            if actor_id is not None:
                sql += " AND e.actor_id=?"
                params.append(actor_id)
            return [
                _row_to_dict(row)
                for row in conn.execute(
                    sql + " ORDER BY s.created_at DESC,s.job_id LIMIT 256", params
                )
            ]

    def get_shard_job(self, tenant_id, job_id, actor_id=None):
        with self._db.transaction() as conn:
            return _row_to_dict(self._find(conn, tenant_id, job_id, actor_id))

    def _commit_digest(
        self,
        tenant,
        actor,
        ident,
        expected_version,
        digest,
        size,
        source,
        structure_checked,
    ):
        with self._db.transaction() as conn:
            row = self._find(conn, tenant, ident, actor)
            self._version(row, expected_version)
            if row["status"] not in {"queued", "corrupted", "mirror_review"}:
                raise DomainValidationError(
                    "Shard is terminal.", code="INVALID_STATE_TRANSITION"
                )
            valid = hmac.compare_digest(row["expected_sha256"], digest)
            status = "verified_held" if valid else "corrupted"
            conn.execute(
                "UPDATE svd_b1_hf_shards SET status=?,verified_sha256=?,version=version+1,updated_at=? WHERE tenant_id=? AND job_id=?",
                (status, digest if valid else None, utc_now_iso(), tenant, ident),
            )
            conn.execute(
                "UPDATE svd_b1_f44_shard_evidence SET byte_count=?,evidence_source=?,safetensors_structure_checked=? WHERE tenant_id=? AND job_id=?",
                (size, source, int(structure_checked and valid), tenant, ident),
            )
            if valid:
                self._db.append_usage_ledger(
                    tenant_id=tenant,
                    feature_id=FEATURE_ID,
                    resource_id=ident,
                    actor_id=actor,
                    bytes_transferred=0,
                    units_consumed=0,
                )
            self._record(
                tenant,
                actor,
                ident,
                "shard_verified" if valid else "shard_corrupted",
                local_byte_count=size,
                status=status,
            )
            doc = _row_to_dict(self._find(conn, tenant, ident, actor))
        if not valid:
            raise DomainValidationError(
                "Weight SHA-256 mismatch.", code="WEIGHT_HASH_MISMATCH"
            )
        return doc

    def verify_and_complete_shard(
        self, tenant_id, actor_id, job_id, *, payload_bytes, expected_version
    ):
        if (
            not isinstance(payload_bytes, bytes)
            or not 0 < len(payload_bytes) <= 64 * 1024 * 1024
        ):
            raise DomainValidationError(
                "Invalid bounded local payload.", code="INVALID_PAYLOAD"
            )
        self._limiter.consume(tenant_id)
        return self._commit_digest(
            tenant_id,
            actor_id,
            job_id,
            expected_version,
            hashlib.sha256(payload_bytes).hexdigest(),
            len(payload_bytes),
            "inline_local",
            False,
        )

    def verify_local_file(self, tenant_id, actor_id, job_id, *, path, expected_version):
        from core.prod_batch1.f44_local_file import inspect_local_shard

        self._limiter.consume(tenant_id)
        before = self.get_shard_job(tenant_id, job_id, actor_id)
        self._version(before, expected_version)
        if before["status"] not in {"queued", "corrupted", "mirror_review"}:
            raise DomainValidationError("Shard is terminal.")
        digest, size, structure = inspect_local_shard(
            path, safetensors=before["shard_filename"].lower().endswith(".safetensors")
        )
        return self._commit_digest(
            tenant_id,
            actor_id,
            job_id,
            expected_version,
            digest,
            size,
            "selected_local_file",
            structure,
        )

    def trigger_mirror_failover(
        self, tenant_id, actor_id, job_id, *, reason, expected_version
    ):
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 256:
            raise DomainValidationError(
                "Invalid review reason.", code="INVALID_FAILOVER_REASON"
            )
        self._limiter.consume(tenant_id)
        with self._db.transaction() as conn:
            row = self._find(conn, tenant_id, job_id, actor_id)
            self._version(row, expected_version)
            if (
                row["status"] not in {"queued", "corrupted", "mirror_review"}
                or row["failover_count"] >= 8
            ):
                raise DomainValidationError(
                    "Mirror review unavailable.", code="INVALID_STATE_TRANSITION"
                )
            mirror = _next_mirror(row["active_mirror"])
            conn.execute(
                "UPDATE svd_b1_hf_shards SET active_mirror=?,failover_count=failover_count+1,status='mirror_review',version=version+1,updated_at=? WHERE tenant_id=? AND job_id=?",
                (mirror, utc_now_iso(), tenant_id, job_id),
            )
            self._record(tenant_id, actor_id, job_id, "mirror_candidate_reviewed")
            doc = _row_to_dict(self._find(conn, tenant_id, job_id, actor_id))
        self._breaker.record_failure(tenant_id)
        return doc

    def delete_shard_job(self, tenant_id, actor_id, job_id, *, expected_version):
        self._limiter.consume(tenant_id)
        with self._db.transaction() as conn:
            row = self._find(conn, tenant_id, job_id, actor_id)
            self._version(row, expected_version)
            now = utc_now_iso()
            conn.execute(
                "UPDATE svd_b1_hf_shards SET deleted=1,status='deleted',version=version+1,updated_at=? WHERE tenant_id=? AND job_id=?",
                (now, tenant_id, job_id),
            )
            self._record(tenant_id, actor_id, job_id, "shard_job_deleted")
            return {
                "job_id": job_id,
                "tenant_id": tenant_id,
                "status": "deleted",
                "deleted": True,
                "version": expected_version + 1,
                "updated_at": now,
            }
