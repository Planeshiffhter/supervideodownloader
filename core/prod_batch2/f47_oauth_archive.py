"""F47: private local creator metadata review; external OAuth remains unconfigured."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import unicodedata

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F47"
EVENT_TYPE = "com.aether.r13.creator_oauth_archive_importer.v1"
VALID_PLATFORMS = frozenset({"youtube", "vimeo"})
REQUIRED_SCOPES = {"youtube": "youtube.readonly", "vimeo": "private"}


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise DomainValidationError("Invalid identifier.")
    return value


def bounded_int(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise DomainValidationError("Invalid bounded integer.")
    return value


def title_text(title):
    if (
        not isinstance(title, str)
        or not 1 <= len(title) <= 256
        or not title.strip()
        or any(unicodedata.category(c).startswith("C") for c in title)
    ):
        raise DomainValidationError("Expected bounded plain metadata title.")
    return title


def auto_tag_archive_metadata(title: str, *, platform: str) -> list[str]:
    if not isinstance(platform, str) or platform not in VALID_PLATFORMS:
        raise DomainValidationError("Unsupported platform.")
    lowered = title_text(title).lower()
    tags = [f"platform:{platform}", "local_metadata"]
    for word, tag in {
        "4k": "res:4k",
        "hdr": "color:hdr",
        "podcast": "format:podcast",
        "tutorial": "category:tutorial",
        "live": "format:livestream",
        "master": "quality:master",
    }.items():
        if re.search(r"\b" + word + r"\b", lowered):
            tags.append(tag)
    return sorted(tags)


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """RFC 7636 helper; not a provider exchange."""
    if not isinstance(code_verifier, str) or not re.fullmatch(
        r"[A-Za-z0-9._~-]{43,128}", code_verifier
    ):
        raise DomainValidationError("Invalid PKCE verifier.")
    return (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )


class CreatorOAuthArchiveService:
    def __init__(self, db: Batch2SqliteDatabase, *, limiter=None):
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def guard(self, tenant, actor):
        identifier(tenant)
        identifier(actor)
        self._limiter.consume(tenant)

    def row(self, tenant, actor, archive):
        row = self._db.conn.execute(
            """SELECT a.*,o.actor_id,o.local_limit,o.local_permission,
                (SELECT COUNT(*) FROM svd_b2_f47_local_items i WHERE i.archive_id=a.archive_id) AS local_count
                FROM svd_b2_oauth_archives a JOIN svd_b2_f47_local_owners o
                ON a.archive_id=o.archive_id AND a.tenant_id=o.tenant_id
                WHERE a.tenant_id=? AND o.actor_id=? AND a.archive_id=? AND a.deleted=0""",
            (identifier(tenant), identifier(actor), identifier(archive)),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Local archive not found.")
        return row

    def document(self, row):
        return {
            "archive_id": row["archive_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "platform": row["platform"],
            "channel_id": row["channel_id"],
            "requested_scope": row["consent_scope"],
            "consent_granted": False,
            "provider_verified": False,
            "local_permission": bool(row["local_permission"]),
            "local_items": row["local_count"],
            "local_limit": row["local_limit"],
            "items_synced": 0,
            "quota_remaining": None,
            "auto_tags": json.loads(row["auto_tags_json"]),
            "status": row["status"],
            "version": row["version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_archive(self, tenant_id, archive_id, *, actor_id):
        return self.document(self.row(tenant_id, actor_id, archive_id))

    def list_archives(self, tenant_id, *, actor_id):
        ids = self._db.conn.execute(
            """SELECT o.archive_id FROM svd_b2_f47_local_owners o JOIN svd_b2_oauth_archives a ON o.archive_id=a.archive_id
                                    WHERE o.tenant_id=? AND o.actor_id=? AND a.deleted=0 ORDER BY a.created_at DESC LIMIT 100""",
            (identifier(tenant_id), identifier(actor_id)),
        ).fetchall()
        return [
            self.get_archive(tenant_id, r["archive_id"], actor_id=actor_id) for r in ids
        ]

    def key(self, actor, key, operation):
        return (
            None
            if key is None
            else sha256_hex(f"f47-v2\0{operation}\0{actor}\0{identifier(key)}")
        )

    def create_archive(
        self,
        tenant_id,
        actor_id,
        *,
        platform,
        channel_id,
        consent_scope,
        consent_granted,
        initial_title="creator archive",
        quota_remaining=10000,
        idempotency_key=None,
    ):
        self.guard(tenant_id, actor_id)
        if (
            not isinstance(platform, str)
            or platform not in VALID_PLATFORMS
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier(channel_id))
        ):
            raise DomainValidationError("Invalid platform/channel.")
        scope = REQUIRED_SCOPES[platform]
        allowed = {scope}
        if platform == "youtube":
            allowed.add("https://www.googleapis.com/auth/youtube.readonly")
        if (
            not isinstance(consent_scope, str)
            or consent_scope not in allowed
            or consent_granted is not True
        ):
            raise DomainValidationError(
                "Explicit local permission and exact read-only scope required."
            )
        limit = bounded_int(quota_remaining, 1, 10000)
        tags = auto_tag_archive_metadata(initial_title, platform=platform)
        payload = {
            "platform": platform,
            "channel": channel_id,
            "scope": scope,
            "local_permission": True,
            "initial_title": initial_title,
            "local_limit": limit,
            "actor": actor_id,
        }
        key = self.key(actor_id, idempotency_key, "create")
        with self._db.transaction() as conn:
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
            )
            if hit is not None:
                try:
                    current = self.row(tenant_id, actor_id, hit.body["archive_id"])
                except ResourceNotFoundError:
                    raise DomainValidationError(
                        "Archive retired.", code="STALE_RECEIPT"
                    ) from None
                if not current["local_permission"]:
                    raise DomainValidationError(
                        "Local permission revoked.", code="CONSENT_REVOKED"
                    )
                return hit.status, hit.body
            archive = "arc_" + secrets.token_hex(16)
            now = utc_now_iso()
            conn.execute(
                """INSERT INTO svd_b2_oauth_archives (archive_id,tenant_id,platform,channel_id,consent_scope,
                consent_granted,sync_cursor,items_synced,auto_tags_json,quota_remaining,status,version,deleted,created_at,updated_at)
                VALUES (?,?,?,?,?,0,'initial',0,?,0,'local_review',1,0,?,?)""",
                (
                    archive,
                    tenant_id,
                    platform,
                    channel_id,
                    scope,
                    json.dumps(tags),
                    now,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO svd_b2_f47_local_owners VALUES (?,?,?,?,1)",
                (archive, tenant_id, actor_id, limit),
            )
            doc = self.get_archive(tenant_id, archive, actor_id=actor_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=archive,
                data={"action": "local_review_created", "actor_id": actor_id},
            )
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
                response_status=201,
                response_body=doc,
            )
            return 201, doc

    def import_local_metadata(
        self,
        tenant_id,
        actor_id,
        archive_id,
        *,
        items,
        expected_version,
        idempotency_key,
    ):
        self.guard(tenant_id, actor_id)
        bounded_int(expected_version, 1, 2**63 - 1)
        key = self.key(actor_id, idempotency_key, "import")
        if key is None or not isinstance(items, list) or not 1 <= len(items) <= 100:
            raise DomainValidationError("A bounded batch and replay key are required.")
        normalized = {}
        for item in items:
            if not isinstance(item, dict) or set(item) != {"item_id", "title"}:
                raise DomainValidationError("Expected item ID and title only.")
            item_id = identifier(item["item_id"])
            title = title_text(item["title"])
            if item_id in normalized:
                raise DomainValidationError("Duplicate item ID in batch.")
            normalized[item_id] = title
        payload = {
            "archive_id": archive_id,
            "expected_version": expected_version,
            "items": normalized,
        }
        with self._db.transaction() as conn:
            current = self.row(tenant_id, actor_id, archive_id)
            if not current["local_permission"]:
                raise DomainValidationError(
                    "Local permission revoked.", code="CONSENT_REVOKED"
                )
            hit = self._db.check_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
            )
            if hit is not None:
                return hit.body
            if current["version"] != expected_version:
                raise OptimisticLockError(
                    "Archive changed.", current_version=current["version"]
                )
            added = []
            for item_id, title in normalized.items():
                existing = conn.execute(
                    "SELECT title FROM svd_b2_f47_local_items WHERE archive_id=? AND item_id=?",
                    (archive_id, item_id),
                ).fetchone()
                if existing is not None:
                    if existing["title"] != title:
                        raise DomainValidationError(
                            "Existing item has conflicting metadata."
                        )
                    continue
                added.append((item_id, title))
            if current["local_count"] + len(added) > current["local_limit"]:
                raise DomainValidationError("Local metadata limit reached.")
            tags = set(json.loads(current["auto_tags_json"]))
            now = utc_now_iso()
            for item_id, title in added:
                item_tags = auto_tag_archive_metadata(
                    title, platform=current["platform"]
                )
                tags.update(item_tags)
                conn.execute(
                    "INSERT INTO svd_b2_f47_local_items VALUES (?,?,?,?,?)",
                    (archive_id, item_id, title, json.dumps(item_tags), now),
                )
            if added:
                conn.execute(
                    "UPDATE svd_b2_oauth_archives SET auto_tags_json=?,version=version+1,updated_at=? WHERE archive_id=? AND tenant_id=?",
                    (json.dumps(sorted(tags)), now, archive_id, tenant_id),
                )
                self._db.emit_cloudevent(
                    tenant_id=tenant_id,
                    event_type=EVENT_TYPE,
                    subject=archive_id,
                    data={
                        "action": "local_metadata_imported",
                        "actor_id": actor_id,
                        "count": len(added),
                    },
                )
            result = self.get_archive(tenant_id, archive_id, actor_id=actor_id) | {
                "added_items": len(added)
            }
            self._db.save_idempotency(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                idempotency_key=key,
                request_payload=payload,
                response_status=200,
                response_body=result,
            )
            return result

    def list_local_items(self, tenant_id, actor_id, archive_id, *, after=""):
        if after != "":
            identifier(after)
        with self._db.transaction():
            row = self.row(tenant_id, actor_id, archive_id)
            if not row["local_permission"]:
                raise DomainValidationError(
                    "Local permission revoked.", code="CONSENT_REVOKED"
                )
            return [
                {
                    "item_id": r["item_id"],
                    "title": r["title"],
                    "tags": json.loads(r["tags_json"]),
                }
                for r in self._db.conn.execute(
                    "SELECT item_id,title,tags_json FROM svd_b2_f47_local_items WHERE archive_id=? AND item_id>? ORDER BY item_id LIMIT 100",
                    (archive_id, after),
                )
            ]

    def revoke_consent(self, tenant_id, actor_id, archive_id, *, expected_version):
        self.guard(tenant_id, actor_id)
        bounded_int(expected_version, 1, 2**63 - 1)
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, archive_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Archive changed.", current_version=row["version"]
                )
            if not row["local_permission"]:
                raise DomainValidationError("Local permission already revoked.")
            now = utc_now_iso()
            conn.execute(
                "UPDATE svd_b2_f47_local_owners SET local_permission=0 WHERE archive_id=?",
                (archive_id,),
            )
            conn.execute(
                "UPDATE svd_b2_oauth_archives SET status='consent_revoked',consent_granted=0,version=version+1,updated_at=? WHERE archive_id=?",
                (now, archive_id),
            )
            conn.execute(
                "UPDATE svd_b2_oauth_tokens SET revoked=1,encrypted_access_token=NULL,encrypted_refresh_token=NULL,updated_at=? WHERE archive_id=? AND tenant_id=?",
                (now, archive_id, tenant_id),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=archive_id,
                data={"action": "local_permission_revoked", "actor_id": actor_id},
            )
            return self.get_archive(tenant_id, archive_id, actor_id=actor_id)

    def delete_archive(self, tenant_id, actor_id, archive_id, *, expected_version):
        self.guard(tenant_id, actor_id)
        bounded_int(expected_version, 1, 2**63 - 1)
        with self._db.transaction() as conn:
            row = self.row(tenant_id, actor_id, archive_id)
            if row["version"] != expected_version:
                raise OptimisticLockError(
                    "Archive changed.", current_version=row["version"]
                )
            conn.execute(
                "DELETE FROM svd_b2_f47_local_items WHERE archive_id=?", (archive_id,)
            )
            conn.execute(
                "DELETE FROM svd_b2_oauth_tokens WHERE archive_id=? AND tenant_id=?",
                (archive_id, tenant_id),
            )
            conn.execute(
                "UPDATE svd_b2_f47_local_owners SET local_permission=0 WHERE archive_id=?",
                (archive_id,),
            )
            conn.execute(
                "UPDATE svd_b2_oauth_archives SET deleted=1,channel_id='retired',auto_tags_json='[]',version=version+1,updated_at=? WHERE archive_id=?",
                (utc_now_iso(), archive_id),
            )
            conn.execute(
                """UPDATE svd_b2_idempotency_keys SET response_json=?
                            WHERE tenant_id=? AND feature_id=? AND json_extract(response_json,'$.archive_id')=?""",
                (
                    json.dumps({"archive_id": archive_id}),
                    tenant_id,
                    FEATURE_ID,
                    archive_id,
                ),
            )
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=archive_id,
                data={"action": "local_archive_retired", "actor_id": actor_id},
            )
            return {
                "archive_id": archive_id,
                "deleted": True,
                "version": expected_version + 1,
            }

    def unavailable(self, tenant, actor, archive):
        self.row(tenant, actor, archive)
        raise DomainValidationError(
            "Provider OAuth integration is not configured.", code="PROVIDER_UNAVAILABLE"
        )

    def start_oauth_authorization(self, tenant_id, actor_id, archive_id, **kwargs):
        self.unavailable(tenant_id, actor_id, archive_id)

    def complete_oauth_exchange(self, tenant_id, actor_id, archive_id, **kwargs):
        self.unavailable(tenant_id, actor_id, archive_id)

    def get_decrypted_access_token(self, tenant_id, archive_id, *, actor_id):
        self.unavailable(tenant_id, actor_id, archive_id)

    async def fetch_platform_page_http(self, tenant_id, actor_id, archive_id, **kwargs):
        self.unavailable(tenant_id, actor_id, archive_id)

    def sync_incremental(self, tenant_id, actor_id, archive_id, **kwargs):
        self.unavailable(tenant_id, actor_id, archive_id)
