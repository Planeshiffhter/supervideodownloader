"""R13-F47: Creator OAuth Archive Importer — Live SQLite service with OAuth2 PKCE, encrypted token vault, consent revocation, and quota-safe incremental sync."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any
from urllib.parse import urlencode

import aiohttp

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    TenantTokenBucketLimiter,
    decrypt_secret_at_rest,
    encrypt_secret_at_rest,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F47"
EVENT_TYPE = "com.aether.r13.creator_oauth_archive_importer.v1"
VALID_PLATFORMS = frozenset({"youtube", "vimeo"})
REQUIRED_SCOPES = {
    "youtube": "youtube.readonly",
    "vimeo": "private",
}
OAUTH_AUTH_ENDPOINTS = {
    "youtube": "https://accounts.google.com/o/oauth2/v2/auth",
    "vimeo": "https://api.vimeo.com/oauth/authorize",
}


def auto_tag_archive_metadata(title: str, *, platform: str) -> list[str]:
    """R38 deterministic metadata auto-tagger for creator-owned archive entries."""
    lowered = title.lower()
    tags = [f"platform:{platform}", "creator_owned"]
    keyword_map = {
        "4k": "res:4k",
        "hdr": "color:hdr",
        "podcast": "format:podcast",
        "tutorial": "category:tutorial",
        "live": "format:livestream",
        "master": "quality:master",
    }
    for kw, tag in keyword_map.items():
        if kw in lowered:
            tags.append(tag)
    return sorted(set(tags))


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 PKCE code_challenge from code_verifier."""
    if len(code_verifier) < 43:
        raise DomainValidationError(
            "PKCE code_verifier must be at least 43 characters."
        )
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class CreatorOAuthArchiveService:
    """Live SQLite-backed R13-F47 creator-authorized YouTube/Vimeo archive importer."""

    def __init__(
        self,
        db: Batch2SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "archive_id": str(row["archive_id"]),
            "tenant_id": str(row["tenant_id"]),
            "platform": str(row["platform"]),
            "channel_id": str(row["channel_id"]),
            "consent_scope": str(row["consent_scope"]),
            "consent_granted": bool(row["consent_granted"]),
            "sync_cursor": str(row["sync_cursor"]),
            "items_synced": int(row["items_synced"]),
            "auto_tags": json.loads(row["auto_tags_json"]),
            "quota_remaining": int(row["quota_remaining"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_archive(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        platform: str,
        channel_id: str,
        consent_scope: str,
        consent_granted: bool,
        initial_title: str = "creator archive",
        quota_remaining: int = 10000,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._limiter.consume(tenant_id)
        clean_platform = platform.strip().lower()
        if clean_platform not in VALID_PLATFORMS:
            raise DomainValidationError("platform must be 'youtube' or 'vimeo'.")
        clean_channel = channel_id.strip()
        if not clean_channel or ".." in clean_channel:
            raise DomainValidationError(
                "channel_id must be a valid non-empty identifier."
            )
        if not consent_granted:
            raise DomainValidationError(
                "Explicit creator OAuth consent is mandatory before importing archives.",
                code="CONSENT_REQUIRED",
            )
        clean_scope = consent_scope.strip()
        required_scope = REQUIRED_SCOPES[clean_platform]
        if required_scope not in clean_scope:
            raise DomainValidationError(
                f"OAuth consent_scope for '{clean_platform}' must include '{required_scope}'.",
                code="INVALID_OAUTH_SCOPE",
            )
        if quota_remaining < 0:
            raise DomainValidationError("quota_remaining must be >= 0.")

        req_payload = {
            "platform": clean_platform,
            "channel_id": clean_channel,
            "consent_scope": clean_scope,
            "consent_granted": consent_granted,
            "initial_title": initial_title.strip(),
            "quota_remaining": quota_remaining,
        }
        hit = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        tags = auto_tag_archive_metadata(initial_title, platform=clean_platform)
        archive_id = f"arc_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b2_oauth_archives (
                archive_id, tenant_id, platform, channel_id, consent_scope,
                consent_granted, sync_cursor, items_synced, auto_tags_json,
                quota_remaining, status, version, deleted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 1, 'initial', 0, ?, ?, 'ready', 1, 0, ?, ?)
            """,
            (
                archive_id,
                tenant_id,
                clean_platform,
                clean_channel,
                clean_scope,
                json.dumps(tags),
                quota_remaining,
                now,
                now,
            ),
        )
        self._db.conn.commit()
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=archive_id,
            actor_id=actor_id,
            units_consumed=1,
        )
        record = self.get_archive(tenant_id, archive_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={
                "action": "created",
                "platform": clean_platform,
                "channel_id": clean_channel,
            },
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

    def start_oauth_authorization(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        client_id: str,
        redirect_uri: str,
    ) -> dict[str, Any]:
        """Generate RFC 7636 PKCE S256 challenge and HMAC-signed anti-CSRF OAuth state URL."""
        self._limiter.consume(tenant_id)
        archive = self.get_archive(tenant_id, archive_id)
        clean_client_id = client_id.strip()
        if not clean_client_id:
            raise DomainValidationError("client_id must be a non-empty string.")
        safe_redirect = validate_public_https_url(redirect_uri)

        code_verifier = secrets.token_urlsafe(48)
        pkce_challenge = compute_pkce_s256_challenge(code_verifier)
        nonce = secrets.token_hex(12)
        state_payload = f"{tenant_id}:{archive_id}:{nonce}"
        state_sig = hmac_sha256_hex(self._db.signing_secret, state_payload)
        signed_state = f"{nonce}.{state_sig}"

        token_id = f"tok_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self._db.conn.execute(
            """
            INSERT INTO svd_b2_oauth_tokens (
                token_id, archive_id, tenant_id, state_hmac, pkce_challenge,
                encrypted_access_token, encrypted_refresh_token, revoked, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 0, ?, ?)
            """,
            (token_id, archive_id, tenant_id, signed_state, pkce_challenge, now, now),
        )
        self._db.conn.commit()
        params = urlencode(
            {
                "client_id": clean_client_id,
                "redirect_uri": safe_redirect,
                "response_type": "code",
                "scope": archive["consent_scope"],
                "state": signed_state,
                "code_challenge": pkce_challenge,
                "code_challenge_method": "S256",
            }
        )
        auth_url = f"{OAUTH_AUTH_ENDPOINTS[archive['platform']]}?{params}"
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={
                "action": "oauth_pkce_started",
                "actor_id": actor_id,
                "token_id": token_id,
            },
        )
        return {
            "token_id": token_id,
            "archive_id": archive_id,
            "authorization_url": auth_url,
            "state": signed_state,
            "code_verifier": code_verifier,
            "code_challenge": pkce_challenge,
        }

    def complete_oauth_exchange(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        state: str,
        code_verifier: str,
        access_token: str,
        refresh_token: str,
    ) -> dict[str, Any]:
        """Verify HMAC OAuth state + PKCE verifier and persist encrypted tokens (never plaintext)."""
        self._limiter.consume(tenant_id)
        self.get_archive(tenant_id, archive_id)
        if not access_token.strip() or not refresh_token.strip():
            raise DomainValidationError(
                "access_token and refresh_token must be non-empty."
            )

        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b2_oauth_tokens
            WHERE tenant_id = ? AND archive_id = ? AND state_hmac = ? AND revoked = 0
            """,
            (tenant_id, archive_id, state.strip()),
        ).fetchone()
        if row is None:
            raise DomainValidationError(
                "Invalid or unknown OAuth state token.", code="INVALID_OAUTH_STATE"
            )
        computed_challenge = compute_pkce_s256_challenge(code_verifier)
        if not hmac.compare_digest(computed_challenge, str(row["pkce_challenge"])):
            raise DomainValidationError(
                "PKCE code_verifier does not match stored S256 challenge.",
                code="PKCE_MISMATCH",
            )

        aad = f"{tenant_id}|{archive_id}|{row['token_id']}"
        enc_access = encrypt_secret_at_rest(
            access_token.strip(), master_key=self._db.encryption_key, context_aad=aad
        )
        enc_refresh = encrypt_secret_at_rest(
            refresh_token.strip(), master_key=self._db.encryption_key, context_aad=aad
        )
        self._db.conn.execute(
            """
            UPDATE svd_b2_oauth_tokens
            SET encrypted_access_token = ?, encrypted_refresh_token = ?, updated_at = ?
            WHERE token_id = ? AND tenant_id = ?
            """,
            (enc_access, enc_refresh, utc_now_iso(), str(row["token_id"]), tenant_id),
        )
        self._db.conn.commit()
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={"action": "oauth_tokens_vaulted", "actor_id": actor_id},
        )
        return {
            "token_id": str(row["token_id"]),
            "archive_id": archive_id,
            "vaulted": True,
            "encrypted_at_rest": True,
        }

    def get_decrypted_access_token(self, tenant_id: str, archive_id: str) -> str:
        """Decrypt the active OAuth access token in memory for authorized API calls."""
        row = self._db.conn.execute(
            """
            SELECT token_id, encrypted_access_token FROM svd_b2_oauth_tokens
            WHERE tenant_id = ? AND archive_id = ? AND revoked = 0
              AND encrypted_access_token IS NOT NULL
            ORDER BY updated_at DESC LIMIT 1
            """,
            (tenant_id, archive_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("No active vaulted OAuth token for archive.")
        aad = f"{tenant_id}|{archive_id}|{row['token_id']}"
        return decrypt_secret_at_rest(
            str(row["encrypted_access_token"]),
            master_key=self._db.encryption_key,
            context_aad=aad,
        )

    def revoke_consent(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Revoke creator OAuth consent, wipe vaulted tokens, and halt further syncs."""
        current = self.get_archive(tenant_id, archive_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        now = utc_now_iso()
        self._db.conn.execute(
            """
            UPDATE svd_b2_oauth_tokens
            SET revoked = 1, encrypted_access_token = NULL, encrypted_refresh_token = NULL, updated_at = ?
            WHERE tenant_id = ? AND archive_id = ?
            """,
            (now, tenant_id, archive_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_oauth_archives
            SET consent_granted = 0, status = 'consent_revoked', version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND archive_id = ? AND version = ? AND deleted = 0
            """,
            (now, tenant_id, archive_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={"action": "consent_revoked", "actor_id": actor_id},
        )
        return self.get_archive(tenant_id, archive_id)

    async def fetch_platform_page_http(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        api_url: str,
        expected_version: int,
        allow_loopback_for_test: bool = False,
        timeout_seconds: float = 10.0,
    ) -> dict[str, Any]:
        """Fetch an authorized creator API page via aiohttp using the vaulted OAuth Bearer token."""
        if not allow_loopback_for_test:
            api_url = validate_public_https_url(api_url)
        token = self.get_decrypted_access_token(tenant_id, archive_id)
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with (
            aiohttp.ClientSession(timeout=timeout) as session,
            session.get(api_url, headers={"Authorization": f"Bearer {token}"}) as resp,
        ):
            if resp.status == 429:
                return self.sync_incremental(
                    tenant_id,
                    actor_id,
                    archive_id,
                    next_cursor="rate_limited",
                    new_items_count=0,
                    quota_cost=999_999,
                    expected_version=expected_version,
                )
            if resp.status != 200:
                raise DomainValidationError(
                    f"Creator platform API returned HTTP {resp.status}.",
                    code="OAUTH_UPSTREAM_ERROR",
                )
            payload = await resp.json()
        items = payload.get("items", [])
        next_cursor = str(payload.get("nextPageToken") or "end")
        first_title = (
            str(items[0].get("title", ""))
            if items and isinstance(items[0], dict)
            else ""
        )
        return self.sync_incremental(
            tenant_id,
            actor_id,
            archive_id,
            next_cursor=next_cursor,
            new_items_count=len(items),
            quota_cost=int(payload.get("quota_cost", max(1, len(items)))),
            item_title=first_title,
            expected_version=expected_version,
        )

    def list_archives(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._db.conn.execute(
            """
            SELECT * FROM svd_b2_oauth_archives
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_archive(self, tenant_id: str, archive_id: str) -> dict[str, Any]:
        row = self._db.conn.execute(
            """
            SELECT * FROM svd_b2_oauth_archives
            WHERE tenant_id = ? AND archive_id = ? AND deleted = 0
            """,
            (tenant_id, archive_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(f"OAuth archive '{archive_id}' not found.")
        return self._row_to_dict(row)

    def sync_incremental(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        next_cursor: str,
        new_items_count: int,
        quota_cost: int,
        item_title: str = "",
        expected_version: int,
    ) -> dict[str, Any]:
        self._limiter.consume(tenant_id)
        current = self.get_archive(tenant_id, archive_id)
        if not current["consent_granted"]:
            raise DomainValidationError(
                "Creator OAuth consent has been revoked; sync is blocked.",
                code="CONSENT_REVOKED",
            )
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        clean_cursor = next_cursor.strip()
        if not clean_cursor:
            raise DomainValidationError("next_cursor must be a non-empty string.")
        if new_items_count < 0 or quota_cost < 0:
            raise DomainValidationError("new_items_count and quota_cost must be >= 0.")

        if quota_cost > current["quota_remaining"]:
            next_status = "quota_paused"
            next_quota = current["quota_remaining"]
            next_items = current["items_synced"]
            final_cursor = current["sync_cursor"]
        else:
            next_status = "synced"
            next_quota = current["quota_remaining"] - quota_cost
            next_items = current["items_synced"] + new_items_count
            final_cursor = clean_cursor

        merged_tags = sorted(
            set(current["auto_tags"])
            | (
                set(auto_tag_archive_metadata(item_title, platform=current["platform"]))
                if item_title
                else set()
            )
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_oauth_archives
            SET sync_cursor = ?, items_synced = ?, auto_tags_json = ?,
                quota_remaining = ?, status = ?, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND archive_id = ? AND version = ? AND deleted = 0
            """,
            (
                final_cursor,
                next_items,
                json.dumps(merged_tags),
                next_quota,
                next_status,
                utc_now_iso(),
                tenant_id,
                archive_id,
                expected_version,
            ),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        if next_status == "synced" and new_items_count > 0:
            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=archive_id,
                actor_id=actor_id,
                units_consumed=new_items_count,
            )
        updated = self.get_archive(tenant_id, archive_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={
                "action": "incremental_sync",
                "status": next_status,
                "items_synced": next_items,
            },
        )
        return updated

    def delete_archive(
        self,
        tenant_id: str,
        actor_id: str,
        archive_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        current = self.get_archive(tenant_id, archive_id)
        if current["version"] != expected_version:
            raise OptimisticLockError(
                f"Expected version {expected_version}, current is {current['version']}.",
                current_version=current["version"],
            )
        self._db.conn.execute(
            "DELETE FROM svd_b2_oauth_tokens WHERE tenant_id = ? AND archive_id = ?",
            (tenant_id, archive_id),
        )
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_oauth_archives
            SET deleted = 1, version = version + 1, updated_at = ?
            WHERE tenant_id = ? AND archive_id = ? AND version = ? AND deleted = 0
            """,
            (utc_now_iso(), tenant_id, archive_id, expected_version),
        )
        self._db.conn.commit()
        if cur.rowcount == 0:
            raise OptimisticLockError(
                "Concurrent modification detected.", current_version=current["version"]
            )
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=archive_id,
            data={"action": "deleted", "actor_id": actor_id},
        )
        return {"deleted": True, "archive_id": archive_id}
