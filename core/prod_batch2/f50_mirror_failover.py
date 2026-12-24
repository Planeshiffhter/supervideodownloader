"""R13-F50 — Adaptive Multi-Mirror Failover service."""

from __future__ import annotations

import hmac
import json
import math
from functools import wraps
import secrets
import sqlite3
import time
from typing import Any
from urllib.parse import urlparse

import aiohttp

from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
    TenantSlidingCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F50"
EVENT_TYPE = "com.aether.r13.adaptive_multi_mirror_failover.v1"
SWAP_SLA_MS = 500.0
MIN_MIRRORS = 2


def _atomic(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._db.transaction():
            return method(self, *args, **kwargs)

    return wrapped


def _bounded_locator(url: str, *, loopback: bool = False) -> str:
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) < 33 for c in url):
        raise DomainValidationError(
            "Invalid mirror locator.", code="INVALID_MIRROR_URL"
        )
    parsed = urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise DomainValidationError(
            "Credentials, queries and fragments are forbidden.",
            code="INVALID_MIRROR_URL",
        )
    if loopback:
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
            raise SSRFBlockedError("Only literal loopback fixture URLs are allowed.")
        return url
    return validate_public_https_url(url)


def _valid_latency(value):
    return type(value) in (int, float) and 0 <= value <= 60000 and math.isfinite(value)


def _normalize_etag(etag: str) -> str:
    """Normalize an HTTP ETag for comparison by stripping weak prefixes and quotes."""
    return etag.strip().strip('"')


def _validate_loopback_test_url(url: str) -> str:
    return _bounded_locator(url, loopback=True)


def compute_ewma(prev_ms: float, sample_ms: float, *, alpha: float = 0.3) -> float:
    """Compute exponentially weighted moving average latency in milliseconds."""
    if not _valid_latency(prev_ms) or not _valid_latency(sample_ms):
        raise DomainValidationError(
            "Latency values must be non-negative.",
            code="INVALID_LATENCY",
        )
    if type(alpha) not in (int, float) or not 0.0 < alpha <= 1.0:
        raise DomainValidationError(
            "EWMA alpha must be in the interval (0, 1].",
            code="INVALID_EWMA_ALPHA",
        )
    if prev_ms == 0.0:
        return round(float(sample_ms), 3)
    return round(alpha * float(sample_ms) + (1.0 - alpha) * float(prev_ms), 3)


def sign_mirror_manifest(
    secret: str,
    *,
    asset_key: str,
    expected_etag: str,
    mirrors: list[str],
) -> str:
    """Sign a canonical mirror pool manifest using HMAC-SHA256."""
    canonical = json.dumps(
        {
            "asset_key": asset_key,
            "expected_etag": expected_etag,
            "mirrors": list(mirrors),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac_sha256_hex(secret, canonical)


class MirrorFailoverService:
    """Tenant-scoped adaptive multi-mirror failover with signed manifests and EWMA tracking."""

    def __init__(
        self,
        db: Batch2SqliteDatabase,
        *,
        limiter: TenantTokenBucketLimiter | None = None,
        breaker: TenantSlidingCircuitBreaker | None = None,
    ) -> None:
        self._db = db
        self._limiter = limiter if limiter is not None else TenantTokenBucketLimiter()
        self._breaker = (
            breaker if breaker is not None else TenantSlidingCircuitBreaker()
        )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        mirrors = [str(url) for url in json.loads(str(row["mirrors_json"]))]
        return {
            "pool_id": str(row["pool_id"]),
            "tenant_id": str(row["tenant_id"]),
            "asset_key": str(row["asset_key"]),
            "expected_etag": str(row["expected_etag"]),
            "manifest_signature_hex": str(row["manifest_signature_hex"]),
            "mirrors": mirrors,
            "active_mirror_url": str(row["active_mirror_url"]),
            "ewma_latency_ms": float(row["ewma_latency_ms"]),
            "failover_count": int(row["failover_count"]),
            "last_swap_ms": float(row["last_swap_ms"]),
            "anomaly_score": float(row["anomaly_score"]),
            "status": str(row["status"]),
            "live_health_verified": False,
            "release_authorized": False,
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _get_active_row(self, tenant_id: str, pool_id: str) -> sqlite3.Row:
        row = self._db.conn.execute(
            """
            SELECT pool_id, tenant_id, asset_key, expected_etag,
                   manifest_signature_hex, mirrors_json, active_mirror_url,
                   ewma_latency_ms, failover_count, last_swap_ms, anomaly_score,
                   status, version, deleted, created_at, updated_at
            FROM svd_b2_mirror_pools
            WHERE tenant_id = ? AND pool_id = ? AND deleted = 0
            """,
            (tenant_id, pool_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Mirror pool '{pool_id}' not found for tenant '{tenant_id}'."
            )
        return row

    def _insert_probe_history(
        self,
        *,
        pool_id: str,
        tenant_id: str,
        mirror_url: str,
        http_status: int,
        observed_latency_ms: float,
        observed_etag: str,
        stale_etag: bool,
        healthy: bool,
        created_at: str,
    ) -> str:
        probe_id = f"prb_{secrets.token_hex(8)}"
        self._db.conn.execute(
            """
            INSERT INTO svd_b2_mirror_probes (
                probe_id, pool_id, tenant_id, mirror_url, http_status,
                observed_latency_ms, observed_etag, stale_etag, healthy, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                probe_id,
                pool_id,
                tenant_id,
                mirror_url,
                int(http_status),
                round(float(observed_latency_ms), 3),
                observed_etag,
                1 if stale_etag else 0,
                1 if healthy else 0,
                created_at,
            ),
        )
        return probe_id

    @_atomic
    def create_pool(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        asset_key: str,
        expected_etag: str,
        mirrors: list[str],
        idempotency_key: str | None = None,
        allow_loopback_for_test: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        """Create a new signed multi-mirror pool for adaptive failover."""
        cleaned_tenant = tenant_id.strip()
        cleaned_actor = actor_id.strip()
        if not cleaned_tenant or not cleaned_actor:
            raise DomainValidationError(
                "tenant_id and actor_id must be non-empty.",
                code="INVALID_ACTOR_OR_TENANT",
            )

        cleaned_asset_key = asset_key.strip()
        if (
            not cleaned_asset_key
            or cleaned_asset_key.startswith("/")
            or ".." in cleaned_asset_key
            or "\x00" in cleaned_asset_key
        ):
            raise DomainValidationError(
                "asset_key must be non-empty and must not start with '/' or contain '..'.",
                code="INVALID_ASSET_KEY",
            )

        cleaned_etag = expected_etag.strip()
        if not cleaned_etag or len(cleaned_etag) > 256 or cleaned_etag.startswith("W/"):
            raise DomainValidationError(
                "expected_etag must be non-empty.",
                code="INVALID_ETAG",
            )

        if not isinstance(mirrors, list) or not 2 <= len(mirrors) <= 16:
            raise DomainValidationError(
                "Two to sixteen mirror URLs required.", code="INSUFFICIENT_MIRRORS"
            )
        unique_mirrors: list[str] = []
        seen_mirrors: set[str] = set()
        for raw_url in mirrors:
            validated_url = (
                _validate_loopback_test_url(raw_url)
                if allow_loopback_for_test
                else _bounded_locator(raw_url)
            )
            if validated_url not in seen_mirrors:
                seen_mirrors.add(validated_url)
                unique_mirrors.append(validated_url)

        if len(unique_mirrors) < MIN_MIRRORS:
            raise DomainValidationError(
                f"At least {MIN_MIRRORS} unique HTTPS mirror URLs are required.",
                code="INSUFFICIENT_MIRRORS",
            )

        request_payload = {
            "asset_key": cleaned_asset_key,
            "expected_etag": cleaned_etag,
            "mirrors": unique_mirrors,
            "actor_id": cleaned_actor,
        }

        hit = self._db.check_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if hit is not None:
            return hit.status, hit.body

        self._limiter.consume(cleaned_tenant)

        manifest_sig = sign_mirror_manifest(
            self._db.signing_secret,
            asset_key=cleaned_asset_key,
            expected_etag=cleaned_etag,
            mirrors=unique_mirrors,
        )
        pool_id = f"pool_{secrets.token_hex(8)}"
        now = utc_now_iso()
        active_mirror = unique_mirrors[0]

        self._db.conn.execute(
            """
            INSERT INTO svd_b2_mirror_pools (
                pool_id, tenant_id, asset_key, expected_etag,
                manifest_signature_hex, mirrors_json, active_mirror_url,
                ewma_latency_ms, failover_count, last_swap_ms, anomaly_score,
                status, version, deleted, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 0, 0.0, 0.0, 'unverified', 1, 0, ?, ?)
            """,
            (
                pool_id,
                cleaned_tenant,
                cleaned_asset_key,
                cleaned_etag,
                manifest_sig,
                json.dumps(unique_mirrors),
                active_mirror,
                now,
                now,
            ),
        )

        record = self.get_pool(cleaned_tenant, pool_id)

        self._db.append_usage_ledger(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            resource_id=pool_id,
            actor_id=cleaned_actor,
            bytes_transferred=0,
            units_consumed=1,
        )

        self._db.emit_cloudevent(
            tenant_id=cleaned_tenant,
            event_type=EVENT_TYPE,
            subject=f"mirror_pool/{pool_id}",
            data={
                "action": "created",
                "pool_id": pool_id,
                "asset_key": cleaned_asset_key,
                "expected_etag": cleaned_etag,
                "manifest_signature_hex": manifest_sig,
                "active_mirror_url": active_mirror,
                "mirror_count": len(unique_mirrors),
                "status": "unverified",
                "version": 1,
                "actor_id": cleaned_actor,
            },
        )

        self._db.save_idempotency(
            tenant_id=cleaned_tenant,
            feature_id=FEATURE_ID,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            response_status=201,
            response_body=record,
        )

        return 201, record

    def list_pools(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active (non-deleted) mirror pools for a tenant."""
        rows = self._db.conn.execute(
            """
            SELECT pool_id, tenant_id, asset_key, expected_etag,
                   manifest_signature_hex, mirrors_json, active_mirror_url,
                   ewma_latency_ms, failover_count, last_swap_ms, anomaly_score,
                   status, version, deleted, created_at, updated_at
            FROM svd_b2_mirror_pools
            WHERE tenant_id = ? AND deleted = 0
            ORDER BY created_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_pool(self, tenant_id: str, pool_id: str) -> dict[str, Any]:
        """Retrieve a single active mirror pool scoped to a tenant."""
        row = self._get_active_row(tenant_id, pool_id)
        return self._row_to_dict(row)

    def verify_mirror_manifest(self, tenant_id: str, pool_id: str) -> dict[str, Any]:
        """Recompute and verify the HMAC-SHA256 signature of a stored mirror manifest."""
        row = self._get_active_row(tenant_id, pool_id)
        mirrors = [str(url) for url in json.loads(str(row["mirrors_json"]))]
        stored_sig = str(row["manifest_signature_hex"])
        expected_sig = sign_mirror_manifest(
            self._db.signing_secret,
            asset_key=str(row["asset_key"]),
            expected_etag=str(row["expected_etag"]),
            mirrors=mirrors,
        )
        if not hmac.compare_digest(stored_sig, expected_sig):
            raise DomainValidationError(
                "Mirror manifest signature verification failed.",
                code="MANIFEST_TAMPERED",
            )
        return {
            "pool_id": pool_id,
            "verified": True,
            "manifest_signature_hex": stored_sig,
            "active_mirror_url": str(row["active_mirror_url"]),
        }

    def list_probes(self, tenant_id: str, pool_id: str) -> list[dict[str, Any]]:
        """List persisted health probes for a tenant-scoped mirror pool."""
        self._get_active_row(tenant_id, pool_id)
        rows = self._db.conn.execute(
            """
            SELECT probe_id, pool_id, tenant_id, mirror_url, http_status,
                   observed_latency_ms, observed_etag, stale_etag, healthy, created_at
            FROM svd_b2_mirror_probes
            WHERE tenant_id = ? AND pool_id = ?
            ORDER BY created_at ASC, rowid ASC
            """,
            (tenant_id, pool_id),
        ).fetchall()
        return [
            {
                "probe_id": str(row["probe_id"]),
                "pool_id": str(row["pool_id"]),
                "tenant_id": str(row["tenant_id"]),
                "mirror_url": str(row["mirror_url"]),
                "http_status": int(row["http_status"]),
                "observed_latency_ms": float(row["observed_latency_ms"]),
                "observed_etag": str(row["observed_etag"]),
                "stale_etag": bool(row["stale_etag"]),
                "healthy": bool(row["healthy"]),
                "created_at": str(row["created_at"]),
            }
            for row in rows
        ]

    @_atomic
    def record_probe_or_failover(
        self,
        tenant_id: str,
        actor_id: str,
        pool_id: str,
        *,
        observed_latency_ms: float,
        observed_etag: str,
        expected_version: int,
        upstream_failed: bool = False,
        http_status: int | None = None,
    ) -> dict[str, Any]:
        """Record a mirror health probe and automatically fail over on fault, stale ETag, or breaker."""
        started = time.perf_counter()
        self._limiter.consume(tenant_id)

        row = self._get_active_row(tenant_id, pool_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for mirror pool '{pool_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        if not _valid_latency(observed_latency_ms):
            raise DomainValidationError(
                "observed_latency_ms must be non-negative.",
                code="INVALID_LATENCY",
            )

        if type(upstream_failed) is not bool or (
            http_status is not None
            and (type(http_status) is not int or not 100 <= http_status <= 599)
        ):
            raise DomainValidationError("Invalid probe status.", code="INVALID_PROBE")
        if not isinstance(observed_etag, str) or len(observed_etag) > 256:
            raise DomainValidationError("Invalid observed ETag.", code="INVALID_ETAG")
        if http_status is not None and not 200 <= http_status < 300:
            upstream_failed = True
        self.verify_mirror_manifest(tenant_id, pool_id)
        prev_ewma = float(row["ewma_latency_ms"])
        new_ewma = compute_ewma(prev_ewma, observed_latency_ms)
        baseline = (
            prev_ewma if prev_ewma > 0.0 else max(float(observed_latency_ms), 1.0)
        )
        anomaly_score = round(float(observed_latency_ms) / baseline, 3)

        mirrors = [str(url) for url in json.loads(str(row["mirrors_json"]))]
        current_mirror = str(row["active_mirror_url"])
        expected_etag = str(row["expected_etag"])
        cleaned_observed_etag = observed_etag.strip()
        stale_etag = _normalize_etag(cleaned_observed_etag) != _normalize_etag(
            expected_etag
        )
        breaker_degraded = self._breaker.is_degraded(tenant_id)
        should_failover = upstream_failed or stale_etag or breaker_degraded
        resolved_http_status = (
            int(http_status)
            if http_status is not None
            else (503 if upstream_failed else 200)
        )

        now = utc_now_iso()
        next_version = current_version + 1

        if should_failover:
            current_idx = (
                mirrors.index(current_mirror) if current_mirror in mirrors else 0
            )
            next_mirror = mirrors[(current_idx + 1) % len(mirrors)]
            new_failover_count = int(row["failover_count"]) + 1
            opened = self._breaker.record_failure(tenant_id)
            next_status = (
                "degraded"
                if stale_etag
                or upstream_failed
                or opened
                or self._breaker.is_degraded(tenant_id)
                else "healthy"
            )
            swap_ms = round((time.perf_counter() - started) * 1000.0, 3)

            cur = self._db.conn.execute(
                """
                UPDATE svd_b2_mirror_pools
                SET active_mirror_url = ?,
                    ewma_latency_ms = ?,
                    failover_count = ?,
                    last_swap_ms = ?,
                    anomaly_score = ?,
                    status = ?,
                    version = ?,
                    updated_at = ?
                WHERE pool_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
                """,
                (
                    next_mirror,
                    new_ewma,
                    new_failover_count,
                    swap_ms,
                    anomaly_score,
                    next_status,
                    next_version,
                    now,
                    pool_id,
                    tenant_id,
                    current_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockError(
                    f"Concurrent update conflict for mirror pool '{pool_id}'.",
                    current_version=current_version,
                )
            self._insert_probe_history(
                pool_id=pool_id,
                tenant_id=tenant_id,
                mirror_url=current_mirror,
                http_status=resolved_http_status,
                observed_latency_ms=observed_latency_ms,
                observed_etag=cleaned_observed_etag,
                stale_etag=stale_etag,
                healthy=False,
                created_at=now,
            )

            self._db.append_usage_ledger(
                tenant_id=tenant_id,
                feature_id=FEATURE_ID,
                resource_id=pool_id,
                actor_id=actor_id,
                bytes_transferred=0,
                units_consumed=1,
            )

            updated = self.get_pool(tenant_id, pool_id)
            self._db.emit_cloudevent(
                tenant_id=tenant_id,
                event_type=EVENT_TYPE,
                subject=f"mirror_pool/{pool_id}",
                data={
                    "action": "mirror_failover",
                    "pool_id": pool_id,
                    "previous_mirror_url": current_mirror,
                    "active_mirror_url": next_mirror,
                    "http_status": resolved_http_status,
                    "upstream_failed": upstream_failed,
                    "stale_etag": stale_etag,
                    "circuit_degraded": self._breaker.is_degraded(tenant_id),
                    "ewma_latency_ms": new_ewma,
                    "anomaly_score": anomaly_score,
                    "failover_count": new_failover_count,
                    "last_swap_ms": swap_ms,
                    "local_selection_ms": swap_ms,
                    "status": updated["status"],
                    "version": updated["version"],
                    "actor_id": actor_id,
                },
            )
            return updated

        self._breaker.record_success(tenant_id)
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_mirror_pools
            SET ewma_latency_ms = ?,
                anomaly_score = ?,
                status = 'healthy',
                version = ?,
                updated_at = ?
            WHERE pool_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (
                new_ewma,
                anomaly_score,
                next_version,
                now,
                pool_id,
                tenant_id,
                current_version,
            ),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent update conflict for mirror pool '{pool_id}'.",
                current_version=current_version,
            )
        self._insert_probe_history(
            pool_id=pool_id,
            tenant_id=tenant_id,
            mirror_url=current_mirror,
            http_status=resolved_http_status,
            observed_latency_ms=observed_latency_ms,
            observed_etag=cleaned_observed_etag,
            stale_etag=False,
            healthy=True,
            created_at=now,
        )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            resource_id=pool_id,
            actor_id=actor_id,
            bytes_transferred=0,
            units_consumed=1,
        )

        updated = self.get_pool(tenant_id, pool_id)
        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"mirror_pool/{pool_id}",
            data={
                "action": "probe_healthy",
                "pool_id": pool_id,
                "active_mirror_url": updated["active_mirror_url"],
                "http_status": resolved_http_status,
                "ewma_latency_ms": new_ewma,
                "anomaly_score": anomaly_score,
                "status": "healthy",
                "version": updated["version"],
                "actor_id": actor_id,
            },
        )
        return updated

    async def probe_active_mirror_http(
        self,
        tenant_id: str,
        actor_id: str,
        pool_id: str,
        *,
        expected_version: int,
        timeout_seconds: float = 5.0,
        session: aiohttp.ClientSession | None = None,
        allow_loopback_for_test: bool = False,
    ) -> dict[str, Any]:
        """Send an async aiohttp HEAD probe to the active mirror and record health or failover."""
        if not allow_loopback_for_test:
            raise SSRFBlockedError(
                "External mirror probes require a separately configured trusted transport."
            )
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 10:
            raise DomainValidationError(
                "timeout_seconds must be positive.",
                code="INVALID_TIMEOUT",
            )

        row = self._get_active_row(tenant_id, pool_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for mirror pool '{pool_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        self.verify_mirror_manifest(tenant_id, pool_id)
        raw_target_url = str(row["active_mirror_url"])
        target_url = (
            _validate_loopback_test_url(raw_target_url)
            if allow_loopback_for_test
            else validate_public_https_url(raw_target_url)
        )

        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        started = time.perf_counter()
        http_status = 503
        observed_etag = ""
        upstream_failed = True

        try:
            if session is not None:
                async with session.head(
                    target_url,
                    timeout=timeout,
                    allow_redirects=False,
                ) as response:
                    http_status = int(response.status)
                    observed_etag = response.headers.get("ETag", "").strip().strip('"')
                    upstream_failed = not 200 <= http_status < 300
            else:
                async with (
                    aiohttp.ClientSession(timeout=timeout) as owned_session,
                    owned_session.head(
                        target_url,
                        timeout=timeout,
                        allow_redirects=False,
                    ) as response,
                ):
                    http_status = int(response.status)
                    observed_etag = response.headers.get("ETag", "").strip().strip('"')
                    upstream_failed = not 200 <= http_status < 300
        except (aiohttp.ClientError, TimeoutError):
            http_status = 503
            observed_etag = ""
            upstream_failed = True

        observed_latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return self.record_probe_or_failover(
            tenant_id,
            actor_id,
            pool_id,
            observed_latency_ms=observed_latency_ms,
            observed_etag=observed_etag,
            expected_version=expected_version,
            upstream_failed=upstream_failed,
            http_status=http_status,
        )

    @_atomic
    def delete_pool(
        self,
        tenant_id: str,
        actor_id: str,
        pool_id: str,
        *,
        expected_version: int,
    ) -> dict[str, Any]:
        """Soft-delete a mirror pool while preserving the immutable usage ledger."""
        self._limiter.consume(tenant_id)
        row = self._get_active_row(tenant_id, pool_id)
        current_version = int(row["version"])
        if expected_version != current_version:
            raise OptimisticLockError(
                f"Version conflict for mirror pool '{pool_id}': "
                f"expected {expected_version}, current {current_version}.",
                current_version=current_version,
            )

        now = utc_now_iso()
        next_version = current_version + 1
        cur = self._db.conn.execute(
            """
            UPDATE svd_b2_mirror_pools
            SET deleted = 1,
                status = 'deleted',
                version = ?,
                updated_at = ?
            WHERE pool_id = ? AND tenant_id = ? AND version = ? AND deleted = 0
            """,
            (next_version, now, pool_id, tenant_id, current_version),
        )
        if cur.rowcount == 0:
            raise OptimisticLockError(
                f"Concurrent delete conflict for mirror pool '{pool_id}'.",
                current_version=current_version,
            )

        self._db.emit_cloudevent(
            tenant_id=tenant_id,
            event_type=EVENT_TYPE,
            subject=f"mirror_pool/{pool_id}",
            data={
                "action": "deleted",
                "pool_id": pool_id,
                "version": next_version,
                "actor_id": actor_id,
            },
        )

        return {"deleted": True, "pool_id": pool_id}
