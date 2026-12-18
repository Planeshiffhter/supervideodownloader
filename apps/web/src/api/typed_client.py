"""Typed web API client, optimistic UI rollback manager, <500ms degraded-mode banners, and SQLite session store."""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
import sqlite3
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

CircuitState = Literal["closed", "open", "half_open"]
MutationOp = Literal["add", "update", "remove"]

SESSIONS_TABLE = "supervideodownloader_web_workspace_sessions_f38"

DEFAULT_SESSION_PREFS: dict[str, Any] = {
    "theme": "dark",
    "speed_unit": "Mbps",
    "default_concurrency": 4,
    "compact_queue_rows": False,
    "completed_onboarding_steps": [],
    "billing_tier": "free_local_desktop",
}

DEFAULT_R16_FEATURE_FLAGS: dict[str, bool] = {
    "web_queue_speed_graph": True,
    "optimistic_queue_enqueue": True,
    "rss_auto_grabber": True,
    "r2_s3_mirror_rules": True,
    "mcp_token_console": True,
    "passkey_step_up_auth": True,
    "standalone_offline_fallback": True,
}


@dataclass(frozen=True, slots=True)
class SiblingServiceSpec:
    """Metadata for an optional sibling service monitored by the standalone web shell."""

    service_id: str
    service_name: str
    fallback_mode: str
    degraded_message: str


SIBLING_SERVICES: tuple[SiblingServiceSpec, ...] = (
    SiblingServiceSpec(
        service_id="R22/R08",
        service_name="Cloud Relay & Remote Queue Workers",
        fallback_mode="local_queue_buffer",
        degraded_message="Cloud relay workers (R22/R08) are offline; queue actions are buffered in standalone mode.",
    ),
    SiblingServiceSpec(
        service_id="R07/R16",
        service_name="Feature Flags & Control Plane",
        fallback_mode="cached_flag_defaults",
        degraded_message="Control plane (R07/R16) is offline; using local standalone feature flag defaults.",
    ),
    SiblingServiceSpec(
        service_id="R20",
        service_name="R2/S3 Storage Mirror Engine",
        fallback_mode="local_mirror_rule_cache",
        degraded_message="Storage mirror engine (R20) is offline; mirror rules are served from local cache.",
    ),
    SiblingServiceSpec(
        service_id="R38",
        service_name="RSS/Podcast/Channel Auto-Grabber",
        fallback_mode="paused_feed_scheduler",
        degraded_message="Feed auto-grabber (R38) is offline; feed definitions remain readable in standalone mode.",
    ),
)


@dataclass(slots=True)
class WorkspaceSessionRecord:
    """Persisted workspace session row in supervideodownloader_web_workspace_sessions_f38."""

    id: str
    tenant_id: str
    user_id: str
    prefs: dict[str, Any]
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "prefs": copy.deepcopy(self.prefs),
            "updated_at": self.updated_at,
        }


class WorkspaceSessionStore:
    """SQLite-backed store for table supervideodownloader_web_workspace_sessions_f38."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {SESSIONS_TABLE} (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                prefs_jsonb TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            f"""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_f38_sessions_tenant_user
            ON {SESSIONS_TABLE} (tenant_id, user_id)
            """
        )
        self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        if not self._closed:
            self._conn.close()
            self._closed = True

    def __enter__(self) -> WorkspaceSessionStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def upsert_session(
        self,
        *,
        tenant_id: str,
        user_id: str,
        prefs: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> WorkspaceSessionRecord:
        """Insert or update a tenant-scoped workspace session."""
        existing = self.get_session(tenant_id=tenant_id, user_id=user_id)
        merged_prefs = copy.deepcopy(DEFAULT_SESSION_PREFS)
        if existing is not None:
            merged_prefs.update(existing.prefs)
        if prefs is not None:
            merged_prefs.update(prefs)

        resolved_id = (
            existing.id
            if existing is not None
            else (session_id if session_id is not None else f"sess_{secrets.token_hex(10)}")
        )
        updated_at = datetime.now(UTC).isoformat()
        prefs_serialized = json.dumps(merged_prefs, sort_keys=True, separators=(",", ":"))

        self._conn.execute(
            f"""
            INSERT INTO {SESSIONS_TABLE} (id, tenant_id, user_id, prefs_jsonb, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id, user_id) DO UPDATE SET
                prefs_jsonb = excluded.prefs_jsonb,
                updated_at = excluded.updated_at
            """,
            (resolved_id, tenant_id, user_id, prefs_serialized, updated_at),
        )
        self._conn.commit()
        return WorkspaceSessionRecord(
            id=resolved_id,
            tenant_id=tenant_id,
            user_id=user_id,
            prefs=merged_prefs,
            updated_at=updated_at,
        )

    def get_session(self, *, tenant_id: str, user_id: str) -> WorkspaceSessionRecord | None:
        """Fetch a workspace session scoped strictly by (tenant_id, user_id)."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, user_id, prefs_jsonb, updated_at
            FROM {SESSIONS_TABLE}
            WHERE tenant_id = ? AND user_id = ?
            """,
            (tenant_id, user_id),
        ).fetchone()
        if row is None:
            return None
        return WorkspaceSessionRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            user_id=str(row["user_id"]),
            prefs=json.loads(str(row["prefs_jsonb"])),
            updated_at=str(row["updated_at"]),
        )

    def get_session_by_id(self, *, session_id: str, tenant_id: str) -> WorkspaceSessionRecord | None:
        """Fetch a workspace session by ID while enforcing tenant isolation."""
        row = self._conn.execute(
            f"""
            SELECT id, tenant_id, user_id, prefs_jsonb, updated_at
            FROM {SESSIONS_TABLE}
            WHERE id = ? AND tenant_id = ?
            """,
            (session_id, tenant_id),
        ).fetchone()
        if row is None:
            return None
        return WorkspaceSessionRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            user_id=str(row["user_id"]),
            prefs=json.loads(str(row["prefs_jsonb"])),
            updated_at=str(row["updated_at"]),
        )

    def update_prefs(
        self,
        *,
        tenant_id: str,
        user_id: str,
        patch: dict[str, Any],
    ) -> WorkspaceSessionRecord:
        """Merge a preference patch into the user's persisted session."""
        return self.upsert_session(tenant_id=tenant_id, user_id=user_id, prefs=patch)

    def list_tenant_sessions(self, tenant_id: str) -> list[WorkspaceSessionRecord]:
        """List all persisted sessions for a specific tenant."""
        rows = self._conn.execute(
            f"""
            SELECT id, tenant_id, user_id, prefs_jsonb, updated_at
            FROM {SESSIONS_TABLE}
            WHERE tenant_id = ?
            ORDER BY updated_at DESC
            """,
            (tenant_id,),
        ).fetchall()
        return [
            WorkspaceSessionRecord(
                id=str(row["id"]),
                tenant_id=str(row["tenant_id"]),
                user_id=str(row["user_id"]),
                prefs=json.loads(str(row["prefs_jsonb"])),
                updated_at=str(row["updated_at"]),
            )
            for row in rows
        ]

    def delete_session(self, *, tenant_id: str, user_id: str) -> bool:
        """Delete a tenant-scoped session record; returns True if a row was removed."""
        cursor = self._conn.execute(
            f"DELETE FROM {SESSIONS_TABLE} WHERE tenant_id = ? AND user_id = ?",
            (tenant_id, user_id),
        )
        self._conn.commit()
        return cursor.rowcount > 0


@dataclass(slots=True)
class ServiceCircuitBreaker:
    """Circuit breaker for a sibling service supporting <500ms degraded-mode evaluation [SES-2]."""

    spec: SiblingServiceSpec
    failure_threshold: int = 2
    recovery_timeout_seconds: float = 30.0
    state: CircuitState = "closed"
    failure_count: int = 0
    last_failure_at: datetime | None = None
    last_error: str | None = None
    last_latency_ms: float = 0.0

    def record_success(self, latency_ms: float = 0.0) -> None:
        self.state = "closed"
        self.failure_count = 0
        self.last_error = None
        self.last_latency_ms = round(max(0.0, latency_ms), 2)

    def record_failure(self, reason: str, latency_ms: float = 0.0) -> None:
        self.failure_count += 1
        self.last_failure_at = datetime.now(UTC)
        self.last_error = reason
        self.last_latency_ms = round(max(0.0, latency_ms), 2)
        if self.failure_count >= self.failure_threshold:
            self.state = "open"

    def force_offline(self, reason: str = "service unreachable") -> None:
        """Trip the breaker immediately when a sibling service is known offline."""
        self.failure_count = max(self.failure_count + 1, self.failure_threshold)
        self.last_failure_at = datetime.now(UTC)
        self.last_error = reason
        self.state = "open"

    def is_available(self, *, now: datetime | None = None) -> bool:
        """Return whether requests may be dispatched to this sibling."""
        if self.state == "closed":
            return True
        if self.state == "open" and self.last_failure_at is not None:
            current = now if now is not None else datetime.now(UTC)
            if current - self.last_failure_at >= timedelta(seconds=self.recovery_timeout_seconds):
                self.state = "half_open"
                return True
        return self.state == "half_open"

    def to_degraded_banner(self, evaluation_ms: float) -> dict[str, Any]:
        """Produce a structured [SES-2] degraded-mode banner payload."""
        return {
            "service_id": self.spec.service_id,
            "service_name": self.spec.service_name,
            "severity": "warning",
            "circuit_state": self.state,
            "message": self.spec.degraded_message,
            "fallback_mode": self.spec.fallback_mode,
            "evaluation_ms": round(evaluation_ms, 2),
            "standalone_operational": True,
        }


@dataclass(frozen=True, slots=True)
class MutationResult:
    """Result of an optimistic UI mutation attempt."""

    ok: bool
    rolled_back: bool
    mutation_id: str
    collection: str
    state_version: int
    item: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "rolled_back": self.rolled_back,
            "mutation_id": self.mutation_id,
            "collection": self.collection,
            "state_version": self.state_version,
            "item": copy.deepcopy(self.item) if self.item is not None else None,
            "error": self.error,
        }


RemoteCommitFn = Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]]


class OptimisticMutationManager:
    """Tenant-isolated optimistic UI state manager with deterministic rollback on failure."""

    def __init__(self) -> None:
        # (tenant_id, collection) -> list of items
        self._collections: dict[tuple[str, str], list[dict[str, Any]]] = {}
        # (tenant_id, collection) -> integer version counter
        self._versions: dict[tuple[str, str], int] = {}
        # tenant_id -> list of rollback / commit audit records
        self._audit_log: dict[str, list[dict[str, Any]]] = {}

    def get_items(self, tenant_id: str, collection: str) -> list[dict[str, Any]]:
        """Return a defensive copy of items for a tenant collection."""
        items = self._collections.get((tenant_id, collection))
        if items is None:
            return []
        return copy.deepcopy(items)

    def get_version(self, tenant_id: str, collection: str) -> int:
        return self._versions.get((tenant_id, collection), 0)

    def get_audit_log(self, tenant_id: str) -> list[dict[str, Any]]:
        log = self._audit_log.get(tenant_id)
        if log is None:
            return []
        return copy.deepcopy(log)

    def seed_collection(self, tenant_id: str, collection: str, items: list[dict[str, Any]]) -> None:
        """Seed initial items for a tenant collection if not already populated."""
        key = (tenant_id, collection)
        if key not in self._collections:
            self._collections[key] = copy.deepcopy(items)
            self._versions[key] = 1

    async def apply_optimistic(
        self,
        *,
        tenant_id: str,
        collection: str,
        op: MutationOp,
        item: dict[str, Any],
        remote_commit: RemoteCommitFn | None = None,
        mutation_id: str | None = None,
    ) -> MutationResult:
        """Apply a mutation optimistically and deterministically roll back if remote_commit fails."""
        key = (tenant_id, collection)
        mut_id = mutation_id if mutation_id is not None else f"mut_{secrets.token_hex(8)}"

        current_items = self._collections.get(key)
        if current_items is None:
            current_items = []
            self._collections[key] = current_items
        pre_snapshot = copy.deepcopy(current_items)
        pre_version = self._versions.get(key, 0)

        optimistic_item = copy.deepcopy(item)
        optimistic_item["optimistic"] = True
        optimistic_item["mutation_id"] = mut_id
        item_id = str(optimistic_item.get("id", ""))

        if op == "add":
            current_items.append(optimistic_item)
        elif op == "update":
            updated = False
            for idx, existing in enumerate(current_items):
                if str(existing.get("id", "")) == item_id:
                    current_items[idx] = optimistic_item
                    updated = True
                    break
            if not updated:
                current_items.append(optimistic_item)
        elif op == "remove":
            self._collections[key] = [
                existing for existing in current_items if str(existing.get("id", "")) != item_id
            ]
        else:
            raise ValueError(f"Unsupported mutation operation: {op!r}")

        self._versions[key] = pre_version + 1

        try:
            committed_payload: dict[str, Any] | None = None
            if remote_commit is not None:
                committed_payload = await remote_commit(copy.deepcopy(optimistic_item))
        except Exception as exc:  # noqa: BLE001 - deterministic rollback on any commit failure
            self._collections[key] = pre_snapshot
            self._versions[key] = pre_version
            self._audit_log.setdefault(tenant_id, []).append(
                {
                    "mutation_id": mut_id,
                    "collection": collection,
                    "op": op,
                    "outcome": "rolled_back",
                    "error": str(exc),
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )
            return MutationResult(
                ok=False,
                rolled_back=True,
                mutation_id=mut_id,
                collection=collection,
                state_version=pre_version,
                item=None,
                error=str(exc),
            )

        final_item = copy.deepcopy(committed_payload) if committed_payload is not None else optimistic_item
        final_item["optimistic"] = False
        final_item["status"] = final_item.get("status", "queued")

        if op in ("add", "update"):
            items_now = self._collections[key]
            for idx, existing in enumerate(items_now):
                if str(existing.get("id", "")) == str(final_item.get("id", item_id)):
                    items_now[idx] = final_item
                    break

        self._audit_log.setdefault(tenant_id, []).append(
            {
                "mutation_id": mut_id,
                "collection": collection,
                "op": op,
                "outcome": "committed",
                "error": None,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )
        return MutationResult(
            ok=True,
            rolled_back=False,
            mutation_id=mut_id,
            collection=collection,
            state_version=self._versions[key],
            item=final_item,
            error=None,
        )


ProbeFn = Callable[[str], Awaitable[bool]]


class TypedWebApiClient:
    """Typed standalone web client coordinating SQLite sessions, circuit breakers, and optimistic state."""

    def __init__(
        self,
        *,
        session_store: WorkspaceSessionStore | None = None,
        db_path: str | Path = ":memory:",
        sibling_probe: ProbeFn | None = None,
        probe_timeout_ms: int = 250,
    ) -> None:
        self._owns_store = session_store is None
        self.session_store = session_store if session_store is not None else WorkspaceSessionStore(db_path=db_path)
        self.mutations = OptimisticMutationManager()
        self._sibling_probe = sibling_probe
        self._probe_timeout_seconds = min(max(probe_timeout_ms, 10), 450) / 1000.0
        self._breakers: dict[str, ServiceCircuitBreaker] = {
            spec.service_id: ServiceCircuitBreaker(spec=spec) for spec in SIBLING_SERVICES
        }
        self._remote_feature_flags: dict[str, dict[str, bool]] = {}

    def close(self) -> None:
        """Release owned resources cleanly."""
        if self._owns_store:
            self.session_store.close()

    def get_circuit_breaker(self, service_id: str) -> ServiceCircuitBreaker:
        if service_id not in self._breakers:
            raise KeyError(f"Unknown sibling service: {service_id!r}")
        return self._breakers[service_id]

    def set_sibling_status(self, service_id: str, *, online: bool, reason: str = "service unreachable") -> None:
        """Explicitly mark a sibling service online or offline."""
        breaker = self.get_circuit_breaker(service_id)
        if online:
            breaker.record_success(latency_ms=1.0)
        else:
            breaker.force_offline(reason=reason)

    def set_remote_feature_flags(self, tenant_id: str, flags: dict[str, bool]) -> None:
        """Configure tenant-specific R16 feature flags used when R07/R16 is online."""
        self._remote_feature_flags[tenant_id] = dict(flags)

    async def evaluate_degraded_banners(self) -> tuple[list[dict[str, Any]], float]:
        """Probe siblings within strict <500ms budget and return active degraded-mode banners [SES-2]."""
        start = time.perf_counter()

        if self._sibling_probe is not None:
            async def _probe_one(service_id: str, breaker: ServiceCircuitBreaker) -> None:
                probe_start = time.perf_counter()
                try:
                    healthy = await asyncio.wait_for(
                        self._sibling_probe(service_id),  # type: ignore[misc]
                        timeout=self._probe_timeout_seconds,
                    )
                    elapsed = (time.perf_counter() - probe_start) * 1000.0
                    if healthy:
                        breaker.record_success(latency_ms=elapsed)
                    else:
                        breaker.force_offline(reason="health probe returned unhealthy")
                except (TimeoutError, Exception) as exc:  # noqa: BLE001
                    elapsed = (time.perf_counter() - probe_start) * 1000.0
                    breaker.force_offline(reason=f"probe failed: {exc}")
                    breaker.last_latency_ms = round(elapsed, 2)

            await asyncio.gather(
                *(_probe_one(sid, brk) for sid, brk in self._breakers.items())
            )

        total_ms = (time.perf_counter() - start) * 1000.0
        banners: list[dict[str, Any]] = []
        for breaker in self._breakers.values():
            if breaker.state != "closed":
                banners.append(breaker.to_degraded_banner(evaluation_ms=total_ms))
        return banners, round(total_ms, 2)

    def get_feature_flags(self, tenant_id: str) -> tuple[dict[str, bool], str]:
        """Return R16 feature flags or local standalone defaults when R07/R16 is degraded."""
        r16_breaker = self._breakers["R07/R16"]
        if r16_breaker.state == "closed":
            merged = dict(DEFAULT_R16_FEATURE_FLAGS)
            tenant_overrides = self._remote_feature_flags.get(tenant_id)
            if tenant_overrides is not None:
                merged.update(tenant_overrides)
            return merged, "r16"
        return dict(DEFAULT_R16_FEATURE_FLAGS), "standalone_fallback"

    def _ensure_tenant_seeds(self, tenant_id: str) -> None:
        self.mutations.seed_collection(
            tenant_id,
            "queue",
            [
                {
                    "id": f"dl_{tenant_id}_001",
                    "tenant_id": tenant_id,
                    "url": "https://cdn.example.org/media/keynote-4k.mp4",
                    "filename": "keynote-4k.mp4",
                    "priority": "normal",
                    "status": "downloading",
                    "progress_pct": 64.5,
                    "speed_mbps": 48.2,
                    "target_mirror": "r2-primary",
                    "optimistic": False,
                }
            ],
        )
        self.mutations.seed_collection(
            tenant_id,
            "feeds",
            [
                {
                    "id": f"feed_{tenant_id}_001",
                    "tenant_id": tenant_id,
                    "title": "Engineering Weekly Podcast",
                    "feed_url": "https://feeds.example.org/engineering-weekly.xml",
                    "kind": "podcast",
                    "poll_interval_minutes": 30,
                    "auto_grab": True,
                    "quality_profile": "best_audio",
                }
            ],
        )
        self.mutations.seed_collection(
            tenant_id,
            "storage",
            [
                {
                    "id": f"mirror_{tenant_id}_001",
                    "tenant_id": tenant_id,
                    "name": "r2-primary",
                    "provider": "cloudflare_r2",
                    "bucket": f"svd-{tenant_id}-archive",
                    "prefix": "downloads/",
                    "enabled": True,
                    "delete_local_after_mirror": False,
                }
            ],
        )

    def list_queue(self, tenant_id: str) -> dict[str, Any]:
        """Return tenant-scoped download queue items and real-time speed graph series."""
        self._ensure_tenant_seeds(tenant_id)
        items = self.mutations.get_items(tenant_id, "queue")
        active = [item for item in items if item.get("status") in {"downloading", "queued"}]
        total_speed = round(sum(float(item.get("speed_mbps", 0.0)) for item in active), 2)
        speed_graph = [
            {"offset_sec": -20, "mbps": round(total_speed * 0.82, 2)},
            {"offset_sec": -15, "mbps": round(total_speed * 0.91, 2)},
            {"offset_sec": -10, "mbps": round(total_speed * 0.96, 2)},
            {"offset_sec": -5, "mbps": round(total_speed * 1.02, 2)},
            {"offset_sec": 0, "mbps": total_speed},
        ]
        return {
            "tenant_id": tenant_id,
            "state_version": self.mutations.get_version(tenant_id, "queue"),
            "active_count": len(active),
            "total_speed_mbps": total_speed,
            "speed_graph": speed_graph,
            "items": items,
        }

    async def enqueue_download(
        self,
        *,
        tenant_id: str,
        url: str,
        filename: str,
        priority: str = "normal",
        target_mirror: str | None = None,
        remote_commit: RemoteCommitFn | None = None,
    ) -> MutationResult:
        """Optimistically enqueue a download item with deterministic rollback on failure."""
        self._ensure_tenant_seeds(tenant_id)
        new_item: dict[str, Any] = {
            "id": f"dl_{secrets.token_hex(6)}",
            "tenant_id": tenant_id,
            "url": url,
            "filename": filename,
            "priority": priority,
            "status": "queued",
            "progress_pct": 0.0,
            "speed_mbps": 0.0,
            "target_mirror": target_mirror,
        }
        return await self.mutations.apply_optimistic(
            tenant_id=tenant_id,
            collection="queue",
            op="add",
            item=new_item,
            remote_commit=remote_commit,
        )

    def list_feeds(self, tenant_id: str) -> dict[str, Any]:
        """Return tenant-scoped RSS/podcast/channel auto-grabber definitions."""
        self._ensure_tenant_seeds(tenant_id)
        feeds = self.mutations.get_items(tenant_id, "feeds")
        return {
            "tenant_id": tenant_id,
            "state_version": self.mutations.get_version(tenant_id, "feeds"),
            "auto_grab_enabled": any(bool(f.get("auto_grab", False)) for f in feeds),
            "feeds": feeds,
        }

    def list_storage_rules(self, tenant_id: str) -> dict[str, Any]:
        """Return tenant-scoped R2/S3 storage mirror rules."""
        self._ensure_tenant_seeds(tenant_id)
        rules = self.mutations.get_items(tenant_id, "storage")
        return {
            "tenant_id": tenant_id,
            "state_version": self.mutations.get_version(tenant_id, "storage"),
            "supported_providers": ["cloudflare_r2", "aws_s3"],
            "rules": rules,
        }
