"""Deterministic delta reconciliation engine and offline-first sync worker (R13-F39).

Reconciles local ``pending_ops_jsonb`` from :class:`OfflineStore` against remote
delta operations using sequence numbers and deterministic field-level conflict
diffs (``local_wins``, ``remote_wins``, ``manual_diff``), with circuit-breaker
protection and ``< 500ms`` degraded offline fallback (``[SES-2]``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import time
from typing import Any

import aiohttp

from apps.desktop.src.offline_store import OfflineStore


class ConflictPolicy(StrEnum):
    """Supported deterministic conflict resolution strategies."""

    LOCAL_WINS = "local_wins"
    REMOTE_WINS = "remote_wins"
    MANUAL_DIFF = "manual_diff"


class CircuitState(StrEnum):
    """Circuit breaker states for remote sync transport."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class DeltaOperation:
    """Single atomic delta operation for a local or remote entity."""

    op_id: str
    seq: int
    entity_id: str
    op_type: str
    fields: dict[str, Any]
    updated_at: str
    device_id: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a COL-22 compliant dictionary."""
        return {
            "op_id": self.op_id,
            "seq": self.seq,
            "entity_id": self.entity_id,
            "op_type": self.op_type,
            "fields": dict(self.fields),
            "updated_at": self.updated_at,
            "device_id": self.device_id,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DeltaOperation:
        """Validate and construct a DeltaOperation from a dictionary."""
        op_type = str(raw["op_type"])
        if op_type not in {"upsert", "delete"}:
            raise ValueError(f"Unsupported op_type: {op_type}")
        seq = int(raw["seq"])
        if seq < 1:
            raise ValueError("seq must be >= 1")
        raw_fields = raw.get("fields")
        fields_dict = dict(raw_fields) if isinstance(raw_fields, dict) else {}
        return cls(
            op_id=str(raw["op_id"]),
            seq=seq,
            entity_id=str(raw["entity_id"]),
            op_type=op_type,
            fields=fields_dict,
            updated_at=str(raw["updated_at"]),
            device_id=str(raw["device_id"]),
        )


@dataclass(frozen=True)
class FieldDiff:
    """Deterministic field-level diff entry for a conflicting entity."""

    field: str
    local_value: Any
    remote_value: Any
    chosen_value: Any
    requires_manual_resolution: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a COL-22 compliant field diff object."""
        return {
            "field": self.field,
            "local_value": self.local_value,
            "remote_value": self.remote_value,
            "chosen_value": self.chosen_value,
            "requires_manual_resolution": self.requires_manual_resolution,
        }


@dataclass(frozen=True)
class ConflictDiff:
    """Entity-level conflict diff payload suitable for desktop UI resolution."""

    entity_id: str
    policy: ConflictPolicy
    resolved_winner: str
    local_seq: int
    remote_seq: int
    field_diffs: list[FieldDiff]
    detected_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a COL-22 compliant conflict diff dictionary."""
        return {
            "entity_id": self.entity_id,
            "policy": self.policy.value,
            "resolved_winner": self.resolved_winner,
            "local_seq": self.local_seq,
            "remote_seq": self.remote_seq,
            "field_diffs": [diff.to_dict() for diff in self.field_diffs],
            "detected_at": self.detected_at,
        }


@dataclass(frozen=True)
class ReconciliationOutcome:
    """Result of deterministic delta reconciliation between local and remote ops."""

    merged_entities: dict[str, dict[str, Any]]
    deleted_entity_ids: list[str]
    push_ops: list[DeltaOperation]
    conflicts: list[ConflictDiff]
    unresolved_local_ops: list[DeltaOperation]


def _collapse_ops_by_entity(ops: list[DeltaOperation]) -> dict[str, DeltaOperation]:
    """Deterministically collapse a sequence of ops to the latest op per entity."""
    ordered = sorted(ops, key=lambda op: (op.entity_id, op.seq, op.op_id))
    collapsed: dict[str, DeltaOperation] = {}
    for op in ordered:
        prev = collapsed.get(op.entity_id)
        if prev is None or op.op_type == "delete" or prev.op_type == "delete":
            collapsed[op.entity_id] = op
        else:
            merged_fields = dict(prev.fields)
            merged_fields.update(op.fields)
            collapsed[op.entity_id] = DeltaOperation(
                op_id=op.op_id,
                seq=op.seq,
                entity_id=op.entity_id,
                op_type="upsert",
                fields=merged_fields,
                updated_at=op.updated_at,
                device_id=op.device_id,
            )
    return collapsed


def reconcile_deltas(
    local_ops: list[DeltaOperation],
    remote_ops: list[DeltaOperation],
    *,
    policy: ConflictPolicy = ConflictPolicy.MANUAL_DIFF,
) -> ReconciliationOutcome:
    """Deterministically reconcile local pending ops against remote deltas."""
    local_by_entity = _collapse_ops_by_entity(local_ops)
    remote_by_entity = _collapse_ops_by_entity(remote_ops)
    all_entity_ids = sorted(set(local_by_entity.keys()) | set(remote_by_entity.keys()))

    merged_entities: dict[str, dict[str, Any]] = {}
    deleted_entity_ids: list[str] = []
    push_ops: list[DeltaOperation] = []
    conflicts: list[ConflictDiff] = []
    unresolved_local_ops: list[DeltaOperation] = []
    detected_at = datetime.now(UTC).isoformat()

    for entity_id in all_entity_ids:
        local_op = local_by_entity.get(entity_id)
        remote_op = remote_by_entity.get(entity_id)

        if local_op is not None and remote_op is None:
            push_ops.append(local_op)
            if local_op.op_type == "delete":
                deleted_entity_ids.append(entity_id)
            else:
                merged_entities[entity_id] = dict(local_op.fields)
            continue

        if remote_op is not None and local_op is None:
            if remote_op.op_type == "delete":
                deleted_entity_ids.append(entity_id)
            else:
                merged_entities[entity_id] = dict(remote_op.fields)
            continue

        assert local_op is not None and remote_op is not None

        if local_op.op_type == "delete" and remote_op.op_type == "delete":
            deleted_entity_ids.append(entity_id)
            continue

        if local_op.op_type != remote_op.op_type:
            if policy is ConflictPolicy.LOCAL_WINS:
                chosen = local_op.op_type
                winner = "local"
                manual = False
                push_ops.append(local_op)
                if local_op.op_type == "delete":
                    deleted_entity_ids.append(entity_id)
                else:
                    merged_entities[entity_id] = dict(local_op.fields)
            elif policy is ConflictPolicy.REMOTE_WINS:
                chosen = remote_op.op_type
                winner = "remote"
                manual = False
                if remote_op.op_type == "delete":
                    deleted_entity_ids.append(entity_id)
                else:
                    merged_entities[entity_id] = dict(remote_op.fields)
            else:
                chosen = None
                winner = "manual_required"
                manual = True
                unresolved_local_ops.append(local_op)

            conflicts.append(
                ConflictDiff(
                    entity_id=entity_id,
                    policy=policy,
                    resolved_winner=winner,
                    local_seq=local_op.seq,
                    remote_seq=remote_op.seq,
                    field_diffs=[
                        FieldDiff(
                            field="__op_type__",
                            local_value=local_op.op_type,
                            remote_value=remote_op.op_type,
                            chosen_value=chosen,
                            requires_manual_resolution=manual,
                        )
                    ],
                    detected_at=detected_at,
                )
            )
            continue

        # Both are upserts: merge non-overlapping fields and diff divergent fields.
        all_fields = sorted(set(local_op.fields.keys()) | set(remote_op.fields.keys()))
        merged: dict[str, Any] = {}
        divergent_diffs: list[FieldDiff] = []

        for key in all_fields:
            in_local = key in local_op.fields
            in_remote = key in remote_op.fields
            if in_local and not in_remote:
                merged[key] = local_op.fields[key]
            elif in_remote and not in_local:
                merged[key] = remote_op.fields[key]
            else:
                lval = local_op.fields[key]
                rval = remote_op.fields[key]
                if lval == rval:
                    merged[key] = lval
                elif policy is ConflictPolicy.LOCAL_WINS:
                    merged[key] = lval
                    divergent_diffs.append(
                        FieldDiff(
                            field=key,
                            local_value=lval,
                            remote_value=rval,
                            chosen_value=lval,
                            requires_manual_resolution=False,
                        )
                    )
                elif policy is ConflictPolicy.REMOTE_WINS:
                    merged[key] = rval
                    divergent_diffs.append(
                        FieldDiff(
                            field=key,
                            local_value=lval,
                            remote_value=rval,
                            chosen_value=rval,
                            requires_manual_resolution=False,
                        )
                    )
                else:
                    merged[key] = lval
                    divergent_diffs.append(
                        FieldDiff(
                            field=key,
                            local_value=lval,
                            remote_value=rval,
                            chosen_value=None,
                            requires_manual_resolution=True,
                        )
                    )

        if not divergent_diffs:
            merged_entities[entity_id] = merged
            push_ops.append(
                DeltaOperation(
                    op_id=local_op.op_id,
                    seq=max(local_op.seq, remote_op.seq),
                    entity_id=entity_id,
                    op_type="upsert",
                    fields=merged,
                    updated_at=detected_at,
                    device_id=local_op.device_id,
                )
            )
            continue

        if policy is ConflictPolicy.LOCAL_WINS:
            winner = "local"
            merged_entities[entity_id] = merged
            push_ops.append(
                DeltaOperation(
                    op_id=local_op.op_id,
                    seq=max(local_op.seq, remote_op.seq),
                    entity_id=entity_id,
                    op_type="upsert",
                    fields=merged,
                    updated_at=detected_at,
                    device_id=local_op.device_id,
                )
            )
        elif policy is ConflictPolicy.REMOTE_WINS:
            winner = "remote"
            merged_entities[entity_id] = merged
        else:
            winner = "manual_required"
            unresolved_local_ops.append(local_op)

        conflicts.append(
            ConflictDiff(
                entity_id=entity_id,
                policy=policy,
                resolved_winner=winner,
                local_seq=local_op.seq,
                remote_seq=remote_op.seq,
                field_diffs=divergent_diffs,
                detected_at=detected_at,
            )
        )

    return ReconciliationOutcome(
        merged_entities=merged_entities,
        deleted_entity_ids=deleted_entity_ids,
        push_ops=push_ops,
        conflicts=conflicts,
        unresolved_local_ops=unresolved_local_ops,
    )


class SyncCircuitBreaker:
    """Circuit breaker protecting desktop sync from unresponsive remote endpoints."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_s <= 0:
            raise ValueError("recovery_timeout_s must be > 0")
        self._failure_threshold = failure_threshold
        self._recovery_timeout_s = recovery_timeout_s
        self._failure_count = 0
        self._state = CircuitState.CLOSED
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        """Return current circuit state, transitioning OPEN -> HALF_OPEN when cooled down."""
        if (
            self._state is CircuitState.OPEN
            and self._opened_at is not None
            and (time.monotonic() - self._opened_at) >= self._recovery_timeout_s
        ):
            self._state = CircuitState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        """Return consecutive failure count."""
        return self._failure_count

    def allow_request(self) -> bool:
        """Return True if a remote sync attempt is permitted."""
        return self.state is not CircuitState.OPEN

    def record_success(self) -> None:
        """Reset failure counters and close the circuit."""
        self._failure_count = 0
        self._opened_at = None
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        """Increment failure count and trip the circuit when threshold is reached."""
        self._failure_count += 1
        if self._failure_count >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()


@dataclass(frozen=True)
class SyncResult:
    """Outcome of a single DeltaSyncWorker reconciliation cycle."""

    status: str
    tenant_id: str
    device_id: str
    last_seq: int
    applied_remote_count: int
    pushed_local_count: int
    conflicts: list[ConflictDiff] = field(default_factory=list)
    degraded_fallback_ms: float = 0.0
    circuit_state: str = CircuitState.CLOSED.value

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a COL-22 compliant delta_sync_result dictionary."""
        return {
            "status": self.status,
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "last_seq": self.last_seq,
            "applied_remote_count": self.applied_remote_count,
            "pushed_local_count": self.pushed_local_count,
            "conflicts": [conflict.to_dict() for conflict in self.conflicts],
            "degraded_fallback_ms": round(self.degraded_fallback_ms, 3),
            "circuit_state": self.circuit_state,
        }


class DeltaSyncWorker:
    """Offline-first delta sync worker with circuit breaker and <500ms fallback."""

    MAX_DEGRADED_FALLBACK_S = 0.45

    def __init__(
        self,
        store: OfflineStore,
        tenant_id: str,
        device_id: str,
        *,
        remote_sync_url: str | None = None,
        air_gapped: bool = False,
        conflict_policy: ConflictPolicy = ConflictPolicy.MANUAL_DIFF,
        fallback_timeout_s: float = 0.35,
        circuit_breaker: SyncCircuitBreaker | None = None,
    ) -> None:
        if fallback_timeout_s <= 0 or fallback_timeout_s >= 0.5:
            raise ValueError("fallback_timeout_s must be in (0, 0.5) to satisfy <500ms [SES-2]")
        self._store = store
        self._tenant_id = tenant_id
        self._device_id = device_id
        self._remote_sync_url = remote_sync_url
        self._air_gapped = air_gapped
        self._conflict_policy = conflict_policy
        self._fallback_timeout_s = fallback_timeout_s
        self._circuit_breaker = (
            circuit_breaker if circuit_breaker is not None else SyncCircuitBreaker()
        )
        self._pending_conflicts: dict[str, ConflictDiff] = {}

    @property
    def circuit_breaker(self) -> SyncCircuitBreaker:
        """Return the active circuit breaker instance."""
        return self._circuit_breaker

    @property
    def pending_conflicts(self) -> dict[str, ConflictDiff]:
        """Return unresolved manual conflict diffs keyed by entity_id."""
        return dict(self._pending_conflicts)

    async def sync_once(
        self,
        *,
        remote_ops_override: list[DeltaOperation] | None = None,
        remote_seq_override: int | None = None,
    ) -> SyncResult:
        """Execute one sync cycle with deterministic reconciliation and <500ms fallback."""
        started = time.monotonic()
        state = self._store.get_sync_state(self._tenant_id, self._device_id)

        if self._air_gapped:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            return SyncResult(
                status="air_gapped",
                tenant_id=self._tenant_id,
                device_id=self._device_id,
                last_seq=state.last_seq,
                applied_remote_count=0,
                pushed_local_count=0,
                conflicts=[],
                degraded_fallback_ms=elapsed_ms,
                circuit_state=self._circuit_breaker.state.value,
            )

        local_ops = [DeltaOperation.from_dict(item) for item in state.pending_ops]

        if remote_ops_override is not None:
            remote_ops = list(remote_ops_override)
            server_seq = (
                remote_seq_override
                if remote_seq_override is not None
                else max([state.last_seq, *(op.seq for op in remote_ops)])
            )
            self._circuit_breaker.record_success()
            return self._apply_reconciliation(
                state_last_seq=state.last_seq,
                local_ops=local_ops,
                remote_ops=remote_ops,
                server_seq=server_seq,
                started=started,
            )

        if not self._remote_sync_url or not self._circuit_breaker.allow_request():
            elapsed_ms = (time.monotonic() - started) * 1000.0
            return SyncResult(
                status="degraded_offline",
                tenant_id=self._tenant_id,
                device_id=self._device_id,
                last_seq=state.last_seq,
                applied_remote_count=0,
                pushed_local_count=0,
                conflicts=[],
                degraded_fallback_ms=elapsed_ms,
                circuit_state=self._circuit_breaker.state.value,
            )

        request_body = {
            "tenant_id": self._tenant_id,
            "device_id": self._device_id,
            "last_seq": state.last_seq,
            "pending_ops": [op.to_dict() for op in local_ops],
        }
        timeout = aiohttp.ClientTimeout(total=self._fallback_timeout_s)
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(self._remote_sync_url, json=request_body) as resp:
                    if resp.status < 200 or resp.status >= 300:
                        self._circuit_breaker.record_failure()
                        elapsed_ms = (time.monotonic() - started) * 1000.0
                        return SyncResult(
                            status="degraded_offline",
                            tenant_id=self._tenant_id,
                            device_id=self._device_id,
                            last_seq=state.last_seq,
                            applied_remote_count=0,
                            pushed_local_count=0,
                            conflicts=[],
                            degraded_fallback_ms=elapsed_ms,
                            circuit_state=self._circuit_breaker.state.value,
                        )
                    body = await resp.json()
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError):
            self._circuit_breaker.record_failure()
            elapsed_ms = (time.monotonic() - started) * 1000.0
            return SyncResult(
                status="degraded_offline",
                tenant_id=self._tenant_id,
                device_id=self._device_id,
                last_seq=state.last_seq,
                applied_remote_count=0,
                pushed_local_count=0,
                conflicts=[],
                degraded_fallback_ms=elapsed_ms,
                circuit_state=self._circuit_breaker.state.value,
            )

        self._circuit_breaker.record_success()
        raw_remote_ops = body.get("remote_ops") if isinstance(body, dict) else None
        remote_ops_list = (
            [DeltaOperation.from_dict(item) for item in raw_remote_ops]
            if isinstance(raw_remote_ops, list)
            else []
        )
        raw_server_seq = body.get("server_seq") if isinstance(body, dict) else None
        server_seq = (
            int(raw_server_seq)
            if isinstance(raw_server_seq, int)
            else max([state.last_seq, *(op.seq for op in remote_ops_list)])
        )
        return self._apply_reconciliation(
            state_last_seq=state.last_seq,
            local_ops=local_ops,
            remote_ops=remote_ops_list,
            server_seq=server_seq,
            started=started,
        )

    def _apply_reconciliation(
        self,
        *,
        state_last_seq: int,
        local_ops: list[DeltaOperation],
        remote_ops: list[DeltaOperation],
        server_seq: int,
        started: float,
    ) -> SyncResult:
        outcome = reconcile_deltas(local_ops, remote_ops, policy=self._conflict_policy)
        new_last_seq = max(
            state_last_seq,
            server_seq,
            *(op.seq for op in local_ops),
            *(op.seq for op in remote_ops),
        )

        for entity_id, merged_fields in outcome.merged_entities.items():
            self._store.upsert_task(
                self._tenant_id,
                self._device_id,
                entity_id,
                merged_fields,
                enqueue_sync_op=False,
                seq=new_last_seq,
            )

        for entity_id in outcome.deleted_entity_ids:
            self._store.delete_task(
                self._tenant_id,
                self._device_id,
                entity_id,
                enqueue_sync_op=False,
                seq=new_last_seq,
            )

        remaining_pending = [op.to_dict() for op in outcome.unresolved_local_ops]
        self._store.save_sync_state(
            self._tenant_id,
            self._device_id,
            last_seq=new_last_seq,
            pending_ops=remaining_pending,
        )

        for conflict in outcome.conflicts:
            if conflict.resolved_winner == "manual_required":
                self._pending_conflicts[conflict.entity_id] = conflict

        has_manual_conflicts = any(
            c.resolved_winner == "manual_required" for c in outcome.conflicts
        )
        elapsed_ms = (time.monotonic() - started) * 1000.0
        return SyncResult(
            status="conflict_pending" if has_manual_conflicts else "synced",
            tenant_id=self._tenant_id,
            device_id=self._device_id,
            last_seq=new_last_seq,
            applied_remote_count=len(remote_ops),
            pushed_local_count=len(outcome.push_ops),
            conflicts=outcome.conflicts,
            degraded_fallback_ms=elapsed_ms,
            circuit_state=self._circuit_breaker.state.value,
        )

    def resolve_manual_conflict(
        self,
        entity_id: str,
        chosen_fields: dict[str, Any],
    ) -> bool:
        """Apply a user-chosen manual conflict resolution and clear its pending state."""
        if entity_id not in self._pending_conflicts:
            return False
        state = self._store.get_sync_state(self._tenant_id, self._device_id)
        next_seq = state.last_seq + 1
        self._store.upsert_task(
            self._tenant_id,
            self._device_id,
            entity_id,
            chosen_fields,
            enqueue_sync_op=False,
            seq=next_seq,
        )
        filtered_pending = [
            op for op in state.pending_ops if op.get("entity_id") != entity_id
        ]
        self._store.save_sync_state(
            self._tenant_id,
            self._device_id,
            last_seq=next_seq,
            pending_ops=filtered_pending,
        )
        del self._pending_conflicts[entity_id]
        return True
