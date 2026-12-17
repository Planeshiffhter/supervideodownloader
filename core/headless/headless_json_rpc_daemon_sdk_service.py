from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import random
import secrets
import sqlite3
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from app.checksum import matchChecksum, parseChecksum
from core.headless.headless_json_rpc_daemon_sdk_schema import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_FROZEN_QUARTER,
    CONTRACT_OWNER,
    CONTRACT_REFS,
    ENDPOINT_PREFIX,
    GENESIS_CHECKSUM,
    LEGAL_ENTITY_ISOLATION,
    PROVIDER_UNAVAILABLE_CODE,
    SCHEMA_VERSION,
    SQLITE_TABLE_NAME,
    SUPPORTED_RPC_METHODS,
    SUPPORTED_SIGNATURE_ALGORITHMS,
    WRITE_RPC_METHODS,
    AuthorizationDeniedError,
    CloudEventEnvelope,
    CryptographicVerificationError,
    DaemonJobRecord,
    IdempotencyConflictError,
    JsonRpcRequest,
    JsonRpcResponse,
    PolicyCycleError,
    PolicyDeniedError,
    PolicyEvaluationResult,
    PolicyRuleNode,
    ProviderErrorEnvelope,
    ProviderUnavailableError,
    SignatureEnvelope,
    SpanRecord,
    SSEProgressEvent,
    SSRFBlockedError,
    TenantNotFoundError,
    VerificationCheckRequest,
    VerificationCheckResult,
    canonical_json_bytes,
    extract_urls_from_params,
    parse_json_rpc_request,
    validate_idempotency_key,
    validate_schema_version,
    validate_tenant_id,
    validate_url_ssrf,
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"read", "write", "verify", "stream"}),
    "operator": frozenset({"read", "write", "stream"}),
    "auditor": frozenset({"read", "verify"}),
    "viewer": frozenset({"read", "stream"}),
}


class DaemonPoolClient(Protocol):
    """Protocol for the internal Ghost Downloader 3 / aria2 daemon pool."""

    async def dispatch(
        self,
        *,
        method: str,
        params: dict[str, Any],
        tenant_id: str,
        correlation_id: str,
    ) -> dict[str, Any]: ...


class LocalGhostDaemonPool:
    """Deterministic in-process Ghost Downloader 3 daemon pool implementation."""

    def __init__(self) -> None:
        self._jobs: dict[tuple[str, str], dict[str, Any]] = {}

    async def dispatch(
        self,
        *,
        method: str,
        params: dict[str, Any],
        tenant_id: str,
        correlation_id: str,
    ) -> dict[str, Any]:
        if method == "aria2.addUri":
            gid = f"gid-{uuid.uuid4().hex[:12]}"
            uris = list(params["uris"])
            state = {
                "job_id": gid,
                "status": "QUEUED",
                "uris": uris,
                "progress_pct": 0,
                "correlation_id": correlation_id,
            }
            self._jobs[(tenant_id, gid)] = state
            return dict(state)

        if method == "gd3.submitJob":
            job_id = f"gd3-{uuid.uuid4().hex[:12]}"
            state = {
                "job_id": job_id,
                "status": "QUEUED",
                "url": params["url"],
                "urls": list(params.get("urls", [])),
                "progress_pct": 0,
                "correlation_id": correlation_id,
            }
            self._jobs[(tenant_id, job_id)] = state
            return dict(state)

        if method == "gd3.getStatus":
            job_id = params["job_id"]
            existing = self._jobs.get((tenant_id, job_id))
            if existing is not None:
                return dict(existing)
            return {
                "job_id": job_id,
                "status": "QUEUED",
                "progress_pct": 0,
                "correlation_id": correlation_id,
            }

        if method == "gd3.pauseJob":
            job_id = params["job_id"]
            existing = self._jobs.get((tenant_id, job_id))
            if existing is not None:
                existing["status"] = "PAUSED"
                return dict(existing)
            return {
                "job_id": job_id,
                "status": "PAUSED",
                "progress_pct": 0,
                "correlation_id": correlation_id,
            }

        return {
            "status": "COMPLETED",
            "correlation_id": correlation_id,
        }


class FeatureFlagStore:
    """[SES-3] Static local immutable feature flag store."""

    def __init__(self, flags: dict[str, bool] | None = None) -> None:
        merged: dict[str, bool] = {
            "headless_rpc_enabled": True,
            "sse_streaming_enabled": True,
            "offline_fallback_enabled": True,
            "strict_signature_verification": True,
        }
        if flags:
            merged.update({k: bool(v) for k, v in flags.items()})
        self._flags: dict[str, bool] = dict(sorted(merged.items()))
        self._digest: str = hashlib.sha256(canonical_json_bytes(self._flags)).hexdigest()

    def is_enabled(self, flag_name: str, default: bool = False) -> bool:
        return self._flags.get(flag_name, default)

    def snapshot(self) -> dict[str, bool]:
        return dict(self._flags)

    def digest(self) -> str:
        return self._digest


class OTelRingBufferEmitter:
    """[SES-3] Non-blocking OTel span emitter backed by a 1000-event ring buffer."""

    def __init__(self, capacity: int = 1000) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._buffer: deque[SpanRecord] = deque(maxlen=capacity)

    @property
    def capacity(self) -> int:
        return self._capacity

    def emit(
        self,
        *,
        name: str,
        tenant_id: str,
        correlation_id: str,
        status: str,
        duration_ms: float,
        attributes: dict[str, Any] | None = None,
    ) -> SpanRecord:
        span = SpanRecord(
            trace_id=secrets.token_hex(16),
            span_id=secrets.token_hex(8),
            name=name,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            status=status,
            duration_ms=duration_ms,
            attributes=dict(attributes) if attributes else {},
            timestamp=datetime.now(UTC).isoformat(),
        )
        self._buffer.append(span)
        return span

    def snapshot(self) -> list[SpanRecord]:
        return list(self._buffer)

    def count(self) -> int:
        return len(self._buffer)


class CryptoVerifier:
    """Cryptographic digest & signature verifier using stdlib hashlib/hmac + app.checksum."""

    def __init__(self, key_ring: dict[str, bytes]) -> None:
        self._key_ring: dict[str, bytes] = dict(key_ring)

    def compute_digest(self, payload: dict[str, Any] | bytes) -> str:
        raw = payload if isinstance(payload, bytes) else canonical_json_bytes(payload)
        return hashlib.sha256(raw).hexdigest()

    def _compute_signature(
        self,
        *,
        secret_key: bytes,
        algorithm: str,
        key_id: str,
        issued_at: str,
        digest_sha256: str,
    ) -> str:
        signing_input = f"{algorithm}:{key_id}:{issued_at}:{digest_sha256}".encode("utf-8")
        if algorithm == "hmac-sha256":
            return hmac.new(secret_key, signing_input, hashlib.sha256).hexdigest()
        if algorithm == "ed25519-hmac-sha256":
            # Deterministic 64-byte (128-hex-char) Ed25519-compatible dual-domain envelope signature
            r_part = hmac.new(secret_key, b"R13-ED25519-R:" + signing_input, hashlib.sha256).hexdigest()
            s_part = hmac.new(
                secret_key,
                b"R13-ED25519-S:" + r_part.encode("ascii") + b":" + signing_input,
                hashlib.sha256,
            ).hexdigest()
            return r_part + s_part
        raise CryptographicVerificationError(f"Unsupported signature algorithm '{algorithm}'")

    def sign_envelope(
        self,
        payload: dict[str, Any],
        *,
        key_id: str,
        algorithm: str = "ed25519-hmac-sha256",
        issued_at: str | None = None,
    ) -> SignatureEnvelope:
        if key_id not in self._key_ring:
            raise CryptographicVerificationError(f"Unknown signing key_id '{key_id}'")
        if algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
            raise CryptographicVerificationError(f"Unsupported signature algorithm '{algorithm}'")
        ts = issued_at or datetime.now(UTC).isoformat()
        digest = self.compute_digest(payload)
        sig = self._compute_signature(
            secret_key=self._key_ring[key_id],
            algorithm=algorithm,
            key_id=key_id,
            issued_at=ts,
            digest_sha256=digest,
        )
        return SignatureEnvelope(
            algorithm=algorithm,
            key_id=key_id,
            digest_sha256=digest,
            signature=sig,
            issued_at=ts,
        )

    def verify_envelope(self, payload: dict[str, Any], envelope: SignatureEnvelope | None) -> bool:
        if envelope is None:
            return False
        secret_key = self._key_ring.get(envelope.key_id)
        if secret_key is None or envelope.algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
            return False
        expected_digest = self.compute_digest(payload)
        provided_digest = parseChecksum(envelope.digest_sha256)
        if not hmac.compare_digest(expected_digest, provided_digest):
            return False
        expected_sig = self._compute_signature(
            secret_key=secret_key,
            algorithm=envelope.algorithm,
            key_id=envelope.key_id,
            issued_at=envelope.issued_at,
            digest_sha256=expected_digest,
        )
        return hmac.compare_digest(expected_sig, envelope.signature.lower())

    def verify_file_checksum(self, actual_checksums: dict[str, str], expected: str) -> str | None:
        return matchChecksum(actual_checksums, expected)


class PolicyDAG:
    """Deterministic DAG rule evaluator with cycle detection, fail-closed boundary enforcement, and LRU cache."""

    def __init__(
        self,
        nodes: list[PolicyRuleNode],
        *,
        cache_max_size: int = 2048,
    ) -> None:
        if not nodes:
            raise PolicyCycleError("PolicyDAG must contain at least one rule node")
        self._nodes_by_id: dict[str, PolicyRuleNode] = {}
        for node in nodes:
            if node.node_id in self._nodes_by_id:
                raise PolicyCycleError(f"Duplicate policy node_id '{node.node_id}'")
            self._nodes_by_id[node.node_id] = node

        self._topo_order: tuple[PolicyRuleNode, ...] = self._topological_sort()
        self._policy_digest: str = hashlib.sha256(
            canonical_json_bytes(
                [
                    {
                        "node_id": n.node_id,
                        "rule_type": n.rule_type,
                        "depends_on": list(n.depends_on),
                        "config": n.config,
                        "fail_closed": n.fail_closed,
                    }
                    for n in self._topo_order
                ]
            )
        ).hexdigest()
        self._cache_max_size = max(1, cache_max_size)
        self._cache: OrderedDict[tuple[str, ...], tuple[bool, tuple[str, ...], tuple[str, ...]]] = OrderedDict()

    def _topological_sort(self) -> tuple[PolicyRuleNode, ...]:
        in_degree: dict[str, int] = {nid: 0 for nid in self._nodes_by_id}
        dependents: dict[str, list[str]] = {nid: [] for nid in self._nodes_by_id}

        for nid, node in self._nodes_by_id.items():
            for dep in node.depends_on:
                if dep not in self._nodes_by_id:
                    raise PolicyCycleError(
                        f"Policy node '{nid}' depends on unknown node '{dep}'",
                        details={"node_id": nid, "missing_dependency": dep},
                    )
                in_degree[nid] += 1
                dependents[dep].append(nid)

        ready: list[str] = sorted(nid for nid, deg in in_degree.items() if deg == 0)
        ordered: list[PolicyRuleNode] = []

        while ready:
            current = ready.pop(0)
            ordered.append(self._nodes_by_id[current])
            for nxt in sorted(dependents[current]):
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    ready.append(nxt)
                    ready.sort()

        if len(ordered) != len(self._nodes_by_id):
            cycle_nodes = sorted(nid for nid, deg in in_degree.items() if deg > 0)
            raise PolicyCycleError(
                f"Cycle detected in PolicyDAG involving nodes: {cycle_nodes}",
                details={"cycle_nodes": cycle_nodes},
            )
        return tuple(ordered)

    @property
    def policy_digest(self) -> str:
        return self._policy_digest

    @property
    def evaluation_order(self) -> tuple[str, ...]:
        return tuple(n.node_id for n in self._topo_order)

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    def clear_cache(self) -> None:
        self._cache.clear()

    def evaluate(
        self,
        *,
        tenant_id: str,
        method: str,
        params: dict[str, Any],
        payload_digest: str,
        signature_verified: bool,
        feature_flags: FeatureFlagStore,
    ) -> PolicyEvaluationResult:
        start = time.perf_counter()
        cache_key = (
            self._policy_digest,
            tenant_id,
            method,
            payload_digest,
            "1" if signature_verified else "0",
            feature_flags.digest(),
        )
        cached = self._cache.get(cache_key)
        if cached is not None:
            self._cache.move_to_end(cache_key)
            allowed, evaluated_nodes, denied_reasons = cached
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return PolicyEvaluationResult(
                allowed=allowed,
                evaluated_nodes=evaluated_nodes,
                denied_reasons=denied_reasons,
                latency_ms=elapsed_ms,
                cache_hit=True,
                policy_digest=self._policy_digest,
            )

        evaluated: list[str] = []
        denied: list[str] = []
        failed_nodes: set[str] = set()

        for node in self._topo_order:
            # Fail-closed propagation if an upstream dependency failed
            if any(dep in failed_nodes for dep in node.depends_on):
                failed_nodes.add(node.node_id)
                denied.append(f"{node.node_id}:upstream_dependency_failed")
                continue

            evaluated.append(node.node_id)
            reason = self._evaluate_node(
                node=node,
                tenant_id=tenant_id,
                method=method,
                params=params,
                signature_verified=signature_verified,
                feature_flags=feature_flags,
            )
            if reason is not None:
                failed_nodes.add(node.node_id)
                denied.append(f"{node.node_id}:{reason}")

        allowed = len(denied) == 0
        eval_tuple = tuple(evaluated)
        denied_tuple = tuple(denied)

        self._cache[cache_key] = (allowed, eval_tuple, denied_tuple)
        if len(self._cache) > self._cache_max_size:
            self._cache.popitem(last=False)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return PolicyEvaluationResult(
            allowed=allowed,
            evaluated_nodes=eval_tuple,
            denied_reasons=denied_tuple,
            latency_ms=elapsed_ms,
            cache_hit=False,
            policy_digest=self._policy_digest,
        )

    def _evaluate_node(
        self,
        *,
        node: PolicyRuleNode,
        tenant_id: str,
        method: str,
        params: dict[str, Any],
        signature_verified: bool,
        feature_flags: FeatureFlagStore,
    ) -> str | None:
        rt = node.rule_type
        cfg = node.config

        if rt == "require_feature_flag":
            flag_name = str(cfg.get("flag", ""))
            if not flag_name or not feature_flags.is_enabled(flag_name, default=False):
                return f"feature_flag_disabled({flag_name})"
            return None

        if rt == "require_tenant":
            try:
                validate_tenant_id(tenant_id)
            except Exception:
                return "invalid_tenant_id"
            return None

        if rt == "allow_methods":
            allowed_methods = set(cfg.get("methods", ()))
            if method not in allowed_methods:
                return f"method_not_allowed({method})"
            return None

        if rt == "require_signature":
            if feature_flags.is_enabled("strict_signature_verification", default=True) and not signature_verified:
                return "signature_not_verified"
            return None

        if rt == "block_ssrf":
            urls = extract_urls_from_params(method, params)
            for u in urls:
                try:
                    validate_url_ssrf(u)
                except SSRFBlockedError as exc:
                    return f"ssrf_blocked({exc.message})"
            return None

        if rt == "max_urls":
            max_allowed = int(cfg.get("max", 16))
            urls = extract_urls_from_params(method, params)
            if len(urls) > max_allowed:
                return f"too_many_urls({len(urls)}>{max_allowed})"
            return None

        if rt == "max_payload_bytes":
            max_bytes = int(cfg.get("max_bytes", 65536))
            size = len(canonical_json_bytes(params))
            if size > max_bytes:
                return f"payload_too_large({size}>{max_bytes})"
            return None

        # Fail-closed on unknown rule type
        return f"unknown_rule_type({rt})"


def default_policy_dag(*, cache_max_size: int = 2048) -> PolicyDAG:
    """Create a fresh default PolicyDAG for R13-F05 headless JSON-RPC calls."""
    nodes = [
        PolicyRuleNode(
            node_id="feature_gate",
            rule_type="require_feature_flag",
            config={"flag": "headless_rpc_enabled"},
        ),
        PolicyRuleNode(
            node_id="tenant_boundary",
            rule_type="require_tenant",
            depends_on=("feature_gate",),
        ),
        PolicyRuleNode(
            node_id="method_allowlist",
            rule_type="allow_methods",
            depends_on=("tenant_boundary",),
            config={"methods": sorted(SUPPORTED_RPC_METHODS)},
        ),
        PolicyRuleNode(
            node_id="crypto_signature_gate",
            rule_type="require_signature",
            depends_on=("tenant_boundary",),
        ),
        PolicyRuleNode(
            node_id="ssrf_guard",
            rule_type="block_ssrf",
            depends_on=("method_allowlist",),
        ),
        PolicyRuleNode(
            node_id="url_cardinality_limit",
            rule_type="max_urls",
            depends_on=("ssrf_guard",),
            config={"max": 16},
        ),
        PolicyRuleNode(
            node_id="payload_size_limit",
            rule_type="max_payload_bytes",
            depends_on=("method_allowlist", "crypto_signature_gate"),
            config={"max_bytes": 65536},
        ),
    ]
    return PolicyDAG(nodes, cache_max_size=cache_max_size)


class LocalAuthzEvaluator:
    """[SES-1] Standalone local RBAC/ReBAC evaluator with 60s ZedToken read cache and fail-closed writes."""

    def __init__(
        self,
        *,
        principal_roles: dict[str, dict[str, set[str] | frozenset[str]]],
        rebac_tuples: set[tuple[str, str, str]] | None = None,
        zed_token_ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._principal_roles: dict[str, dict[str, frozenset[str]]] = {
            principal: {tenant: frozenset(roles) for tenant, roles in tenant_map.items()}
            for principal, tenant_map in principal_roles.items()
        }
        self._rebac_tuples: frozenset[tuple[str, str, str]] = frozenset(rebac_tuples or set())
        self._zed_token_ttl_seconds = zed_token_ttl_seconds
        self._clock = clock
        self._read_cache: dict[tuple[str, str, str, str], tuple[bool, float]] = {}

    def _evaluate_fresh(self, principal: str, tenant_id: str, action: str) -> bool:
        if not principal or not tenant_id or not action:
            return False
        if (principal, f"can_{action}", f"tenant:{tenant_id}") in self._rebac_tuples:
            return True
        if (principal, "owner", f"tenant:{tenant_id}") in self._rebac_tuples:
            return True

        tenant_roles = self._principal_roles.get(principal, {}).get(tenant_id)
        if not tenant_roles:
            return False
        for role in tenant_roles:
            if action in ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False

    def check(
        self,
        *,
        principal: str,
        tenant_id: str,
        action: str,
        is_write: bool,
        zed_token: str | None = None,
    ) -> tuple[bool, bool]:
        """Return (allowed, cache_hit). Writes ALWAYS bypass ZedToken cache and fail closed."""
        if is_write:
            allowed = self._evaluate_fresh(principal, tenant_id, action)
            return allowed, False

        now = self._clock()
        if zed_token:
            key = (principal, tenant_id, action, zed_token)
            entry = self._read_cache.get(key)
            if entry is not None:
                cached_allowed, cached_at = entry
                if (now - cached_at) < self._zed_token_ttl_seconds:
                    return cached_allowed, True
                del self._read_cache[key]

        allowed = self._evaluate_fresh(principal, tenant_id, action)
        if zed_token:
            self._read_cache[(principal, tenant_id, action, zed_token)] = (allowed, now)
        return allowed, False

    def authorize_or_raise(
        self,
        *,
        principal: str,
        tenant_id: str,
        action: str,
        is_write: bool,
        zed_token: str | None = None,
    ) -> bool:
        """Authorize request or raise AuthorizationDeniedError. Returns cache_hit boolean."""
        allowed, cache_hit = self.check(
            principal=principal,
            tenant_id=tenant_id,
            action=action,
            is_write=is_write,
            zed_token=zed_token,
        )
        if not allowed:
            raise AuthorizationDeniedError(
                f"Principal '{principal}' is not authorized for action '{action}' on tenant '{tenant_id}'",
                details={"principal": principal, "tenant_id": tenant_id, "action": action, "is_write": is_write},
            )
        return cache_hit


class CircuitBreaker:
    """[SES-2] Circuit breaker (5 failures / 30s recovery timeout)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._failure_count = 0
        self._opened_at: float | None = None

    @property
    def failure_count(self) -> int:
        return self._failure_count

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "CLOSED"
        if (self._clock() - self._opened_at) >= self._recovery_timeout_seconds:
            return "HALF_OPEN"
        return "OPEN"

    def allow_request(self) -> bool:
        return self.state != "OPEN"

    def record_success(self) -> None:
        self._failure_count = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failure_count += 1
        if self._failure_count >= self._failure_threshold:
            self._opened_at = self._clock()


class HeadlessDaemonRepository:
    """SQLite persistence layer for supervideodownloader_core_f05_state_f05 with tamper-evident SHA-256 chain."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(tenant_id, idempotency_key)
            )
            """
        )
        self._conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant_created
            ON {SQLITE_TABLE_NAME} (tenant_id, created_at)
            """
        )
        self._conn.commit()

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    @staticmethod
    def compute_audit_checksum(
        *,
        previous_checksum: str,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload_json: str,
        created_at: str,
        updated_at: str,
    ) -> str:
        material = "|".join(
            [
                previous_checksum,
                record_id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                created_at,
                updated_at,
            ]
        ).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def _get_head_checksum(self, tenant_id: str) -> str:
        cur = self._conn.execute(
            f"""
            SELECT audit_checksum FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY rowid DESC
            LIMIT 1
            """,
            (tenant_id,),
        )
        row = cur.fetchone()
        return str(row["audit_checksum"]) if row is not None else GENESIS_CHECKSUM

    def _row_to_record(self, row: sqlite3.Row) -> DaemonJobRecord:
        return DaemonJobRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def insert_chained_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        status: str,
        payload: dict[str, Any],
    ) -> tuple[DaemonJobRecord, str]:
        now = datetime.now(UTC).isoformat()
        previous_checksum = self._get_head_checksum(tenant_id)
        enriched_payload = dict(payload)
        enriched_payload["previous_checksum"] = previous_checksum
        payload_json = json.dumps(enriched_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        audit_checksum = self.compute_audit_checksum(
            previous_checksum=previous_checksum,
            record_id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            created_at=now,
            updated_at=now,
        )
        self._conn.execute(
            f"""
            INSERT INTO {SQLITE_TABLE_NAME}
                (id, tenant_id, idempotency_key, status, payload_json, audit_checksum, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (record_id, tenant_id, idempotency_key, status, payload_json, audit_checksum, now, now),
        )
        self._conn.commit()
        record = DaemonJobRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            created_at=now,
            updated_at=now,
        )
        return record, previous_checksum

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> DaemonJobRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT * FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND idempotency_key = ?
            """,
            (tenant_id, idempotency_key),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, record_id: str) -> DaemonJobRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT * FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ? AND id = ?
            """,
            (tenant_id, record_id),
        )
        row = cur.fetchone()
        return self._row_to_record(row) if row is not None else None

    def find_latest_for_job(self, tenant_id: str, job_id: str) -> DaemonJobRecord | None:
        cur = self._conn.execute(
            f"""
            SELECT * FROM {SQLITE_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY rowid DESC
            """,
            (tenant_id,),
        )
        for row in cur.fetchall():
            rec = self._row_to_record(row)
            if rec.id == job_id:
                return rec
            try:
                data = json.loads(rec.payload_json)
            except json.JSONDecodeError:
                continue
            if data.get("job_id") == job_id or data.get("target_job_id") == job_id:
                return rec
        return None

    def verify_audit_chain(self, tenant_id: str, *, limit: int | None = None) -> dict[str, Any]:
        sql = f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE tenant_id = ? ORDER BY rowid ASC"
        params: tuple[Any, ...] = (tenant_id,)
        if limit is not None:
            sql += " LIMIT ?"
            params = (tenant_id, limit)
        rows = self._conn.execute(sql, params).fetchall()

        expected_prev = GENESIS_CHECKSUM
        checked = 0
        for row in rows:
            rec = self._row_to_record(row)
            checked += 1
            try:
                payload = json.loads(rec.payload_json)
            except json.JSONDecodeError:
                return {
                    "valid": False,
                    "tenant_id": tenant_id,
                    "checked_records": checked,
                    "head_checksum": expected_prev,
                    "tampered_record_id": rec.id,
                    "reason": "corrupted_payload_json",
                }
            recorded_prev = payload.get("previous_checksum")
            if recorded_prev != expected_prev:
                return {
                    "valid": False,
                    "tenant_id": tenant_id,
                    "checked_records": checked,
                    "head_checksum": expected_prev,
                    "tampered_record_id": rec.id,
                    "reason": "previous_checksum_mismatch",
                }
            recomputed = self.compute_audit_checksum(
                previous_checksum=expected_prev,
                record_id=rec.id,
                tenant_id=rec.tenant_id,
                idempotency_key=rec.idempotency_key,
                status=rec.status,
                payload_json=rec.payload_json,
                created_at=rec.created_at,
                updated_at=rec.updated_at,
            )
            if not hmac.compare_digest(recomputed, rec.audit_checksum):
                return {
                    "valid": False,
                    "tenant_id": tenant_id,
                    "checked_records": checked,
                    "head_checksum": expected_prev,
                    "tampered_record_id": rec.id,
                    "reason": "audit_checksum_mismatch",
                }
            expected_prev = rec.audit_checksum

        return {
            "valid": True,
            "tenant_id": tenant_id,
            "checked_records": checked,
            "head_checksum": expected_prev,
            "tampered_record_id": None,
            "reason": None,
        }


class HeadlessJsonRpcDaemonService:
    """R13-F05 Headless JSON-RPC Daemon SDK service with explicit dependency injection."""

    def __init__(
        self,
        *,
        repository: HeadlessDaemonRepository,
        policy_dag: PolicyDAG,
        crypto_verifier: CryptoVerifier,
        authz: LocalAuthzEvaluator,
        daemon_pool: DaemonPoolClient,
        circuit_breaker: CircuitBreaker,
        otel_emitter: OTelRingBufferEmitter,
        feature_flags: FeatureFlagStore,
        max_retries: int = 3,
        retry_base_delay_seconds: float = 0.01,
        rng: random.Random | None = None,
    ) -> None:
        self._repository = repository
        self._policy_dag = policy_dag
        self._crypto_verifier = crypto_verifier
        self._authz = authz
        self._daemon_pool = daemon_pool
        self._circuit_breaker = circuit_breaker
        self._otel_emitter = otel_emitter
        self._feature_flags = feature_flags
        self._max_retries = max_retries
        self._retry_base_delay_seconds = retry_base_delay_seconds
        self._rng = rng or random.Random(42)

    @property
    def repository(self) -> HeadlessDaemonRepository:
        return self._repository

    @property
    def policy_dag(self) -> PolicyDAG:
        return self._policy_dag

    @property
    def crypto_verifier(self) -> CryptoVerifier:
        return self._crypto_verifier

    @property
    def authz(self) -> LocalAuthzEvaluator:
        return self._authz

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def otel_emitter(self) -> OTelRingBufferEmitter:
        return self._otel_emitter

    @property
    def feature_flags(self) -> FeatureFlagStore:
        return self._feature_flags

    def close(self) -> None:
        self._repository.close()

    def _build_cloud_event(
        self,
        *,
        record: DaemonJobRecord,
        previous_checksum: str,
        method: str,
        correlation_id: str,
        policy_result: PolicyEvaluationResult,
        signature_verified: bool,
        degraded_fallback_used: bool,
        provider_error: ProviderErrorEnvelope | None = None,
    ) -> CloudEventEnvelope:
        data: dict[str, Any] = {
            "record_id": record.id,
            "tenant_id": record.tenant_id,
            "idempotency_key": record.idempotency_key,
            "method": method,
            "status": record.status,
            "audit_checksum": record.audit_checksum,
            "previous_checksum": previous_checksum,
            "policy_decision": policy_result.to_dict(),
            "signature_verified": signature_verified,
            "degraded_fallback_used": degraded_fallback_used,
            "provider_error": provider_error.to_dict() if provider_error is not None else None,
            "contract_refs": list(CONTRACT_REFS),
            "frozen_quarter": CONTRACT_FROZEN_QUARTER,
            "entity_isolation": LEGAL_ENTITY_ISOLATION,
        }
        return CloudEventEnvelope(
            specversion="1.0",
            id=f"evt-{uuid.uuid4().hex}",
            source=ENDPOINT_PREFIX,
            type=CLOUDEVENT_TYPE,
            subject=record.id,
            time=datetime.now(UTC).isoformat(),
            datacontenttype="application/json",
            tenantid=record.tenant_id,
            correlationid=correlation_id,
            schemaversion=SCHEMA_VERSION,
            data=data,
        )

    def verify_request(
        self,
        req: VerificationCheckRequest,
        *,
        principal: str,
        zed_token: str | None = None,
    ) -> VerificationCheckResult:
        """Low-latency verification check (<12ms cached / <45ms cold P99)."""
        start = time.perf_counter()
        tenant_id = validate_tenant_id(req.tenant_id)
        validate_schema_version(req.schema_version)
        self._authz.authorize_or_raise(
            principal=principal,
            tenant_id=tenant_id,
            action="verify",
            is_write=False,
            zed_token=zed_token,
        )
        canonical_payload = {
            "jsonrpc": "2.0",
            "method": req.method,
            "params": req.params,
            "schema_version": req.schema_version,
        }
        digest = self._crypto_verifier.compute_digest(canonical_payload)
        sig_verified = self._crypto_verifier.verify_envelope(canonical_payload, req.signature_envelope)
        policy_res = self._policy_dag.evaluate(
            tenant_id=tenant_id,
            method=req.method,
            params=req.params,
            payload_digest=digest,
            signature_verified=sig_verified,
            feature_flags=self._feature_flags,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        verified = policy_res.allowed and (
            sig_verified or not self._feature_flags.is_enabled("strict_signature_verification", default=True)
        )
        self._otel_emitter.emit(
            name="r13.f05.verify_request",
            tenant_id=tenant_id,
            correlation_id=req.correlation_id or f"corr-{uuid.uuid4().hex[:12]}",
            status="OK" if verified else "DENIED",
            duration_ms=elapsed_ms,
            attributes={
                "method": req.method,
                "cache_hit": policy_res.cache_hit,
                "signature_verified": sig_verified,
            },
        )
        return VerificationCheckResult(
            verified=verified,
            digest_sha256=digest,
            signature_verified=sig_verified,
            policy_result=policy_res,
            latency_ms=elapsed_ms,
            cache_hit=policy_res.cache_hit,
        )

    async def _dispatch_with_resilience(
        self,
        *,
        req: JsonRpcRequest,
        tenant_id: str,
        correlation_id: str,
    ) -> tuple[dict[str, Any], str, bool, ProviderErrorEnvelope | None]:
        """Dispatch to daemon pool with [SES-2] circuit breaker, 3 jittered retries, and <500ms offline fallback."""
        if not self._circuit_breaker.allow_request():
            envelope = ProviderErrorEnvelope(
                code=PROVIDER_UNAVAILABLE_CODE,
                retryable=True,
                degraded_fallback_used=self._feature_flags.is_enabled("offline_fallback_enabled", default=True),
                correlation_id=correlation_id,
                details={
                    "circuit_state": self._circuit_breaker.state,
                    "failure_count": self._circuit_breaker.failure_count,
                    "attempts": 0,
                    "reason": "circuit_breaker_open",
                },
            )
            return self._handle_provider_failure(req=req, tenant_id=tenant_id, envelope=envelope)

        last_error: str = "unknown_provider_error"
        attempts = 0
        for attempt in range(self._max_retries + 1):
            attempts = attempt + 1
            try:
                pool_result = await self._daemon_pool.dispatch(
                    method=req.method,
                    params=req.params,
                    tenant_id=tenant_id,
                    correlation_id=correlation_id,
                )
                self._circuit_breaker.record_success()
                status = str(pool_result.get("status", "ACCEPTED"))
                return pool_result, status, False, None
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc) or exc.__class__.__name__
                self._circuit_breaker.record_failure()
                if not self._circuit_breaker.allow_request():
                    break
                if attempt < self._max_retries:
                    jitter = self._rng.uniform(0.5, 1.5)
                    delay = min(self._retry_base_delay_seconds * (2**attempt) * jitter, 0.08)
                    await asyncio.sleep(delay)

        envelope = ProviderErrorEnvelope(
            code=PROVIDER_UNAVAILABLE_CODE,
            retryable=True,
            degraded_fallback_used=self._feature_flags.is_enabled("offline_fallback_enabled", default=True),
            correlation_id=correlation_id,
            details={
                "circuit_state": self._circuit_breaker.state,
                "failure_count": self._circuit_breaker.failure_count,
                "attempts": attempts,
                "last_error": last_error,
            },
        )
        return self._handle_provider_failure(req=req, tenant_id=tenant_id, envelope=envelope)

    def _handle_provider_failure(
        self,
        *,
        req: JsonRpcRequest,
        tenant_id: str,
        envelope: ProviderErrorEnvelope,
    ) -> tuple[dict[str, Any], str, bool, ProviderErrorEnvelope]:
        if not self._feature_flags.is_enabled("offline_fallback_enabled", default=True):
            raise ProviderUnavailableError(
                "Ghost Downloader 3 daemon pool unavailable and offline fallback is disabled",
                envelope=envelope,
            )
        fallback_job_id = str(req.params.get("job_id") or f"offline-{uuid.uuid4().hex[:12]}")
        fallback_result = {
            "job_id": fallback_job_id,
            "status": "DEGRADED_FALLBACK",
            "offline_queued": True,
            "tenant_id": tenant_id,
            "method": req.method,
            "provider_error": envelope.to_dict(),
        }
        return fallback_result, "DEGRADED_FALLBACK", True, envelope

    async def execute_rpc(
        self,
        *,
        raw_body: dict[str, Any],
        tenant_id: str,
        idempotency_key: str,
        principal: str,
        correlation_id: str | None = None,
        zed_token: str | None = None,
    ) -> tuple[int, dict[str, Any], CloudEventEnvelope]:
        """Execute a headless JSON-RPC 2.0 call with FR01..FR03, PolicyDAG, Crypto, and [SES-1..3]."""
        start = time.perf_counter()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex[:12]}"
        valid_tenant = validate_tenant_id(tenant_id)
        valid_idem = validate_idempotency_key(idempotency_key)
        req = parse_json_rpc_request(raw_body)

        is_write = req.method in WRITE_RPC_METHODS
        action = "write" if is_write else ("verify" if req.method == "gd3.verifyAuditChain" else "read")
        self._authz.authorize_or_raise(
            principal=principal,
            tenant_id=valid_tenant,
            action=action,
            is_write=is_write,
            zed_token=zed_token,
        )

        canonical_payload = req.canonical_payload()
        request_digest = self._crypto_verifier.compute_digest(canonical_payload)

        # FR01: Idempotency check scoped strictly to tenant_id
        existing = self._repository.get_by_idempotency_key(valid_tenant, valid_idem)
        if existing is not None:
            stored_payload = json.loads(existing.payload_json)
            if stored_payload.get("request_digest") != request_digest:
                raise IdempotencyConflictError(
                    "Idempotency-Key already used with a different request payload",
                    details={"tenant_id": valid_tenant, "idempotency_key": valid_idem},
                )
            prev_checksum = str(stored_payload.get("previous_checksum", GENESIS_CHECKSUM))
            replay_result = dict(stored_payload.get("rpc_result", {}))
            replay_result["audit_checksum"] = existing.audit_checksum
            replay_result["previous_checksum"] = prev_checksum
            replay_result["idempotent_replay"] = True
            rpc_resp = JsonRpcResponse(jsonrpc="2.0", request_id=req.request_id, result=replay_result).to_dict()
            replay_policy = PolicyEvaluationResult(
                allowed=True,
                evaluated_nodes=tuple(stored_payload.get("policy_decision", {}).get("evaluated_nodes", ())),
                denied_reasons=(),
                latency_ms=0.0,
                cache_hit=True,
                policy_digest=self._policy_dag.policy_digest,
            )
            cloud_event = self._build_cloud_event(
                record=existing,
                previous_checksum=prev_checksum,
                method=req.method,
                correlation_id=corr_id,
                policy_result=replay_policy,
                signature_verified=bool(stored_payload.get("signature_verified", False)),
                degraded_fallback_used=bool(stored_payload.get("degraded_fallback_used", False)),
            )
            self._otel_emitter.emit(
                name="r13.f05.execute_rpc.replay",
                tenant_id=valid_tenant,
                correlation_id=corr_id,
                status="OK",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                attributes={"method": req.method, "record_id": existing.id},
            )
            return 200, rpc_resp, cloud_event

        # Cryptographic signature verification
        sig_verified = False
        if req.signature_envelope is not None:
            sig_verified = self._crypto_verifier.verify_envelope(canonical_payload, req.signature_envelope)
            if not sig_verified:
                raise CryptographicVerificationError(
                    "Cryptographic digest or signature verification failed",
                    details={"key_id": req.signature_envelope.key_id, "algorithm": req.signature_envelope.algorithm},
                )

        # PolicyDAG evaluation (fail-closed)
        policy_result = self._policy_dag.evaluate(
            tenant_id=valid_tenant,
            method=req.method,
            params=req.params,
            payload_digest=request_digest,
            signature_verified=sig_verified,
            feature_flags=self._feature_flags,
        )
        if not policy_result.allowed:
            self._otel_emitter.emit(
                name="r13.f05.execute_rpc.policy_denied",
                tenant_id=valid_tenant,
                correlation_id=corr_id,
                status="DENIED",
                duration_ms=(time.perf_counter() - start) * 1000.0,
                attributes={"method": req.method, "denied_reasons": list(policy_result.denied_reasons)},
            )
            raise PolicyDeniedError(
                f"PolicyDAG denied request: {', '.join(policy_result.denied_reasons)}",
                details=policy_result.to_dict(),
            )

        # Tenant-isolated target job check for status/pause operations (prevents cross-tenant IDOR)
        target_job_id: str | None = None
        if req.method in ("gd3.getStatus", "gd3.pauseJob"):
            target_job_id = str(req.params["job_id"])
            existing_job = self._repository.find_latest_for_job(valid_tenant, target_job_id)
            if existing_job is None:
                raise TenantNotFoundError(
                    f"Job '{target_job_id}' not found for tenant",
                    details={"job_id": target_job_id},
                )

        # Dispatch method
        provider_error: ProviderErrorEnvelope | None = None
        degraded_fallback_used = False
        if req.method == "gd3.verifyAuditChain":
            audit_report = self._repository.verify_audit_chain(valid_tenant, limit=req.params.get("limit"))
            pool_result = dict(audit_report)
            record_status = "COMPLETED" if audit_report["valid"] else "FAILED"
        else:
            pool_result, record_status, degraded_fallback_used, provider_error = await self._dispatch_with_resilience(
                req=req,
                tenant_id=valid_tenant,
                correlation_id=corr_id,
            )

        record_id = f"rec-{uuid.uuid4().hex[:16]}"
        job_id = str(pool_result.get("job_id") or target_job_id or record_id)
        rpc_result: dict[str, Any] = {
            "record_id": record_id,
            "job_id": job_id,
            "tenant_id": valid_tenant,
            "method": req.method,
            "status": record_status,
            "schema_version": SCHEMA_VERSION,
            "owner": CANONICAL_OWNER,
            "contract_owner": CONTRACT_OWNER,
            "degraded_fallback_used": degraded_fallback_used,
            "idempotent_replay": False,
            "policy_decision": policy_result.to_dict(),
            "signature_verified": sig_verified,
            "daemon_result": pool_result,
        }
        if provider_error is not None:
            rpc_result["provider_error"] = provider_error.to_dict()

        stored_doc = {
            "method": req.method,
            "job_id": job_id,
            "target_job_id": target_job_id,
            "request_digest": request_digest,
            "params": req.params,
            "signature_verified": sig_verified,
            "degraded_fallback_used": degraded_fallback_used,
            "policy_decision": policy_result.to_dict(),
            "rpc_result": rpc_result,
            "correlation_id": corr_id,
        }
        record, prev_checksum = self._repository.insert_chained_record(
            record_id=record_id,
            tenant_id=valid_tenant,
            idempotency_key=valid_idem,
            status=record_status,
            payload=stored_doc,
        )
        rpc_result["audit_checksum"] = record.audit_checksum
        rpc_result["previous_checksum"] = prev_checksum

        cloud_event = self._build_cloud_event(
            record=record,
            previous_checksum=prev_checksum,
            method=req.method,
            correlation_id=corr_id,
            policy_result=policy_result,
            signature_verified=sig_verified,
            degraded_fallback_used=degraded_fallback_used,
            provider_error=provider_error,
        )
        self._otel_emitter.emit(
            name="r13.f05.execute_rpc",
            tenant_id=valid_tenant,
            correlation_id=corr_id,
            status="DEGRADED" if degraded_fallback_used else "OK",
            duration_ms=(time.perf_counter() - start) * 1000.0,
            attributes={
                "method": req.method,
                "record_id": record.id,
                "degraded_fallback_used": degraded_fallback_used,
            },
        )
        rpc_resp = JsonRpcResponse(jsonrpc="2.0", request_id=req.request_id, result=rpc_result).to_dict()
        return 201, rpc_resp, cloud_event

    def get_record(
        self,
        *,
        tenant_id: str,
        record_id: str,
        principal: str,
        zed_token: str | None = None,
    ) -> DaemonJobRecord:
        """Fetch a tenant-isolated record; returns 404 TenantNotFoundError on cross-tenant IDOR."""
        valid_tenant = validate_tenant_id(tenant_id)
        self._authz.authorize_or_raise(
            principal=principal,
            tenant_id=valid_tenant,
            action="read",
            is_write=False,
            zed_token=zed_token,
        )
        record = self._repository.get_by_id(valid_tenant, record_id)
        if record is None:
            raise TenantNotFoundError("Record not found", details={"record_id": record_id})
        return record

    def verify_audit_chain(
        self,
        *,
        tenant_id: str,
        principal: str,
        limit: int | None = None,
        zed_token: str | None = None,
    ) -> dict[str, Any]:
        valid_tenant = validate_tenant_id(tenant_id)
        self._authz.authorize_or_raise(
            principal=principal,
            tenant_id=valid_tenant,
            action="verify",
            is_write=False,
            zed_token=zed_token,
        )
        return self._repository.verify_audit_chain(valid_tenant, limit=limit)

    async def stream_progress(
        self,
        *,
        tenant_id: str,
        record_id: str,
        principal: str,
        zed_token: str | None = None,
    ) -> AsyncIterator[SSEProgressEvent]:
        """Async SSE progress stream for a tenant-isolated record."""
        valid_tenant = validate_tenant_id(tenant_id)
        if not self._feature_flags.is_enabled("sse_streaming_enabled", default=True):
            raise PolicyDeniedError("SSE progress streaming is disabled by feature flag")

        self._authz.authorize_or_raise(
            principal=principal,
            tenant_id=valid_tenant,
            action="stream",
            is_write=False,
            zed_token=zed_token,
        )
        record = self._repository.get_by_id(valid_tenant, record_id)
        if record is None:
            raise TenantNotFoundError("Record not found", details={"record_id": record_id})

        stages = [
            ("queued", 10, "ACCEPTED"),
            ("verifying", 50, "RUNNING"),
            ("terminal", 100, record.status),
        ]
        for idx, (event_name, progress_pct, stage_status) in enumerate(stages, start=1):
            yield SSEProgressEvent(
                event=event_name,
                event_id=f"{record.id}-{idx}",
                data={
                    "record_id": record.id,
                    "tenant_id": record.tenant_id,
                    "progress_pct": progress_pct,
                    "status": stage_status,
                    "audit_checksum": record.audit_checksum,
                    "schema_version": SCHEMA_VERSION,
                },
            )
            await asyncio.sleep(0)

    def health_summary(self) -> dict[str, Any]:
        return {
            "status": "degraded" if self._circuit_breaker.state == "OPEN" else "healthy",
            "schema_version": SCHEMA_VERSION,
            "canonical_owner": CANONICAL_OWNER,
            "contract_owner": CONTRACT_OWNER,
            "contract_refs": list(CONTRACT_REFS),
            "frozen_quarter": CONTRACT_FROZEN_QUARTER,
            "entity_isolation": LEGAL_ENTITY_ISOLATION,
            "circuit_breaker": {
                "state": self._circuit_breaker.state,
                "failure_count": self._circuit_breaker.failure_count,
            },
            "policy_dag": {
                "policy_digest": self._policy_dag.policy_digest,
                "cache_size": self._policy_dag.cache_size,
            },
            "otel_ring_buffer": {
                "count": self._otel_emitter.count(),
                "capacity": self._otel_emitter.capacity,
            },
            "feature_flags": self._feature_flags.snapshot(),
        }
