"""Comprehensive tests for Production Batch 11 Feature R13-F12 (Typed MCP Server & Tool-Schema Contract)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch11.f12_typed_mcp_server import (
    F12_EVENT_TYPE,
    TypedMcpServerService,
)
from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
)

SIGNING_SECRET = "test-batch11-f12-signing-secret"
TENANT_A = "tenant-alpha"
TENANT_B = "tenant-beta"
ACTOR = "actor-ops-1"


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: TenantTokenBucketLimiter | None = None,
    circuit_breaker: TenantCircuitBreaker | None = None,
) -> tuple[TypedMcpServerService, Batch11SqliteDatabase, Batch11SharedRepository]:
    db = Batch11SqliteDatabase(tmp_path / "f12.sqlite3")
    shared = Batch11SharedRepository(db, signing_secret=SIGNING_SECRET)
    svc = TypedMcpServerService(
        db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return svc, db, shared


def _sample_schema() -> dict[str, object]:
    return {
        "type": "object",
        "properties": {
            "url": {"type": "string"},
            "retries": {"type": "integer"},
            "timeout_sec": {"type": "number"},
            "dry_run": {"type": "boolean"},
            "headers": {"type": "object"},
            "tags": {"type": "array"},
        },
        "required": ["url", "retries"],
        "additionalProperties": False,
    }


def test_schema_registration_crud_and_ledger_events(tmp_path: Path) -> None:
    svc, _db, shared = _make_service(tmp_path)

    created = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.fetch",
        schema_version="1.0.0",
        input_schema=_sample_schema(),
        required_capability="mcp.video.fetch",
        requires_hitl=False,
        depends_on=[],
    )
    assert created["id"].startswith("mcp_sch_")
    assert created["tenant_id"] == TENANT_A
    assert created["tool_name"] == "video.fetch"
    assert created["schema_version"] == "1.0.0"
    assert created["required_capability"] == "mcp.video.fetch"
    assert created["requires_hitl"] is False
    assert created["depends_on"] == []
    assert created["status"] == "active"
    assert created["version"] == 1
    assert len(created["audit_checksum"]) == 64

    fetched = svc.get_tool_schema(TENANT_A, created["id"])
    assert fetched["id"] == created["id"]
    assert len(svc.list_tool_schemas(TENANT_A)) == 1

    updated = svc.update_tool_schema(
        TENANT_A,
        ACTOR,
        created["id"],
        expected_version=1,
        required_capability="mcp.video.fetch.v2",
        requires_hitl=True,
        status="deprecated",
    )
    assert updated["version"] == 2
    assert updated["required_capability"] == "mcp.video.fetch.v2"
    assert updated["requires_hitl"] is True
    assert updated["status"] == "deprecated"

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_tool_schema(
            TENANT_A,
            ACTOR,
            created["id"],
            expected_version=1,
            status="active",
        )
    assert exc_info.value.current_version == 2

    usage = shared.list_usage(tenant_id=TENANT_A, feature_code="R13-F12")
    assert len(usage) == 2

    events = shared.list_cloudevents(tenant_id=TENANT_A, event_type=F12_EVENT_TYPE)
    assert len(events) == 2
    assert {e["specversion"] for e in events} == {"1.0"}


def test_idempotency_replay_and_payload_mismatch(tmp_path: Path) -> None:
    svc, _db, _shared = _make_service(tmp_path)

    first = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.transcode",
        schema_version="1.0.0",
        input_schema=_sample_schema(),
        required_capability="mcp.transcode",
        idempotency_key="idem-schema-001",
    )
    replay = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.transcode",
        schema_version="1.0.0",
        input_schema=_sample_schema(),
        required_capability="mcp.transcode",
        idempotency_key="idem-schema-001",
    )
    assert replay["id"] == first["id"]
    assert len(svc.list_tool_schemas(TENANT_A)) == 1

    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_tool_schema(
            TENANT_A,
            ACTOR,
            tool_name="video.transcode",
            schema_version="1.0.0",
            input_schema=_sample_schema(),
            required_capability="mcp.transcode.different",
            idempotency_key="idem-schema-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_dag_cycle_rejection_on_register_and_update(tmp_path: Path) -> None:
    svc, _db, _shared = _make_service(tmp_path)

    with pytest.raises(DomainValidationError) as self_exc:
        svc.register_tool_schema(
            TENANT_A,
            ACTOR,
            tool_name="tool.self",
            schema_version="1.0.0",
            input_schema={"properties": {}},
            required_capability="cap.self",
            depends_on=["tool.self"],
        )
    assert self_exc.value.code == "DAG_CYCLE_DETECTED"

    tool_a = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="tool.a",
        schema_version="1.0.0",
        input_schema={"properties": {}},
        required_capability="cap.a",
    )
    svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="tool.b",
        schema_version="1.0.0",
        input_schema={"properties": {}},
        required_capability="cap.b",
        depends_on=["tool.a"],
    )

    svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="tool.c",
        schema_version="1.0.0",
        input_schema={"properties": {}},
        required_capability="cap.c",
        depends_on=["tool.b"],
    )

    with pytest.raises(DomainValidationError) as cycle_exc:
        # Updating tool.a to depend on tool.c creates a cycle: a -> c -> b -> a
        svc.update_tool_schema(
            TENANT_A,
            ACTOR,
            tool_a["id"],
            expected_version=1,
            depends_on=["tool.c"],
        )
    assert cycle_exc.value.code == "DAG_CYCLE_DETECTED"


def test_strict_schema_validation_and_capability_token(tmp_path: Path) -> None:
    svc, _db, _shared = _make_service(tmp_path)
    schema = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.download",
        schema_version="1.0.0",
        input_schema=_sample_schema(),
        required_capability="mcp.download",
    )
    valid_token = svc.mint_capability_token(TENANT_A, "mcp.download")
    expected_token = (
        f"cap_{hmac_sha256_hex(SIGNING_SECRET, f'{TENANT_A}|mcp.download')}"
    )
    assert valid_token == expected_token

    # Missing required field
    with pytest.raises(DomainValidationError) as missing_exc:
        svc.invoke_tool(
            TENANT_A,
            ACTOR,
            schema["id"],
            arguments={"url": "https://example.com/v.mp4"},
            capability_token=valid_token,
        )
    assert missing_exc.value.code == "SCHEMA_VALIDATION_ERROR"

    # Boolean is NOT a valid integer
    with pytest.raises(DomainValidationError) as bool_exc:
        svc.invoke_tool(
            TENANT_A,
            ACTOR,
            schema["id"],
            arguments={"url": "https://example.com/v.mp4", "retries": True},
            capability_token=valid_token,
        )
    assert bool_exc.value.code == "SCHEMA_VALIDATION_ERROR"

    # Wrong type for string/number/boolean/object/array
    for bad_args in (
        {"url": 123, "retries": 1},
        {"url": "https://example.com", "retries": 1, "timeout_sec": "10"},
        {"url": "https://example.com", "retries": 1, "dry_run": 1},
        {"url": "https://example.com", "retries": 1, "headers": ["not-obj"]},
        {"url": "https://example.com", "retries": 1, "tags": {"not": "list"}},
    ):
        with pytest.raises(DomainValidationError):
            svc.invoke_tool(
                TENANT_A,
                ACTOR,
                schema["id"],
                arguments=bad_args,
                capability_token=valid_token,
            )

    # Unknown property rejected when additionalProperties is False
    with pytest.raises(DomainValidationError) as unknown_exc:
        svc.invoke_tool(
            TENANT_A,
            ACTOR,
            schema["id"],
            arguments={"url": "https://example.com", "retries": 2, "extra": "nope"},
            capability_token=valid_token,
        )
    assert unknown_exc.value.code == "SCHEMA_VALIDATION_ERROR"

    # Forged capability token rejected
    with pytest.raises(DomainValidationError) as cap_exc:
        svc.invoke_tool(
            TENANT_A,
            ACTOR,
            schema["id"],
            arguments={"url": "https://example.com/v.mp4", "retries": 2},
            capability_token="cap_" + "0" * 64,
        )
    assert cap_exc.value.code == "CAPABILITY_DENIED"

    # Cross-tenant minted token rejected
    other_tenant_token = svc.mint_capability_token(TENANT_B, "mcp.download")
    with pytest.raises(DomainValidationError) as cross_cap_exc:
        svc.invoke_tool(
            TENANT_A,
            ACTOR,
            schema["id"],
            arguments={"url": "https://example.com/v.mp4", "retries": 2},
            capability_token=other_tenant_token,
        )
    assert cross_cap_exc.value.code == "CAPABILITY_DENIED"

    # Valid auto-approved invocation
    inv = svc.invoke_tool(
        TENANT_A,
        ACTOR,
        schema["id"],
        arguments={
            "url": "https://example.com/v.mp4",
            "retries": 2,
            "timeout_sec": 12.5,
            "dry_run": False,
            "headers": {"X-Trace": "abc"},
            "tags": ["hd"],
        },
        capability_token=valid_token,
        idempotency_key="idem-inv-001",
    )
    assert inv["approval_status"] == "auto_approved"
    assert inv["status"] == "executed"
    assert inv["tool_schema_id"] == schema["id"]
    assert inv["version"] == 1

    # Idempotency replay on invoke
    inv_replay = svc.invoke_tool(
        TENANT_A,
        ACTOR,
        schema["id"],
        arguments={
            "url": "https://example.com/v.mp4",
            "retries": 2,
            "timeout_sec": 12.5,
            "dry_run": False,
            "headers": {"X-Trace": "abc"},
            "tags": ["hd"],
        },
        capability_token=valid_token,
        idempotency_key="idem-inv-001",
    )
    assert inv_replay["id"] == inv["id"]


def test_hitl_approval_state_machine_and_optimistic_lock(tmp_path: Path) -> None:
    svc, _db, _shared = _make_service(tmp_path)
    schema = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.purge",
        schema_version="1.0.0",
        input_schema={
            "properties": {"video_id": {"type": "string"}},
            "required": ["video_id"],
        },
        required_capability="mcp.purge",
        requires_hitl=True,
    )
    token = svc.mint_capability_token(TENANT_A, "mcp.purge")

    inv_approve = svc.invoke_tool(
        TENANT_A,
        ACTOR,
        schema["id"],
        arguments={"video_id": "vid-1"},
        capability_token=token,
    )
    assert inv_approve["approval_status"] == "pending_approval"
    assert inv_approve["status"] == "pending_approval"

    approved = svc.approve_invocation(
        TENANT_A,
        "reviewer-1",
        inv_approve["id"],
        expected_version=1,
        decision="approved",
    )
    assert approved["approval_status"] == "approved"
    assert approved["status"] == "executed"
    assert approved["version"] == 2

    # Stale version raises 409 OptimisticLockError
    with pytest.raises(OptimisticLockError) as lock_exc:
        svc.approve_invocation(
            TENANT_A,
            "reviewer-2",
            inv_approve["id"],
            expected_version=1,
            decision="rejected",
        )
    assert lock_exc.value.current_version == 2

    # Already-approved cannot transition again
    with pytest.raises(DomainValidationError) as state_exc:
        svc.approve_invocation(
            TENANT_A,
            "reviewer-2",
            inv_approve["id"],
            expected_version=2,
            decision="rejected",
        )
    assert state_exc.value.code == "INVALID_STATE_TRANSITION"

    # Reject path
    inv_reject = svc.invoke_tool(
        TENANT_A,
        ACTOR,
        schema["id"],
        arguments={"video_id": "vid-2"},
        capability_token=token,
    )
    rejected = svc.approve_invocation(
        TENANT_A,
        "reviewer-1",
        inv_reject["id"],
        expected_version=1,
        decision="rejected",
    )
    assert rejected["approval_status"] == "rejected"
    assert rejected["status"] == "rejected"
    assert rejected["version"] == 2


def test_cross_tenant_isolation_and_cascading_delete(tmp_path: Path) -> None:
    svc, db, _shared = _make_service(tmp_path)
    schema = svc.register_tool_schema(
        TENANT_A,
        ACTOR,
        tool_name="video.export",
        schema_version="1.0.0",
        input_schema={"properties": {"fmt": {"type": "string"}}},
        required_capability="mcp.export",
    )
    token = svc.mint_capability_token(TENANT_A, "mcp.export")
    inv = svc.invoke_tool(
        TENANT_A,
        ACTOR,
        schema["id"],
        arguments={"fmt": "mp4"},
        capability_token=token,
    )

    with pytest.raises(ResourceNotFoundError):
        svc.get_tool_schema(TENANT_B, schema["id"])
    assert svc.list_tool_schemas(TENANT_B) == []
    assert svc.list_invocations(TENANT_B) == []
    with pytest.raises(ResourceNotFoundError):
        svc.invoke_tool(
            TENANT_B,
            ACTOR,
            schema["id"],
            arguments={"fmt": "mp4"},
            capability_token=svc.mint_capability_token(TENANT_B, "mcp.export"),
        )
    with pytest.raises(ResourceNotFoundError):
        svc.approve_invocation(
            TENANT_B,
            ACTOR,
            inv["id"],
            expected_version=1,
            decision="approved",
        )

    deleted = svc.delete_tool_schema(
        TENANT_A,
        ACTOR,
        schema["id"],
        expected_version=1,
    )
    assert deleted["deleted"] is True

    with pytest.raises(ResourceNotFoundError):
        svc.get_tool_schema(TENANT_A, schema["id"])
    assert svc.list_invocations(TENANT_A, schema_id=schema["id"]) == []

    # Verify zero orphaned invocations remain in SQLite
    with db.connect() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM supervideodownloader_mcp_tool_invocations_f12 WHERE tool_schema_id = ?",
            (schema["id"],),
        ).fetchone()["cnt"]
    assert count == 0


def test_rate_limiter_and_circuit_breaker(tmp_path: Path) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=1.0, refill_per_second=0.1, clock=lambda: now[0]
    )
    svc_rl, _db, _shared = _make_service(tmp_path / "rl", rate_limiter=limiter)
    svc_rl.list_tool_schemas(TENANT_A)
    with pytest.raises(RateLimitExceededError) as rl_exc:
        svc_rl.list_tool_schemas(TENANT_A)
    assert rl_exc.value.retry_after_seconds >= 1

    cb_now = [200.0]
    breaker = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=lambda: cb_now[0],
    )
    svc_cb, _db2, _shared2 = _make_service(tmp_path / "cb", circuit_breaker=breaker)
    for _ in range(4):
        assert svc_cb.record_upstream_failure(TENANT_A) is False
    assert svc_cb.record_upstream_failure(TENANT_A) is True

    with pytest.raises(CircuitOpenError):
        svc_cb.list_tool_schemas(TENANT_A)

    # Other tenant unaffected
    assert svc_cb.list_tool_schemas(TENANT_B) == []
