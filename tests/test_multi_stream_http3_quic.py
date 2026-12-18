from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import random
import resource
import sqlite3
import sys
import time
from dataclasses import asdict, is_dataclass, replace
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from core.multi_stream import multi_stream_http_3_quic_accelerator_adapter as adapter_mod
from core.multi_stream import multi_stream_http_3_quic_accelerator_schema as schema_mod
from core.multi_stream import multi_stream_http_3_quic_accelerator_service as service_mod

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR = REPO_ROOT / "contracts" / "own-18"
SAMPLE_BIN = REPO_ROOT / "tests" / "samples" / "youtube_video_header.bin"
API_BASE_PATH = "/api/v2/supervideodownloader/multi-stream-http-3-quic-accelerator"
STATE_TABLE_NAME = "supervideodownloader_core_f01_state_f01"


def _load_own18_client():
    client_path = CONTRACTS_DIR / "client.py"
    spec = importlib.util.spec_from_file_location("contracts_own18_client", client_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {client_path}"
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


own18_client = _load_own18_client()


def _principal(
    tenant_id: str = "tenant-a",
    principal_id: str = "user-a",
    roles: frozenset[str] = frozenset({"operator"}),
    zed_token: str | None = None,
) -> service_mod.Principal:
    return service_mod.Principal(
        principal_id=principal_id,
        tenant_id=tenant_id,
        roles=roles,
        zed_token=zed_token,
    )


def _auth_headers(
    tenant_id: str = "tenant-a",
    principal_id: str = "user-a",
    roles: str = "operator",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "X-Tenant-Id": tenant_id,
        "X-Principal-Id": principal_id,
        "X-Principal-Roles": roles,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    if correlation_id is not None:
        headers["X-Correlation-Id"] = correlation_id
    return headers


def _sample_request_payload(
    *,
    source_url: str = "https://cdn.example.com/media/stream.mp4",
    target_filename: str = "stream.mp4",
    stream_count: int = 4,
    total_bytes: int = 4096,
    checksum_algorithm: str = "sha256",
    nodes: list[dict[str, Any]] | None = None,
    email_extract_ref: dict[str, Any] | None = None,
    schema_version: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": schema_version or schema_mod.SCHEMA_VERSION,
        "source_url": source_url,
        "target_filename": target_filename,
        "stream_count": stream_count,
        "total_bytes": total_bytes,
        "checksum_algorithm": checksum_algorithm,
    }
    if nodes is not None:
        payload["nodes"] = nodes
    if email_extract_ref is not None:
        payload["email_extract_ref"] = email_extract_ref
    return payload


def _build_request_model(
    tenant_id: str = "tenant-a",
    idempotency_key: str = "idem-001",
    **kwargs: Any,
) -> schema_mod.AcceleratorRequest:
    payload = _sample_request_payload(**kwargs)
    return schema_mod.validate_request_payload(
        payload,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
    )


def _valid_email_extract_ref(tenant_id: str = "tenant-a") -> dict[str, Any]:
    sample_sha256 = hashlib.sha256(SAMPLE_BIN.read_bytes()).hexdigest()
    return {
        "schema_version": "contracts.email.extract.v1",
        "message_id": "msg-own18-0001",
        "tenant_id": tenant_id,
        "extracted_at_utc": "2026-12-15T12:00:00Z",
        "attachments": [
            {
                "filename": "youtube_video_header.bin",
                "source_url": "https://cdn.example.com/attachments/youtube_video_header.bin",
                "content_type": "application/octet-stream",
                "byte_size": 2600,
                "expected_checksum": sample_sha256,
                "checksum_algorithm": "sha256",
            }
        ],
    }


def _to_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if is_dataclass(obj):
        return asdict(obj)
    raise TypeError(f"Cannot convert {type(obj).__name__} to dict")


def _rss_bytes() -> int:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(usage)
    return int(usage) * 1024


class _SequencedPoolExecutor:
    """Deterministic pool executor callable that fails a fixed number of attempts then succeeds."""

    def __init__(self, fail_attempts: int = 0) -> None:
        self.fail_attempts = fail_attempts
        self.calls = 0

    async def __call__(
        self,
        plan: schema_mod.CompiledPlan,
        config: service_mod.ResilienceConfig,
    ) -> dict[str, Any]:
        self.calls += 1
        if self.calls <= self.fail_attempts:
            raise service_mod.PoolUnavailableError(
                f"pool unavailable on attempt {self.calls}",
                status_code=503,
            )
        return {
            "mode": "http3_quic_multistream",
            "plan_id": plan.plan_id,
            "protocol": str(plan.protocol),
            "streams_executed": len(plan.segments),
            "connect_timeout_ms": config.connect_timeout_ms,
        }


@pytest.fixture
def accelerator_service(tmp_path: Path):
    db_path = tmp_path / "f01_unit.sqlite3"
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(db_path=db_path)
    try:
        yield svc
    finally:
        svc.close()


@pytest.fixture
async def live_server(tmp_path: Path):
    db_path = tmp_path / "f01.sqlite3"
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(db_path=db_path)
    server = adapter_mod.AcceleratorHttpServer(service=svc, host="127.0.0.1", port=0)
    host, port = await server.start()
    try:
        yield (server, host, port, f"http://{host}:{port}")
    finally:
        await server.stop()
        svc.close()


# =============================================================================
# 1. Schema & DAG Compiler Tests
# =============================================================================


def test_compile_dag_deterministic_toposort_and_plan_checksum():
    compiler = schema_mod.DeterministicDagCompiler()
    nodes_canonical = [
        {"node_id": "n0", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 1023, "depends_on": []},
        {"node_id": "n1", "url": "https://cdn.example.com/a.mp4", "byte_start": 1024, "byte_end": 2047, "depends_on": ["n0"]},
        {"node_id": "n2", "url": "https://cdn.example.com/a.mp4", "byte_start": 2048, "byte_end": 3071, "depends_on": ["n0"]},
        {"node_id": "n3", "url": "https://cdn.example.com/a.mp4", "byte_start": 3072, "byte_end": 4095, "depends_on": ["n1", "n2"]},
    ]
    req_base = _build_request_model(nodes=nodes_canonical, total_bytes=4096, stream_count=4)
    plan_base = compiler.validate_and_compile(req_base)
    base_order = list(plan_base.topological_order)
    assert base_order[0] == "n0"
    assert base_order[-1] == "n3"
    assert set(base_order[1:3]) == {"n1", "n2"}
    assert len(plan_base.plan_checksum) == 64

    rng = random.Random(20261215)
    for _ in range(10):
        shuffled = list(nodes_canonical)
        rng.shuffle(shuffled)
        req_shuffled = _build_request_model(nodes=shuffled, total_bytes=4096, stream_count=4)
        plan_shuffled = compiler.validate_and_compile(req_shuffled)
        assert list(plan_shuffled.topological_order) == base_order
        assert plan_shuffled.plan_checksum == plan_base.plan_checksum


def test_compile_dag_auto_segmentation_when_nodes_omitted():
    compiler = schema_mod.DeterministicDagCompiler()
    req = _build_request_model(total_bytes=2600, stream_count=4, nodes=None)
    plan = compiler.validate_and_compile(req)
    assert len(plan.segments) == 4
    assert plan.segments[0].byte_start == 0
    assert plan.segments[-1].byte_end == 2599
    covered = 0
    prev_end = -1
    for seg in plan.segments:
        assert seg.byte_start == prev_end + 1
        assert seg.byte_end >= seg.byte_start
        covered += seg.byte_end - seg.byte_start + 1
        prev_end = seg.byte_end
    assert covered == 2600


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"schema_version": "999.0"},
        {"stream_count": 0},
        {"stream_count": 33},
        {"target_filename": "../etc/passwd"},
        {"target_filename": "nested/../../secret.bin"},
        {"checksum_algorithm": "crc32_unsupported"},
        {
            "nodes": [
                {
                    "node_id": "bad_range",
                    "url": "https://cdn.example.com/a.mp4",
                    "byte_start": 500,
                    "byte_end": 100,
                    "depends_on": [],
                }
            ]
        },
    ],
)
def test_schema_rejects_invalid_request_fields(bad_kwargs: dict[str, Any]):
    compiler = schema_mod.DeterministicDagCompiler()
    with pytest.raises(schema_mod.SchemaValidationError):
        req = _build_request_model(**bad_kwargs)
        compiler.validate_and_compile(req)


def test_dag_rejects_more_than_64_nodes():
    compiler = schema_mod.DeterministicDagCompiler()
    nodes = [
        {
            "node_id": f"n{i}",
            "url": "https://cdn.example.com/a.mp4",
            "byte_start": i * 10,
            "byte_end": (i * 10) + 9,
            "depends_on": [],
        }
        for i in range(65)
    ]
    with pytest.raises(schema_mod.DagComplexityError):
        req = _build_request_model(nodes=nodes, total_bytes=650, stream_count=4)
        compiler.validate_and_compile(req)


def test_dag_rejects_depth_greater_than_16():
    compiler = schema_mod.DeterministicDagCompiler()
    nodes = [
        {
            "node_id": f"d{i}",
            "url": "https://cdn.example.com/a.mp4",
            "byte_start": i * 10,
            "byte_end": (i * 10) + 9,
            "depends_on": [] if i == 0 else [f"d{i - 1}"],
        }
        for i in range(17)
    ]
    with pytest.raises(schema_mod.DagComplexityError):
        req = _build_request_model(nodes=nodes, total_bytes=170, stream_count=4)
        compiler.validate_and_compile(req)


@pytest.mark.parametrize(
    "bad_nodes",
    [
        # Self-loop
        [{"node_id": "a", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 9, "depends_on": ["a"]}],
        # 2-node cycle
        [
            {"node_id": "a", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 9, "depends_on": ["b"]},
            {"node_id": "b", "url": "https://cdn.example.com/a.mp4", "byte_start": 10, "byte_end": 19, "depends_on": ["a"]},
        ],
        # 3-node cycle
        [
            {"node_id": "a", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 9, "depends_on": ["c"]},
            {"node_id": "b", "url": "https://cdn.example.com/a.mp4", "byte_start": 10, "byte_end": 19, "depends_on": ["a"]},
            {"node_id": "c", "url": "https://cdn.example.com/a.mp4", "byte_start": 20, "byte_end": 29, "depends_on": ["b"]},
        ],
        # Missing dependency reference
        [{"node_id": "a", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 9, "depends_on": ["ghost"]}],
        # Duplicate node_id
        [
            {"node_id": "dup", "url": "https://cdn.example.com/a.mp4", "byte_start": 0, "byte_end": 9, "depends_on": []},
            {"node_id": "dup", "url": "https://cdn.example.com/a.mp4", "byte_start": 10, "byte_end": 19, "depends_on": []},
        ],
    ],
)
def test_dag_rejects_cycles_self_loops_missing_deps_and_duplicates(bad_nodes: list[dict[str, Any]]):
    compiler = schema_mod.DeterministicDagCompiler()
    with pytest.raises(schema_mod.DagComplexityError):
        req = _build_request_model(nodes=bad_nodes, total_bytes=100, stream_count=2)
        compiler.validate_and_compile(req)


# =============================================================================
# 2. Checksummed State Transitions & Real Binary Sample
# =============================================================================


async def test_verify_transition_chain_valid_and_detects_tampering(accelerator_service):
    principal = _principal("tenant-a")
    result = await accelerator_service.submit(
        principal=principal,
        raw_payload=_sample_request_payload(total_bytes=2600, stream_count=4),
        idempotency_key="chain-check-001",
    )
    job = accelerator_service.get_job(principal=principal, job_id=result.job_id)
    assert job is not None
    raw_transitions = job["payload"]["transitions"]
    assert len(raw_transitions) >= 4
    chain = [
        schema_mod.StateTransition(
            job_id=t["job_id"],
            tenant_id=t["tenant_id"],
            from_status=schema_mod.JobStatus(t["from_status"]) if t["from_status"] else None,
            to_status=schema_mod.JobStatus(t["to_status"]),
            sequence=t["sequence"],
            timestamp_utc=t["timestamp_utc"],
            payload_digest=t["payload_digest"],
            prev_checksum=t["prev_checksum"],
            audit_checksum=t["audit_checksum"],
            note=t.get("note", ""),
        )
        for t in raw_transitions
    ]
    assert schema_mod.verify_transition_chain(chain) is True

    # Tamper audit_checksum
    tampered_checksum = list(chain)
    tampered_checksum[-1] = replace(tampered_checksum[-1], audit_checksum="0" * 64)
    assert schema_mod.verify_transition_chain(tampered_checksum) is False

    # Tamper prev_checksum
    tampered_prev = list(chain)
    tampered_prev[-1] = replace(tampered_prev[-1], prev_checksum="f" * 64)
    assert schema_mod.verify_transition_chain(tampered_prev) is False

    # Tamper sequence
    tampered_seq = list(chain)
    tampered_seq[-1] = replace(tampered_seq[-1], sequence=tampered_seq[-1].sequence + 99)
    assert schema_mod.verify_transition_chain(tampered_seq) is False

    # Tamper payload_digest
    tampered_digest = list(chain)
    tampered_digest[-1] = replace(tampered_digest[-1], payload_digest="e" * 64)
    assert schema_mod.verify_transition_chain(tampered_digest) is False


def test_fsm_rejects_invalid_state_transitions():
    fsm = schema_mod.StateMachine()
    # COMPLETED -> RUNNING must raise StateTransitionError
    with pytest.raises(schema_mod.StateTransitionError):
        fsm.transition(
            job_id="job-1",
            tenant_id="tenant-a",
            from_status=schema_mod.JobStatus.COMPLETED,
            to_status=schema_mod.JobStatus.RUNNING,
            sequence=5,
            payload_json="{}",
        )

    # PENDING -> COMPLETED directly must raise StateTransitionError
    with pytest.raises(schema_mod.StateTransitionError):
        fsm.transition(
            job_id="job-1",
            tenant_id="tenant-a",
            from_status=schema_mod.JobStatus.PENDING,
            to_status=schema_mod.JobStatus.COMPLETED,
            sequence=1,
            payload_json="{}",
        )


async def test_verify_segment_file_real_youtube_video_header_sample(accelerator_service):
    assert SAMPLE_BIN.is_file(), f"Missing real sample binary: {SAMPLE_BIN}"
    raw_bytes = SAMPLE_BIN.read_bytes()
    assert len(raw_bytes) == 2600
    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    principal = _principal("tenant-a")
    submit_res = await accelerator_service.submit(
        principal=principal,
        raw_payload=_sample_request_payload(total_bytes=2600, stream_count=4, checksum_algorithm="sha256"),
        idempotency_key="sample-verify-001",
    )
    previous_checksum = submit_res.audit_checksum
    segment_id = submit_res.payload["plan"]["segments"][0]["segment_id"]

    checkpoint = await accelerator_service.verify_segment_file(
        principal=principal,
        job_id=submit_res.job_id,
        segment_id=segment_id,
        file_path=SAMPLE_BIN,
        expected_checksum=expected_sha256,
        algorithm="sha256",
    )
    assert checkpoint.bytes_verified == 2600
    assert checkpoint.segment_checksum == expected_sha256
    assert checkpoint.state_checksum != previous_checksum
    assert len(checkpoint.state_checksum) == 64

    # Mismatched checksum must be rejected
    wrong_sha256 = "0" * 64 if expected_sha256 != "0" * 64 else "1" * 64
    with pytest.raises(schema_mod.SchemaValidationError):
        await accelerator_service.verify_segment_file(
            principal=principal,
            job_id=submit_res.job_id,
            segment_id=segment_id,
            file_path=SAMPLE_BIN,
            expected_checksum=wrong_sha256,
            algorithm="sha256",
        )


# =============================================================================
# 3. FR01 Tenant Isolation, Idempotency & Concurrent Race Tests
# =============================================================================


async def test_idempotent_replay_same_tenant_returns_identical_job(accelerator_service):
    principal = _principal("tenant-a")
    payload = _sample_request_payload(total_bytes=4096, stream_count=4)
    first = await accelerator_service.submit(
        principal=principal,
        raw_payload=payload,
        idempotency_key="idem-same-tenant-001",
    )
    second = await accelerator_service.submit(
        principal=principal,
        raw_payload=payload,
        idempotency_key="idem-same-tenant-001",
    )
    assert first.idempotent_replay is False
    assert second.idempotent_replay is True
    assert second.job_id == first.job_id
    assert second.audit_checksum == first.audit_checksum


async def test_tenant_isolation_same_idempotency_key_creates_separate_jobs(accelerator_service):
    principal_a = _principal("tenant-a", "user-a")
    principal_b = _principal("tenant-b", "user-b")
    payload = _sample_request_payload(total_bytes=4096, stream_count=4)
    res_a = await accelerator_service.submit(
        principal=principal_a,
        raw_payload=payload,
        idempotency_key="shared-idem-key-001",
    )
    res_b = await accelerator_service.submit(
        principal=principal_b,
        raw_payload=payload,
        idempotency_key="shared-idem-key-001",
    )
    assert res_a.job_id != res_b.job_id
    assert res_a.idempotent_replay is False
    assert res_b.idempotent_replay is False
    assert accelerator_service.get_job(principal=principal_a, job_id=res_b.job_id) is None
    assert accelerator_service.get_job(principal=principal_b, job_id=res_a.job_id) is None


async def test_concurrent_submit_race_20_callers_single_row(tmp_path: Path):
    db_path = tmp_path / "race_f01.sqlite3"
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(db_path=db_path)
    try:
        principal = _principal("tenant-race")
        payload = _sample_request_payload(total_bytes=4096, stream_count=4)
        results = await asyncio.gather(
            *[
                svc.submit(
                    principal=principal,
                    raw_payload=payload,
                    idempotency_key="race-key-20",
                )
                for _ in range(20)
            ]
        )
        unique_job_ids = {r.job_id for r in results}
        assert len(unique_job_ids) == 1
        assert sum(1 for r in results if not r.idempotent_replay) == 1
        assert sum(1 for r in results if r.idempotent_replay) == 19
    finally:
        svc.close()

    conn = sqlite3.connect(db_path)
    try:
        row_count = conn.execute(
            f"SELECT COUNT(*) FROM {STATE_TABLE_NAME} WHERE tenant_id = ? AND idempotency_key = ?",
            ("tenant-race", "race-key-20"),
        ).fetchone()[0]
        assert row_count == 1
    finally:
        conn.close()


async def test_sqlite_schema_exact_columns_and_unique_constraint(tmp_path: Path):
    db_path = tmp_path / "schema_check.sqlite3"
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(db_path=db_path)
    try:
        await svc.submit(
            principal=_principal("tenant-schema"),
            raw_payload=_sample_request_payload(total_bytes=1024, stream_count=2),
            idempotency_key="k1",
        )
    finally:
        svc.close()

    conn = sqlite3.connect(db_path)
    try:
        cols = [row[1] for row in conn.execute(f"PRAGMA table_info({STATE_TABLE_NAME})").fetchall()]
        assert cols == [
            "id",
            "tenant_id",
            "idempotency_key",
            "status",
            "payload_json",
            "audit_checksum",
        ]

        unique_sets: list[tuple[str, ...]] = []
        for idx_row in conn.execute(f"PRAGMA index_list({STATE_TABLE_NAME})").fetchall():
            idx_name = idx_row[1]
            is_unique = bool(idx_row[2])
            if is_unique:
                idx_cols = tuple(
                    r[2] for r in conn.execute(f"PRAGMA index_info('{idx_name}')").fetchall()
                )
                unique_sets.append(idx_cols)
        assert ("tenant_id", "idempotency_key") in unique_sets
    finally:
        conn.close()


# =============================================================================
# 4. FR02 REST + SSE Live Loopback Integration
# =============================================================================


async def test_healthz_returns_200_with_schema_and_circuit_fields(live_server):
    _server, host, port, _base_url = live_server
    client = own18_client.AcceleratorClient(host=host, port=port)
    status, data = await client.healthz()
    assert status == 200
    assert data.get("status") in ("ok", "healthy", "degraded")
    assert data.get("schema_version") == schema_mod.SCHEMA_VERSION
    assert data.get("circuit_state") == "CLOSED"


async def test_rest_post_create_201_replay_200_and_get_200(live_server):
    _server, host, port, _base_url = live_server
    client = own18_client.AcceleratorClient(host=host, port=port)
    payload = _sample_request_payload(total_bytes=4096, stream_count=4)

    status1, _, body1 = await client.submit(
        tenant_id="tenant-a",
        principal_id="user-a",
        roles=["operator"],
        idempotency_key="http-idem-001",
        payload=payload,
    )
    assert status1 == 201
    assert body1["job_id"]
    assert body1["audit_checksum"]

    status2, _, body2 = await client.submit(
        tenant_id="tenant-a",
        principal_id="user-a",
        roles=["operator"],
        idempotency_key="http-idem-001",
        payload=payload,
    )
    assert status2 == 200
    assert body2["job_id"] == body1["job_id"]
    assert body2["audit_checksum"] == body1["audit_checksum"]

    get_status, fetched = await client.get_job(
        tenant_id="tenant-a",
        principal_id="user-a",
        roles=["viewer"],
        job_id=body1["job_id"],
    )
    assert get_status == 200
    assert fetched["job_id"] == body1["job_id"]
    assert fetched["audit_checksum"] == body1["audit_checksum"]


async def test_rest_sse_stream_emits_schema_valid_events(live_server):
    _server, _host, _port, base_url = live_server
    validator = own18_client.ContractValidator(CONTRACTS_DIR)
    payload = _sample_request_payload(total_bytes=4096, stream_count=4)
    headers = _auth_headers(tenant_id="tenant-a", idempotency_key="sse-idem-001")

    async with aiohttp.ClientSession() as session:
        async with session.post(f"{base_url}{API_BASE_PATH}", json=payload, headers=headers) as resp:
            assert resp.status == 201
            created = await resp.json()
            job_id = created["job_id"]

        stream_headers = _auth_headers(tenant_id="tenant-a", roles="viewer")
        async with session.get(
            f"{base_url}{API_BASE_PATH}/{job_id}/stream",
            headers=stream_headers,
        ) as sse_resp:
            assert sse_resp.status == 200
            assert "text/event-stream" in sse_resp.headers.get("Content-Type", "")
            raw_sse = await sse_resp.text()

    events: list[dict[str, Any]] = []
    for line in raw_sse.splitlines():
        if line.startswith("data:"):
            events.append(json.loads(line[len("data:") :].strip()))

    assert len(events) >= 3
    for event_obj in events:
        assert event_obj.get("event_type") == own18_client.SSE_EVENT_TYPE
        errors = validator.validate_event_payload(event_obj)
        assert errors == [], f"SSE event schema errors: {errors}"


# =============================================================================
# 5. [SES-1] Security — IDOR, SSRF & Authz/ReBAC Fuzzing
# =============================================================================


async def test_authz_missing_headers_401_viewer_write_403_tenant_mismatch_403(live_server):
    _server, _host, _port, base_url = live_server
    payload = _sample_request_payload(total_bytes=1024, stream_count=2)

    async with aiohttp.ClientSession() as session:
        # Missing auth headers -> 401
        async with session.post(
            f"{base_url}{API_BASE_PATH}",
            json=payload,
            headers={"Idempotency-Key": "no-auth-1"},
        ) as resp_401:
            assert resp_401.status == 401

        # Viewer attempting POST write -> 403
        viewer_headers = _auth_headers(tenant_id="tenant-a", roles="viewer", idempotency_key="viewer-write-1")
        async with session.post(
            f"{base_url}{API_BASE_PATH}",
            json=payload,
            headers=viewer_headers,
        ) as resp_viewer:
            assert resp_viewer.status == 403

    # Principal tenant mismatch -> 403 (fail-closed RebacEvaluator)
    evaluator = service_mod.RebacEvaluator()
    with pytest.raises(service_mod.AuthorizationError) as exc_info:
        evaluator.authorize(
            principal=_principal(tenant_id="tenant-b", roles=frozenset({"admin"})),
            action="write",
            target_tenant_id="tenant-a",
            resource_id="res-1",
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "OWN18_TENANT_MISMATCH"


async def test_idor_cross_tenant_get_and_stream_return_404(live_server):
    _server, _host, _port, base_url = live_server
    payload = _sample_request_payload(total_bytes=2048, stream_count=2)
    headers_a = _auth_headers(tenant_id="tenant-a", idempotency_key="idor-a-001")
    headers_b = _auth_headers(tenant_id="tenant-b", roles="operator")

    async with aiohttp.ClientSession() as session:
        async with session.post(f"{base_url}{API_BASE_PATH}", json=payload, headers=headers_a) as resp:
            assert resp.status == 201
            job_id = (await resp.json())["job_id"]

        # Cross-tenant GET -> 404 without leaking Tenant A data
        async with session.get(f"{base_url}{API_BASE_PATH}/{job_id}", headers=headers_b) as resp_get:
            assert resp_get.status == 404
            body_text = await resp_get.text()
            assert "tenant-a" not in body_text

        # Cross-tenant SSE stream -> 404
        async with session.get(f"{base_url}{API_BASE_PATH}/{job_id}/stream", headers=headers_b) as resp_sse:
            assert resp_sse.status == 404
            sse_text = await resp_sse.text()
            assert "tenant-a" not in sse_text


async def test_rebac_zedtoken_allow_deny_cache_and_fail_closed(tmp_path: Path):
    hook_calls: list[tuple[str, str, str | None]] = []
    decision_by_token: dict[str, bool | Exception] = {
        "zed-allow-1": True,
        "zed-deny-2": False,
        "zed-boom-3": RuntimeError("rebac backend unreachable"),
    }

    def rebac_hook(principal: service_mod.Principal, action: str, resource_id: str) -> bool:
        hook_calls.append((principal.tenant_id, action, principal.zed_token))
        outcome = decision_by_token[principal.zed_token or ""]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    evaluator = service_mod.RebacEvaluator(hook=rebac_hook, cache_ttl_s=60.0)
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=tmp_path / "rebac.sqlite3",
        rebac_evaluator=evaluator,
    )
    server = adapter_mod.AcceleratorHttpServer(service=svc, host="127.0.0.1", port=0)
    host, port = await server.start()
    base_url = f"http://{host}:{port}"
    try:
        payload = _sample_request_payload(total_bytes=1024, stream_count=2)
        async with aiohttp.ClientSession() as session:
            # Create job with zed-allow-1 (write is fail-closed, never cached)
            h1 = _auth_headers(tenant_id="tenant-a", idempotency_key="rebac-1", zed_token="zed-allow-1")
            async with session.post(f"{base_url}{API_BASE_PATH}", json=payload, headers=h1) as r1:
                assert r1.status == 201
                job_id = (await r1.json())["job_id"]
            assert len(hook_calls) == 1

            # First read with zed-allow-1 -> evaluates hook once and populates 60s read cache
            hr1 = _auth_headers(tenant_id="tenant-a", roles="viewer", zed_token="zed-allow-1")
            async with session.get(f"{base_url}{API_BASE_PATH}/{job_id}", headers=hr1) as g1:
                assert g1.status == 200
            assert len(hook_calls) == 2

            # Second read with same zed-allow-1 within 60s TTL -> read cache hit, hook NOT called again
            async with session.get(f"{base_url}{API_BASE_PATH}/{job_id}", headers=hr1) as g2:
                assert g2.status == 200
            assert len(hook_calls) == 2

            # Changed ZedToken (zed-deny-2) -> cache miss, re-evaluated and denied (403)
            h3 = _auth_headers(tenant_id="tenant-a", idempotency_key="rebac-3", zed_token="zed-deny-2")
            async with session.post(f"{base_url}{API_BASE_PATH}", json=payload, headers=h3) as r3:
                assert r3.status == 403
            assert len(hook_calls) == 3

            # Hook raises exception -> fails closed (403)
            h4 = _auth_headers(tenant_id="tenant-a", idempotency_key="rebac-4", zed_token="zed-boom-3")
            async with session.post(f"{base_url}{API_BASE_PATH}", json=payload, headers=h4) as r4:
                assert r4.status == 403
            assert len(hook_calls) == 4
    finally:
        await server.stop()
        svc.close()


SSRF_FORBIDDEN_URLS = [
    "http://127.0.0.1/x",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/x",
    "https://[::ffff:127.0.0.1]/x",
    "https://10.0.0.1/x",
    "https://192.168.1.1/x",
    "https://172.16.0.1/x",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/",
    "https://user:pass@cdn.example.com/a.mp4",
    "https://localhost/a.mp4",
]


@pytest.mark.parametrize("bad_url", SSRF_FORBIDDEN_URLS)
async def test_ssrf_fuzzing_blocks_forbidden_top_level_urls(accelerator_service, bad_url: str):
    with pytest.raises(service_mod.SsrfBlockedError):
        await accelerator_service.submit(
            principal=_principal("tenant-a"),
            raw_payload=_sample_request_payload(source_url=bad_url),
            idempotency_key=f"ssrf-top-{hashlib.sha256(bad_url.encode()).hexdigest()[:12]}",
        )


@pytest.mark.parametrize("bad_url", SSRF_FORBIDDEN_URLS)
async def test_ssrf_fuzzing_blocks_forbidden_nested_dag_node_urls(accelerator_service, bad_url: str):
    nodes = [
        {
            "node_id": "safe-node",
            "url": "https://cdn.example.com/ok.mp4",
            "byte_start": 0,
            "byte_end": 511,
            "depends_on": [],
        },
        {
            "node_id": "evil-node",
            "url": bad_url,
            "byte_start": 512,
            "byte_end": 1023,
            "depends_on": ["safe-node"],
        },
    ]
    with pytest.raises(service_mod.SsrfBlockedError):
        await accelerator_service.submit(
            principal=_principal("tenant-a"),
            raw_payload=_sample_request_payload(
                source_url="https://cdn.example.com/ok.mp4",
                nodes=nodes,
                total_bytes=1024,
                stream_count=2,
            ),
            idempotency_key=f"ssrf-node-{hashlib.sha256(bad_url.encode()).hexdigest()[:12]}",
        )


# =============================================================================
# 6. [SES-2] Resilience, Retries, Circuit Breaker & <500ms Offline Fallback
# =============================================================================


async def test_transient_pool_failure_retries_and_succeeds_without_fallback(tmp_path: Path):
    executor = _SequencedPoolExecutor(fail_attempts=2)
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=tmp_path / "retry_ok.sqlite3",
        pool_executor=executor,
    )
    try:
        res = await svc.submit(
            principal=_principal("tenant-a"),
            raw_payload=_sample_request_payload(total_bytes=2048, stream_count=2),
            idempotency_key="retry-transient-001",
        )
        assert executor.calls == 3
        assert res.degraded_fallback_used is False
        assert res.error_envelope is None
        assert res.status == schema_mod.JobStatus.COMPLETED
    finally:
        svc.close()


async def test_persistent_pool_failure_triggers_deterministic_offline_fallback_under_500ms(tmp_path: Path):
    validator = own18_client.ContractValidator(CONTRACTS_DIR)
    executor = _SequencedPoolExecutor(fail_attempts=99)
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=tmp_path / "fallback.sqlite3",
        pool_executor=executor,
    )
    try:
        t0 = time.perf_counter()
        res = await svc.submit(
            principal=_principal("tenant-a"),
            raw_payload=_sample_request_payload(total_bytes=2048, stream_count=2),
            idempotency_key="fallback-001",
            correlation_id="corr-fallback-001",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0, f"Offline fallback exceeded 500ms SLA: {elapsed_ms:.2f}ms"
        assert executor.calls == 4  # 1 initial attempt + 3 jittered retries
        assert res.degraded_fallback_used is True
        env = res.error_envelope
        assert env is not None
        assert env.code == own18_client.PROVIDER_UNAVAILABLE_CODE
        assert env.retryable is True
        assert env.degraded_fallback_used is True
        assert env.correlation_id == "corr-fallback-001"
        assert validator.validate_error_envelope(_to_dict(env)) == []
    finally:
        svc.close()


async def test_circuit_breaker_opens_after_5_failures_skips_pool_and_reports_open_on_healthz(tmp_path: Path):
    executor = _SequencedPoolExecutor(fail_attempts=999)
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=tmp_path / "cb.sqlite3",
        pool_executor=executor,
    )
    server = adapter_mod.AcceleratorHttpServer(service=svc, host="127.0.0.1", port=0)
    host, port = await server.start()
    base_url = f"http://{host}:{port}"
    try:
        payload = _sample_request_payload(total_bytes=1024, stream_count=2)
        async with aiohttp.ClientSession() as session:
            # Trigger 5 consecutive failing jobs to trip the circuit breaker
            for idx in range(5):
                headers = _auth_headers(tenant_id="tenant-a", idempotency_key=f"cb-fail-{idx}")
                async with session.post(
                    f"{base_url}{API_BASE_PATH}",
                    json=payload,
                    headers=headers,
                ) as resp:
                    assert resp.status == 201
                    body = await resp.json()
                    assert body["degraded_fallback_used"] is True

            calls_before_open = executor.calls

            # While OPEN, pool must be skipped immediately
            headers_open = _auth_headers(tenant_id="tenant-a", idempotency_key="cb-while-open")
            async with session.post(
                f"{base_url}{API_BASE_PATH}",
                json=payload,
                headers=headers_open,
            ) as resp_open:
                assert resp_open.status == 201
                body_open = await resp_open.json()
                assert body_open["degraded_fallback_used"] is True
            assert executor.calls == calls_before_open

            # /healthz must report OPEN state
            async with session.get(f"{base_url}/healthz") as health_resp:
                assert health_resp.status == 200
                health = await health_resp.json()
                assert health.get("circuit_state") == "OPEN"
    finally:
        await server.stop()
        svc.close()


# =============================================================================
# 7. [SES-3] Non-Blocking OTel Ring Buffer (R07) & Feature Flags (R16)
# =============================================================================


def test_otel_ring_buffer_bounds_at_1000_and_tracks_250_dropped():
    ring = service_mod.OtelRingBuffer(maxlen=1000)
    for i in range(1250):
        ring.emit(
            service_mod.OtelSpan(
                trace_id=f"trace-{i:04d}",
                span_id=f"span-{i:04d}",
                name="quic.segment.dispatch",
                target_service="R07",
                tenant_id="tenant-a",
                correlation_id=f"corr-{i}",
                duration_ms=0.5,
                status="OK",
                timestamp_utc="2026-12-15T12:00:00Z",
                attributes={"seq": i},
            )
        )
    snapshot = ring.snapshot()
    assert len(snapshot) == 1000
    assert ring.dropped_count == 250
    assert snapshot[0].attributes["seq"] == 250
    assert snapshot[-1].attributes["seq"] == 1249


def test_feature_flag_client_defaults_and_custom_override_evaluator():
    default_client = service_mod.FeatureFlagClient()
    assert default_client.get_bool("enable_http3_quic") is True
    assert default_client.get_bool("enable_deterministic_fallback") is True
    assert default_client.get_bool("nonexistent_flag_xyz", default=False) is False
    assert default_client.get_bool("nonexistent_flag_xyz", default=True) is True

    overrides = {"enable_http3_quic": False, "custom_canary_flag": True}
    custom_client = service_mod.FeatureFlagClient(
        evaluator=lambda flag, tenant_id: overrides.get(flag)
    )
    assert custom_client.get_bool("enable_http3_quic", tenant_id="tenant-a") is False
    assert custom_client.get_bool("custom_canary_flag", tenant_id="tenant-a") is True


# =============================================================================
# 8. [SES-4] OWN-18 Contract Tests
# =============================================================================


def test_own18_contract_files_validate_with_contract_validator():
    openapi_path = CONTRACTS_DIR / own18_client.OPENAPI_FILENAME
    email_schema_path = CONTRACTS_DIR / own18_client.EMAIL_EXTRACT_SCHEMA_FILENAME
    event_schema_path = CONTRACTS_DIR / own18_client.SSE_EVENT_SCHEMA_FILENAME

    assert openapi_path.is_file()
    assert email_schema_path.is_file()
    assert event_schema_path.is_file()

    validator = own18_client.ContractValidator(CONTRACTS_DIR)
    assert validator.validate_openapi_spec() == []

    valid_email_ref = _valid_email_extract_ref()
    assert validator.validate_email_extract_payload(valid_email_ref) == []

    sample_event = {
        "event_id": "evt-001",
        "event_type": own18_client.SSE_EVENT_TYPE,
        "schema_version": schema_mod.SCHEMA_VERSION,
        "job_id": "job-001",
        "tenant_id": "tenant-a",
        "status": "COMPLETED",
        "sequence": 0,
        "audit_checksum": "a" * 64,
        "progress_pct": 100.0,
        "degraded_fallback_used": False,
        "correlation_id": "corr-001",
        "timestamp_utc": "2026-12-15T12:00:00Z",
        "data": {"bytes_transferred": 2600},
    }
    assert validator.validate_event_payload(sample_event) == []


async def test_email_extract_ref_accepted_when_valid_and_rejected_when_malformed(accelerator_service):
    validator = own18_client.ContractValidator(CONTRACTS_DIR)
    valid_ref = _valid_email_extract_ref(tenant_id="tenant-a")
    assert validator.validate_email_extract_payload(valid_ref) == []

    principal = _principal("tenant-a")
    res = await accelerator_service.submit(
        principal=principal,
        raw_payload=_sample_request_payload(
            total_bytes=2600,
            stream_count=2,
            email_extract_ref=valid_ref,
        ),
        idempotency_key="email-ref-valid-001",
    )
    assert res.job_id
    assert res.status == schema_mod.JobStatus.COMPLETED

    malformed_ref = {
        "schema_version": "contracts.email.extract.v1",
        "message_id": "",
        "tenant_id": "tenant-a",
        "extracted_at_utc": "not-a-timestamp",
        "attachments": [],
    }
    assert len(validator.validate_email_extract_payload(malformed_ref)) > 0

    with pytest.raises(schema_mod.SchemaValidationError):
        await accelerator_service.submit(
            principal=principal,
            raw_payload=_sample_request_payload(
                total_bytes=2600,
                stream_count=2,
                email_extract_ref=malformed_ref,
            ),
            idempotency_key="email-ref-invalid-001",
        )


# =============================================================================
# 9. SLA Benchmark Test
# =============================================================================


async def test_sla_control_latency_throughput_fallback_and_rss_memory(tmp_path: Path):
    svc = service_mod.MultiStreamHttp3QuicAcceleratorService(db_path=tmp_path / "sla.sqlite3")
    principal = _principal("tenant-sla")
    payload = _sample_request_payload(total_bytes=4096, stream_count=4)
    latencies_ms: list[float] = []
    iterations = 200
    try:
        await svc.submit(principal=principal, raw_payload=payload, idempotency_key="warmup")

        t_start = time.perf_counter()
        for _ in range(iterations):
            op_start = time.perf_counter()
            res = await svc.submit(
                principal=principal,
                raw_payload=payload,
                idempotency_key="warmup",
            )
            assert res.idempotent_replay is True
            latencies_ms.append((time.perf_counter() - op_start) * 1000.0)
        total_elapsed_s = time.perf_counter() - t_start
    finally:
        svc.close()

    latencies_ms.sort()
    p95_index = min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))
    p95_ms = latencies_ms[p95_index]
    throughput_ops_sec = iterations / max(total_elapsed_s, 1e-9)

    assert p95_ms < 180.0, f"Control P95 latency {p95_ms:.2f}ms exceeded 180ms SLA"
    assert throughput_ops_sec >= 500.0, f"Control throughput {throughput_ops_sec:.1f} ops/sec below 500 ops/sec SLA"

    # Degraded fallback latency (< 500ms)
    failing_svc = service_mod.MultiStreamHttp3QuicAcceleratorService(
        db_path=tmp_path / "sla_fallback.sqlite3",
        pool_executor=_SequencedPoolExecutor(fail_attempts=99),
    )
    try:
        fb_start = time.perf_counter()
        fb_res = await failing_svc.submit(
            principal=principal,
            raw_payload=payload,
            idempotency_key="sla-fallback-1",
        )
        fb_ms = (time.perf_counter() - fb_start) * 1000.0
        assert fb_res.degraded_fallback_used is True
        assert fb_ms < 500.0, f"Degraded fallback latency {fb_ms:.2f}ms exceeded 500ms SLA"
    finally:
        failing_svc.close()

    # RSS memory <= 1.2 GB
    max_rss_bytes = int(1.2 * 1024 * 1024 * 1024)
    current_rss = _rss_bytes()
    assert current_rss <= max_rss_bytes, f"RSS memory {current_rss} bytes exceeded 1.2 GB SLA"


# =============================================================================
# 10. Adapter Error Paths, Store CAS, Circuit Half-Open & Obfuscated SSRF Tests
# =============================================================================


async def test_http_adapter_error_paths_and_method_enforcement(live_server):
    _server, host, port, base_url = live_server
    headers = _auth_headers(tenant_id="tenant-a", idempotency_key="err-path-1")

    async with aiohttp.ClientSession() as session:
        # 405 on GET to POST-only endpoint
        async with session.get(f"{base_url}{API_BASE_PATH}", headers=headers) as r_405:
            assert r_405.status == 405

        # 405 on POST to GET job and GET stream
        async with session.post(f"{base_url}{API_BASE_PATH}/job-x", headers=headers) as r_405_job:
            assert r_405_job.status == 405
        async with session.post(f"{base_url}{API_BASE_PATH}/job-x/stream", headers=headers) as r_405_sse:
            assert r_405_sse.status == 405

        # 404 on unknown route
        async with session.get(f"{base_url}/api/v2/unknown-route") as r_404:
            assert r_404.status == 404

        # 400 on missing Idempotency-Key
        no_idem = _auth_headers(tenant_id="tenant-a", idempotency_key=None)
        async with session.post(f"{base_url}{API_BASE_PATH}", json=_sample_request_payload(), headers=no_idem) as r_no_idem:
            assert r_no_idem.status == 400
            assert (await r_no_idem.json())["code"] == "OWN18_MISSING_IDEMPOTENCY_KEY"

        # 400 on malformed JSON & non-object JSON
        async with session.post(f"{base_url}{API_BASE_PATH}", data=b"{not-json", headers=headers) as r_bad_json:
            assert r_bad_json.status == 400
            assert (await r_bad_json.json())["code"] == "OWN18_INVALID_JSON"

        async with session.post(f"{base_url}{API_BASE_PATH}", json=["not-an-object"], headers=headers) as r_list_json:
            assert r_list_json.status == 400
            assert (await r_list_json.json())["code"] == "OWN18_INVALID_JSON"

        # 422 on schema validation error
        async with session.post(
            f"{base_url}{API_BASE_PATH}",
            json=_sample_request_payload(schema_version="bad-v99"),
            headers=headers,
        ) as r_422:
            assert r_422.status == 422

        # 400 on SSRF error over HTTP
        async with session.post(
            f"{base_url}{API_BASE_PATH}",
            json=_sample_request_payload(source_url="https://169.254.169.254/latest/meta-data/"),
            headers=_auth_headers(tenant_id="tenant-a", idempotency_key="ssrf-http-1"),
        ) as r_ssrf:
            assert r_ssrf.status == 400
            assert (await r_ssrf.json())["code"] == "OWN18_SSRF_BLOCKED"

        # 401 on GET job and GET stream without auth headers
        async with session.get(f"{base_url}{API_BASE_PATH}/job-x") as r_get_401:
            assert r_get_401.status == 401
        async with session.get(f"{base_url}{API_BASE_PATH}/job-x/stream") as r_sse_401:
            assert r_sse_401.status == 401

    # Raw HTTP malformed request line and chunked POST body
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(b"BADREQUESTLINE\r\n\r\n")
        await writer.drain()
        raw_resp = await reader.read(4096)
        assert b"400 Bad Request" in raw_resp
    finally:
        writer.close()
        await writer.wait_closed()

    chunk_payload = json.dumps(_sample_request_payload()).encode("utf-8")
    chunk_hex = f"{len(chunk_payload):x}".encode("ascii")
    reader2, writer2 = await asyncio.open_connection(host, port)
    try:
        req_bytes = (
            f"POST {API_BASE_PATH} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "X-Tenant-Id: tenant-chunked\r\n"
            "X-Principal-Id: user-chunked\r\n"
            "X-Principal-Roles: operator\r\n"
            "Idempotency-Key: chunked-idem-1\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
        ).encode("latin-1") + chunk_hex + b"\r\n" + chunk_payload + b"\r\n0\r\n\r\n"
        writer2.write(req_bytes)
        await writer2.drain()
        raw_chunk_resp = await reader2.read(8192)
        assert b"201 Created" in raw_chunk_resp
    finally:
        writer2.close()
        await writer2.wait_closed()


def test_ssrf_guard_obfuscated_ips_and_allowlist():
    guard = service_mod.SsrfGuard(allow_private_hosts=frozenset({"internal-mirror.local"}))
    guard.validate_url("https://internal-mirror.local/video.mp4")

    obfuscated_bad = [
        "",
        "https://cdn.example.com/bad\nline",
        "https://2130706433/loopback-int",
        "https://0x7f.0.0.1/loopback-hex",
        "https://0177.0.0.1/loopback-octal",
        "https://127.1/short-loopback",
        "https://127.0.1/three-part-loopback",
        "https://100.64.0.1/cgnat",
        "https://0.0.0.0/unspecified",
        "https://[2002:7f00:0001::1]/sixtofour-loopback",
        "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/teredo",
        "https://host.internal/meta",
        "https://metadata.google.internal/computeMetadata/v1/",
    ]
    for bad in obfuscated_bad:
        with pytest.raises(service_mod.SsrfBlockedError):
            guard.validate_url(bad)


def test_circuit_breaker_half_open_recovery_and_health_probe():
    cb = service_mod.CircuitBreaker(
        failure_threshold=2,
        recovery_timeout_s=0.01,
        healthz_probe_interval_s=0.01,
    )
    assert cb.allow_request() is True
    cb.record_failure()
    cb.record_failure()
    assert cb.state == service_mod.CircuitState.OPEN
    assert cb.allow_request() is False

    time.sleep(0.02)
    assert cb.allow_request() is True
    assert cb.state == service_mod.CircuitState.HALF_OPEN

    cb.record_success()
    assert cb.state == service_mod.CircuitState.CLOSED

    probe_info = cb.probe_health(probe_fn=lambda: True)
    assert probe_info["state"] == "CLOSED"


def test_state_store_cas_conflict_list_by_tenant_and_helpers(tmp_path: Path):
    store = service_mod.StateStore(tmp_path / "cas.sqlite3")
    try:
        rec = schema_mod.JobRecord(
            id="job-cas-1",
            tenant_id="tenant-a",
            idempotency_key="cas-key-1",
            status=schema_mod.JobStatus.PENDING,
            payload_json="{}",
            audit_checksum="a" * 64,
        )
        saved, created = store.insert_if_absent(rec)
        assert created is True
        assert saved.to_dict()["id"] == "job-cas-1"

        # CAS mismatch raises ConcurrentStateError
        with pytest.raises(service_mod.ConcurrentStateError):
            store.update_state(
                tenant_id="tenant-a",
                job_id="job-cas-1",
                expected_checksum="b" * 64,
                new_status=schema_mod.JobStatus.VALIDATED,
                new_payload_json="{}",
                new_audit_checksum="c" * 64,
            )

        listed = store.list_by_tenant("tenant-a", limit=10)
        assert len(listed) == 1
        assert store.list_by_tenant("tenant-b", limit=10) == []
    finally:
        store.close()

    # Schema and flag/otel helpers
    flags = service_mod.FeatureFlagClient(
        evaluator=lambda _k, _t: (_ for _ in ()).throw(RuntimeError("boom")),
        overrides={"max_stream_count": 16},
    )
    assert flags.get_int("max_stream_count", default=8) == 16
    assert flags.get_int("bad_int", default=7) == 7

    span = service_mod.OtelSpan(
        trace_id="t1",
        span_id="s1",
        name="op",
        target_service="R07",
        tenant_id="tenant-a",
        correlation_id="c1",
        duration_ms=1.0,
        status="OK",
        timestamp_utc="2026-12-15T12:00:00Z",
        attributes={"k": "v"},
    )
    assert span.to_dict()["target_service"] == "R07"
    assert schema_mod.verify_transition_chain([]) is True
    req = _build_request_model()
    assert req.to_dict()["schema_version"] == schema_mod.SCHEMA_VERSION


async def test_email_extract_ref_blocks_ssrf_and_cross_tenant_injection(accelerator_service):
    principal = _principal("tenant-a")

    # Cross-tenant tenant_id in email_extract_ref -> rejected
    cross_tenant_ref = _valid_email_extract_ref(tenant_id="tenant-b")
    with pytest.raises(schema_mod.SchemaValidationError):
        await accelerator_service.submit(
            principal=principal,
            raw_payload=_sample_request_payload(email_extract_ref=cross_tenant_ref),
            idempotency_key="email-cross-tenant-1",
        )

    # SSRF URL inside email_extract_ref attachment -> blocked
    ssrf_ref = _valid_email_extract_ref(tenant_id="tenant-a")
    ssrf_ref["attachments"][0]["source_url"] = "https://169.254.169.254/latest/meta-data/"
    with pytest.raises(service_mod.SsrfBlockedError):
        await accelerator_service.submit(
            principal=principal,
            raw_payload=_sample_request_payload(email_extract_ref=ssrf_ref),
            idempotency_key="email-ssrf-1",
        )
