"""Comprehensive pytest suite for Feature R13-F19: Zero-Friction Importer & Interactive Templates."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from ux.onboarding.zero_friction_importer_interactive_templates_adapter import (
    CLOUDEVENT_TYPE,
    CONTRACT_TIER,
    CONTRACT_VERSION,
    ENDPOINT_PATH,
    FALLBACK_BUDGET_MS,
    FEATURE_ID,
    LCP_BUDGET_MS,
    OFFLINE_TEMPLATE_CATALOG,
    OTEL_RING_BUFFER_SIZE,
    OWNER_ID,
    OWNERSHIP_ROLE,
    SERVICE_APP_KEY,
    SQLITE_TABLE,
    AuthContext,
    AuthorizationError,
    AuthzBackendUnavailableError,
    CircuitBreaker,
    CircuitState,
    FeatureFlags,
    ImportFormat,
    InvalidTransitionError,
    OnboardingAction,
    OnboardingProgressStore,
    OnboardingState,
    OTelSpanEmitter,
    Permission,
    ProviderUnavailableError,
    RBACAuthorizer,
    SSRFValidationError,
    TemplateRegistryClient,
    ValidationError,
    ZeroFrictionImporter,
    ZeroFrictionOnboardingService,
    create_onboarding_app,
    instantiate_template,
    resolve_fsm_transition,
    sanitize_and_validate_url,
    verify_audit_chain,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = (
    REPO_ROOT
    / "contracts"
    / "core-unique"
    / "com.aether.r13.zero_friction_importer_interactive_templates.v1.schema.json"
)
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    principal_id: str = "user-1",
    role: str = "operator",
    idem_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Principal-Id": principal_id,
        "X-Role": role,
    }
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    if correlation_id is not None:
        headers["X-Correlation-Id"] = correlation_id
    return headers


def _validate_cloudevent_against_contract(event: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate emitted CloudEvent fields against Core-Unique schema rules."""
    for req in schema["required"]:
        assert req in event, f"Missing required CloudEvent key: {req}"
    assert event["specversion"] == "1.0"
    assert event["source"] == ENDPOINT_PATH
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["datacontenttype"] == "application/json"
    assert event["contractversion"] == CONTRACT_VERSION

    data = event["data"]
    for req in schema["properties"]["data"]["required"]:
        assert req in data, f"Missing required data key: {req}"
    assert data["status"] in schema["$defs"]["OnboardingState"]["enum"]
    assert SHA256_RE.match(data["audit_checksum"])
    lcp = data["lcp_metadata"]
    assert lcp["lcp_budget_ms"] == LCP_BUDGET_MS
    assert 1 <= lcp["estimated_lcp_ms"] <= LCP_BUDGET_MS


# ---------------------------------------------------------------------------
# 1. Core-Unique Schema & Contract Verification
# ---------------------------------------------------------------------------


def test_core_unique_schema_contract_metadata() -> None:
    assert SCHEMA_PATH.exists(), f"Schema missing at {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    meta = schema["x-aether-contract"]
    assert meta["feature_id"] == FEATURE_ID
    assert meta["owner"] == OWNER_ID
    assert meta["ownership_role"] == OWNERSHIP_ROLE
    assert meta["tier"] == CONTRACT_TIER
    assert meta["contract_version"] == CONTRACT_VERSION
    assert meta["endpoint"] == ENDPOINT_PATH
    assert meta["sqlite_entity"] == SQLITE_TABLE
    assert meta["sla"]["lcp_budget_ms"] == LCP_BUDGET_MS
    assert meta["sla"]["degraded_fallback_budget_ms"] == FALLBACK_BUDGET_MS
    assert schema["properties"]["type"]["const"] == CLOUDEVENT_TYPE


# ---------------------------------------------------------------------------
# 2. URL Sanitization & SSRF Validation (No SSRFValidationError inside ValueError)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://downloads.example.com/file.zip",
        "javascript:alert(1)",
        "gopher://example.com:70/1",
        "https://user:secret@example.com/video.mp4",
        "http://127.0.0.1/admin",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/secret",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.10/cgnat",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://localhost:8080/api",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://db.corp.internal/dump.sql",
        "https://printer.local/status",
        "https://example.com/bad\r\nHeader: injected",
        "https://example.com:99999/bad-port",
        "https:///no-host",
    ],
)
def test_ssrf_blocks_unsafe_urls_without_valueerror_context(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError) as exc_info:
        sanitize_and_validate_url(bad_url)
    # Verify SSRFValidationError is never chained inside an `except ValueError:` block
    assert exc_info.value.__context__ is None


def test_ssrf_dns_resolver_blocks_private_resolution_and_allows_public() -> None:
    def private_dns(_host: str) -> list[str]:
        return ["10.20.30.40"]

    with pytest.raises(SSRFValidationError) as exc_info:
        sanitize_and_validate_url("https://rebind.example.com/a.mp4", dns_resolver=private_dns)
    assert exc_info.value.__context__ is None

    def public_dns(_host: str) -> list[str]:
        return ["93.184.216.34"]

    normalized = sanitize_and_validate_url(
        "  HTTPS://Example.COM:443/media/clip.mp4?hd=1#frag  ",
        dns_resolver=public_dns,
    )
    assert normalized == "https://example.com/media/clip.mp4?hd=1"


# ---------------------------------------------------------------------------
# 3. Zero-Friction Importer: IDM .ef2, aria2 .input, Bookmark HTML, JSON, CSV
# ---------------------------------------------------------------------------


def test_importer_idm_ef2_parsing_and_ssrf_filtering() -> None:
    ef2 = "\n".join(
        [
            "<",
            "https://cdn.example.com/datasets/shard01.tar.gz",
            "referer: https://cdn.example.com/index.html",
            "user-agent: SuperVideoDownloader/4.5",
            "out: shard01.tar.gz",
            "dir: /data/shards",
            "checksum: sha256=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "description: Primary shard",
            ">",
            "<",
            "http://169.254.169.254/latest/meta-data/",
            ">",
        ]
    )
    importer = ZeroFrictionImporter()
    assert importer.detect_format(ef2) == ImportFormat.IDM_EF2

    result = importer.parse(ef2)
    assert result.source_format == ImportFormat.IDM_EF2
    assert len(result.accepted_items) == 1
    assert len(result.rejected_items) == 1
    assert result.rejected_items[0].reason == "SSRF_BLOCKED"

    item = result.accepted_items[0]
    assert item.url == "https://cdn.example.com/datasets/shard01.tar.gz"
    assert item.filename == "shard01.tar.gz"
    assert item.folder == "/data/shards"
    assert dict(item.headers)["referer"] == "https://cdn.example.com/index.html"
    assert item.checksum_algorithm == "sha256"
    assert SHA256_RE.match(result.import_digest)


def test_importer_aria2_input_parsing_and_deduplication() -> None:
    aria2 = "\n".join(
        [
            "# aria2 batch queue",
            "https://mirror1.example.com/video.mkv\thttps://mirror2.example.com/video.mkv",
            "  dir=/media/4k",
            "  out=movie.mkv",
            "  split=16",
            "  header=Authorization: Bearer demo-token",
            "  checksum=sha-256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "https://mirror1.example.com/video.mkv",
            "http://127.0.0.1:9000/secret.bin",
        ]
    )
    importer = ZeroFrictionImporter()
    assert importer.detect_format(aria2) == ImportFormat.ARIA2_INPUT

    result = importer.parse(aria2)
    assert len(result.accepted_items) == 1
    assert result.duplicate_count == 1
    assert len(result.rejected_items) == 1
    assert result.settings["split"] == "16"
    assert result.accepted_items[0].filename == "movie.mkv"
    assert result.accepted_items[0].checksum_algorithm == "sha256"


def test_importer_bookmark_html_parsing() -> None:
    html = """<!DOCTYPE NETSCAPE-Bookmark-file-1>
    <DL><p>
      <DT><H3>4K Streams</H3>
      <DL><p>
        <DT><A HREF="https://media.example.com/live/master.m3u8" ADD_DATE="1700000000">Live Master</A>
        <DT><A HREF="javascript:void(0)">Unsafe JS</A>
        <DT><A HREF="http://localhost:3000/dev">Local Dev</A>
      </DL><p>
    </DL><p>
    """
    importer = ZeroFrictionImporter()
    assert importer.detect_format(html) == ImportFormat.BOOKMARK_HTML

    result = importer.parse(html)
    assert len(result.accepted_items) == 1
    assert len(result.rejected_items) == 2
    assert result.accepted_items[0].folder == "4K Streams"
    assert result.accepted_items[0].filename == "Live Master"


def test_importer_json_and_csv_and_feature_flags() -> None:
    json_payload = json.dumps(
        {
            "settings": {"max_concurrent": 12},
            "items": [
                {"url": "https://cdn.example.com/a.mp4", "filename": "a.mp4"},
                "https://cdn.example.com/b.mp4",
                {"url": "http://10.0.0.5/private.mp4"},
            ],
        }
    )
    importer = ZeroFrictionImporter()
    res_json = importer.parse(json_payload)
    assert res_json.source_format == ImportFormat.JSON
    assert len(res_json.accepted_items) == 2
    assert len(res_json.rejected_items) == 1
    assert res_json.settings["max_concurrent"] == 12

    csv_payload = (
        "url,filename,folder,checksum\n"
        "https://cdn.example.com/c.mp4,c.mp4,clips,sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "http://192.168.0.2/d.mp4,d.mp4,clips,\n"
    )
    res_csv = importer.parse(csv_payload)
    assert res_csv.source_format == ImportFormat.CSV
    assert len(res_csv.accepted_items) == 1
    assert len(res_csv.rejected_items) == 1

    # Headerless CSV
    res_csv_plain = importer.parse("https://cdn.example.com/e.mp4,e.mp4\n", source_format="csv")
    assert len(res_csv_plain.accepted_items) == 1

    # Disabled importer feature flag
    disabled_importer = ZeroFrictionImporter(
        feature_flags=FeatureFlags(enable_idm_ef2_importer=False)
    )
    with pytest.raises(ValidationError):
        disabled_importer.parse("<\nhttps://cdn.example.com/a.mp4\n>", source_format="idm_ef2")

    with pytest.raises(ValidationError):
        importer.parse("{bad json", source_format="json")


# ---------------------------------------------------------------------------
# 4. Progressive Disclosure FSM & SHA-256 Audit Checksum Chain
# ---------------------------------------------------------------------------


def test_fsm_valid_and_invalid_transitions() -> None:
    assert (
        resolve_fsm_transition(OnboardingState.WELCOME, OnboardingAction.ADVANCE)
        == OnboardingState.IMPORT_SOURCE
    )
    assert (
        resolve_fsm_transition(OnboardingState.WELCOME, OnboardingAction.SKIP)
        == OnboardingState.TEMPLATE_SELECTED
    )
    assert (
        resolve_fsm_transition(
            OnboardingState.WELCOME, OnboardingAction.SKIP, OnboardingState.COMPLETED
        )
        == OnboardingState.COMPLETED
    )
    assert (
        resolve_fsm_transition(OnboardingState.IMPORT_SOURCE, OnboardingAction.BACK)
        == OnboardingState.WELCOME
    )
    assert (
        resolve_fsm_transition(OnboardingState.PREFLIGHT_VERIFIED, OnboardingAction.RESUME)
        == OnboardingState.PREFLIGHT_VERIFIED
    )

    with pytest.raises(InvalidTransitionError):
        resolve_fsm_transition(OnboardingState.WELCOME, OnboardingAction.BACK)
    with pytest.raises(InvalidTransitionError):
        resolve_fsm_transition(OnboardingState.COMPLETED, OnboardingAction.ADVANCE)
    with pytest.raises(InvalidTransitionError):
        resolve_fsm_transition(OnboardingState.COMPLETED, OnboardingAction.RESUME)
    with pytest.raises(InvalidTransitionError):
        resolve_fsm_transition(
            OnboardingState.WELCOME, OnboardingAction.ADVANCE, OnboardingState.COMPLETED
        )


def test_audit_checksum_chain_and_tamper_detection() -> None:
    with OnboardingProgressStore(":memory:") as store:
        svc = ZeroFrictionOnboardingService(store=store)
        ctx = AuthContext(tenant_id="t1", principal_id="u1", role="operator")
        rec, event, created = svc.create_session(
            ctx=ctx, idempotency_key="idem-chain-1", correlation_id="corr-1"
        )
        assert created is True
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        _validate_cloudevent_against_contract(event, schema)

        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="advance", correlation_id="corr-2"
        )
        assert rec.status == OnboardingState.IMPORT_SOURCE
        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="back", correlation_id="corr-3"
        )
        assert rec.status == OnboardingState.WELCOME
        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="skip", correlation_id="corr-4"
        )
        assert rec.status == OnboardingState.TEMPLATE_SELECTED
        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="resume", correlation_id="corr-5"
        )
        assert rec.status == OnboardingState.TEMPLATE_SELECTED
        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="advance", correlation_id="corr-6"
        )
        rec, _ = svc.transition_session(
            ctx=ctx, session_id=rec.id, action="advance", correlation_id="corr-7"
        )
        assert rec.status == OnboardingState.COMPLETED

        history = rec.payload["audit_history"]
        assert len(history) == 7
        assert verify_audit_chain(history, session_id=rec.id, tenant_id="t1") is True

        # Tamper detection
        tampered = [dict(h) for h in history]
        tampered[2]["to_state"] = "COMPLETED"
        assert verify_audit_chain(tampered, session_id=rec.id, tenant_id="t1") is False


# ---------------------------------------------------------------------------
# 5. Interactive Template Instantiation
# ---------------------------------------------------------------------------


def test_interactive_template_instantiation_and_validation() -> None:
    ai_template = next(t for t in OFFLINE_TEMPLATE_CATALOG if t.template_id == "ai-dataset-mirror")
    inst = instantiate_template(
        ai_template,
        {
            "max_concurrent_downloads": 32,
            "verify_checksum_algorithm": "sha512",
            "auto_resume": False,
            "mirror_url": "https://datasets.example.com/manifest.json",
        },
    )
    assert inst.resolved_settings["max_concurrent_downloads"] == 32
    assert inst.resolved_settings["verify_checksum_algorithm"] == "sha512"
    assert inst.resolved_settings["auto_resume"] is False
    assert inst.resolved_settings["mirror_url"] == "https://datasets.example.com/manifest.json"

    with pytest.raises(ValidationError):
        instantiate_template(ai_template, {"max_concurrent_downloads": 999})
    with pytest.raises(ValidationError):
        instantiate_template(ai_template, {"verify_checksum_algorithm": "crc32"})
    with pytest.raises(ValidationError):
        instantiate_template(ai_template, {"unknown_field": True})
    with pytest.raises(SSRFValidationError):
        instantiate_template(ai_template, {"mirror_url": "http://127.0.0.1/manifest.json"})


# ---------------------------------------------------------------------------
# 6. Circuit Breaker, Jittered Retries (429/5xx), & <500ms Offline Fallback
# ---------------------------------------------------------------------------


async def test_template_registry_retries_on_429_5xx_then_succeeds() -> None:
    calls = 0

    async def flaky_fetcher(_url: str) -> tuple[int, list[dict[str, Any]]]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return 429, []
        if calls == 2:
            return 503, []
        return 200, [
            {
                "template_id": "remote-4k-pro",
                "name": "Remote 4K Pro",
                "category": "media",
                "description": "Remote curated template",
                "version": "2.0.0",
                "default_settings": {"target_resolution": "2160p"},
                "interactive_fields": [],
                "estimated_lcp_ms": 190,
            }
        ]

    async def noop_sleep(_delay: float) -> None:
        return None

    client = TemplateRegistryClient(
        registry_url="https://templates.example.com/v1/catalog.json",
        remote_fetcher=flaky_fetcher,
        sleeper=noop_sleep,
        jitter_fn=lambda _a, _b: 0.0,
    )
    res = await client.list_templates(correlation_id="corr-retry")
    assert calls == 3
    assert res.source == "remote_registry"
    assert res.degraded_fallback_used is False
    assert res.templates[0].template_id == "remote-4k-pro"
    assert client.circuit_breaker.state == CircuitState.CLOSED


async def test_circuit_breaker_opens_after_5_failures_and_recovers_after_30s() -> None:
    now = 100.0

    def fake_clock() -> float:
        return now

    async def noop_sleep(_delay: float) -> None:
        return None

    fail_mode = True
    remote_calls = 0

    async def failing_fetcher(_url: str) -> tuple[int, list[dict[str, Any]]]:
        nonlocal remote_calls
        remote_calls += 1
        if fail_mode:
            return 502, []
        return 200, [
            {
                "template_id": "recovered-template",
                "name": "Recovered",
                "category": "media",
                "description": "Recovered after half-open",
                "version": "1.1.0",
                "default_settings": {},
                "interactive_fields": [],
                "estimated_lcp_ms": 150,
            }
        ]

    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0, clock=fake_clock)
    client = TemplateRegistryClient(
        registry_url="https://templates.example.com/v1/catalog.json",
        remote_fetcher=failing_fetcher,
        circuit_breaker=cb,
        max_retries=3,
        clock=fake_clock,
        sleeper=noop_sleep,
        jitter_fn=lambda _a, _b: 0.0,
    )

    # First call does 1 initial + 3 retries = 4 failures -> still CLOSED, falls back <500ms
    t0 = time.perf_counter()
    res1 = await client.list_templates(correlation_id="corr-fb-1")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < FALLBACK_BUDGET_MS
    assert res1.degraded_fallback_used is True
    assert res1.source == "offline_catalog"
    assert res1.error_envelope is not None
    assert res1.error_envelope.code == "CORE_PROVIDER_UNAVAILABLE"
    assert res1.error_envelope.retryable is True
    assert res1.error_envelope.degraded_fallback_used is True
    assert remote_calls == 4
    assert cb.state == CircuitState.CLOSED

    # Second call hits 5th failure -> trips OPEN immediately
    res2 = await client.list_templates(correlation_id="corr-fb-2")
    assert res2.degraded_fallback_used is True
    assert cb.state == CircuitState.OPEN
    assert remote_calls == 5

    # Third call while OPEN short-circuits without calling remote_fetcher
    res3 = await client.list_templates(correlation_id="corr-fb-3")
    assert res3.degraded_fallback_used is True
    assert remote_calls == 5

    # Strict remote mode raises ProviderUnavailableError (503)
    with pytest.raises(ProviderUnavailableError):
        await client.list_templates(correlation_id="corr-strict", allow_fallback=False)

    # Advance clock by 30s -> HALF_OPEN -> success closes circuit
    now += 30.0
    assert cb.state == CircuitState.HALF_OPEN
    fail_mode = False
    res4 = await client.list_templates(correlation_id="corr-recover")
    assert res4.source == "remote_registry"
    assert res4.degraded_fallback_used is False
    assert cb.state == CircuitState.CLOSED


async def test_template_registry_blocks_ssrf_registry_url() -> None:
    async def dummy_fetcher(_url: str) -> tuple[int, list[dict[str, Any]]]:
        return 200, []

    client = TemplateRegistryClient(
        registry_url="http://169.254.169.254/templates.json",
        remote_fetcher=dummy_fetcher,
    )
    with pytest.raises(SSRFValidationError):
        await client.list_templates(correlation_id="corr-ssrf-reg")


# ---------------------------------------------------------------------------
# 7. RBAC + 60s ZedToken Read Cache + Fail-Closed Writes
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    now = 500.0
    backend_healthy = True

    def fake_clock() -> float:
        return now

    def backend(ctx: AuthContext, perm: Permission) -> bool:
        if not backend_healthy:
            raise RuntimeError("authz store unreachable")
        if ctx.role == "viewer":
            return perm in (Permission.ONBOARDING_READ, Permission.TEMPLATES_READ)
        return True

    authz = RBACAuthorizer(backend_checker=backend, cache_ttl_seconds=60.0, clock=fake_clock)
    viewer = AuthContext(
        tenant_id="tenant-1", principal_id="v1", role="viewer", zed_token="zed-abc-1"
    )
    operator = AuthContext(
        tenant_id="tenant-1", principal_id="o1", role="operator", zed_token="zed-abc-2"
    )

    # Populate 60s read cache for viewer
    assert authz.authorize(viewer, Permission.ONBOARDING_READ, is_write=False) is True
    with pytest.raises(AuthorizationError):
        authz.authorize(viewer, Permission.ONBOARDING_WRITE, is_write=True)

    # Backend goes down: cached read within 60s succeeds, write fails closed!
    backend_healthy = False
    now += 30.0
    assert authz.authorize(viewer, Permission.ONBOARDING_READ, is_write=False) is True
    with pytest.raises(AuthzBackendUnavailableError):
        authz.authorize(operator, Permission.ONBOARDING_WRITE, is_write=True)

    # Cache expires after 60s -> read also fails closed
    now += 31.0
    with pytest.raises(AuthzBackendUnavailableError):
        authz.authorize(viewer, Permission.ONBOARDING_READ, is_write=False)


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_caps_at_1000_and_records_errors() -> None:
    emitter = OTelSpanEmitter(max_events=OTEL_RING_BUFFER_SIZE)
    for i in range(1050):
        with emitter.start_span(f"op.{i}", correlation_id=f"c-{i}"):
            pass
    assert emitter.count() == 1000
    snap = emitter.snapshot()
    assert snap[0].name == "op.50"
    assert snap[-1].name == "op.1049"

    with pytest.raises(RuntimeError):
        with emitter.start_span("op.fail", correlation_id="c-err"):
            raise RuntimeError("boom")
    last = emitter.snapshot()[-1]
    assert last.status == "ERROR"
    assert dict(last.attributes)["error.type"] == "RuntimeError"


# ---------------------------------------------------------------------------
# 9. Full aiohttp REST + SSE Integration Tests (Tenant Isolation, IDOR,
#    Idempotency 201/200/409, SLA <1.2s LCP, SSE, Health, File-Backed SQLite)
# ---------------------------------------------------------------------------


async def test_aiohttp_full_lifecycle_idempotency_idor_sse_and_sla(tmp_path: Path) -> None:
    db_file = str(tmp_path / "onboarding_f19.sqlite3")
    app = create_onboarding_app(db_path=db_file)
    # Verify web.AppKey is used instead of string keys
    assert SERVICE_APP_KEY in app

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    async with TestClient(TestServer(app)) as client:
        # 1. Health endpoint
        health_resp = await client.get(f"{ENDPOINT_PATH}/health")
        assert health_resp.status == 200
        health = await health_resp.json()
        assert health["feature_id"] == FEATURE_ID
        assert health["sqlite_table"] == SQLITE_TABLE
        assert health["otel_ring_capacity"] == OTEL_RING_BUFFER_SIZE

        # 2. Create session (201 Created) & measure server latency well within LCP < 1.2s
        t0 = time.perf_counter()
        create_resp = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", idem_key="idem-001"),
            json={"metadata": {"client": "desktop-qt"}},
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < LCP_BUDGET_MS
        assert create_resp.status == 201
        assert create_resp.headers["X-Idempotent-Replay"] == "false"
        created_body = await create_resp.json()
        session_id = created_body["session"]["id"]
        assert created_body["lcp_metadata"]["estimated_lcp_ms"] < LCP_BUDGET_MS
        _validate_cloudevent_against_contract(created_body["event"], schema)

        # 3. Idempotent replay (200 OK) with identical payload
        replay_resp = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", idem_key="idem-001"),
            json={"metadata": {"client": "desktop-qt"}},
        )
        assert replay_resp.status == 200
        assert replay_resp.headers["X-Idempotent-Replay"] == "true"
        assert (await replay_resp.json())["session"]["id"] == session_id

        # 4. Idempotency conflict (409 Conflict) with different payload
        conflict_resp = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a", idem_key="idem-001"),
            json={"metadata": {"client": "different-payload"}},
        )
        assert conflict_resp.status == 409
        assert (await conflict_resp.json())["error"]["code"] == "IDEMPOTENCY_CONFLICT"

        # 5. Same Idempotency-Key for tenant-b succeeds (201 Created, tenant-isolated)
        tenant_b_resp = await client.post(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-b", idem_key="idem-001"),
            json={"metadata": {"client": "desktop-qt"}},
        )
        assert tenant_b_resp.status == 201

        # 6. Cross-tenant IDOR protection -> 404 Not Found
        idor_get = await client.get(
            f"{ENDPOINT_PATH}/{session_id}",
            headers=_auth_headers(tenant_id="tenant-b"),
        )
        assert idor_get.status == 404

        idor_trans = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/transition",
            headers=_auth_headers(tenant_id="tenant-b"),
            json={"action": "advance"},
        )
        assert idor_trans.status == 404

        idor_sse = await client.get(
            f"{ENDPOINT_PATH}/{session_id}/events",
            headers=_auth_headers(tenant_id="tenant-b"),
        )
        assert idor_sse.status == 404

        # 7. Viewer role RBAC enforcement (GET allowed, POST forbidden)
        viewer_get = await client.get(
            f"{ENDPOINT_PATH}/{session_id}",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer", zed_token="zt-1"),
        )
        assert viewer_get.status == 200

        viewer_post = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/transition",
            headers=_auth_headers(tenant_id="tenant-a", role="viewer"),
            json={"action": "advance"},
        )
        assert viewer_post.status == 403

        # 8. Import into session via POST /import
        import_resp = await client.post(
            f"{ENDPOINT_PATH}/import",
            headers=_auth_headers(tenant_id="tenant-a"),
            json={
                "session_id": session_id,
                "format": "csv",
                "content": (
                    "url,filename\n"
                    "https://cdn.example.com/clip1.mp4,clip1.mp4\n"
                    "http://127.0.0.1/evil.mp4,evil.mp4\n"
                ),
            },
        )
        assert import_resp.status == 200
        imp_body = await import_resp.json()
        assert imp_body["import_result"]["summary"]["accepted_count"] == 1
        assert imp_body["import_result"]["summary"]["rejected_count"] == 1
        assert imp_body["session"]["status"] == "IMPORT_SOURCE"

        # 9. List templates & instantiate interactive preset
        tpl_resp = await client.get(
            f"{ENDPOINT_PATH}/templates",
            headers=_auth_headers(tenant_id="tenant-a"),
        )
        assert tpl_resp.status == 200
        tpl_body = await tpl_resp.json()
        tpl_ids = {t["template_id"] for t in tpl_body["templates"]}
        assert {"ai-dataset-mirror", "4k-hls-archiver", "batch-playlist-sync"} <= tpl_ids

        inst_resp = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/instantiate-template",
            headers=_auth_headers(tenant_id="tenant-a"),
            json={
                "template_id": "4k-hls-archiver",
                "overrides": {"remux_container": "mp4", "segment_concurrency": 12},
            },
        )
        assert inst_resp.status == 200
        inst_body = await inst_resp.json()
        assert inst_body["session"]["status"] == "TEMPLATE_SELECTED"
        assert inst_body["template_instance"]["resolved_settings"]["remux_container"] == "mp4"

        # 10. Advance to PREFLIGHT_VERIFIED -> COMPLETED
        preflight_resp = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/transition",
            headers=_auth_headers(tenant_id="tenant-a"),
            json={"action": "advance", "step_data": {"disk_gb_free": 512}},
        )
        assert preflight_resp.status == 200
        assert (await preflight_resp.json())["session"]["status"] == "PREFLIGHT_VERIFIED"

        complete_resp = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/transition",
            headers=_auth_headers(tenant_id="tenant-a"),
            json={"action": "advance"},
        )
        assert complete_resp.status == 200
        completed_session = (await complete_resp.json())["session"]
        assert completed_session["status"] == "COMPLETED"
        assert verify_audit_chain(
            completed_session["payload"]["audit_history"],
            session_id=session_id,
            tenant_id="tenant-a",
        )

        # Invalid transition from COMPLETED -> 409
        bad_trans = await client.post(
            f"{ENDPOINT_PATH}/{session_id}/transition",
            headers=_auth_headers(tenant_id="tenant-a"),
            json={"action": "back"},
        )
        assert bad_trans.status == 409

        # 11. List sessions scoped to tenant-a
        list_resp = await client.get(
            ENDPOINT_PATH,
            headers=_auth_headers(tenant_id="tenant-a"),
        )
        assert list_resp.status == 200
        list_body = await list_resp.json()
        assert list_body["count"] == 1
        assert list_body["sessions"][0]["id"] == session_id

        # 12. SSE Progress Streaming
        sse_resp = await client.get(
            f"{ENDPOINT_PATH}/{session_id}/events",
            headers=_auth_headers(tenant_id="tenant-a"),
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await sse_resp.text()
        data_lines = [
            line[len("data: ") :]
            for line in sse_text.splitlines()
            if line.startswith("data: ")
        ]
        assert len(data_lines) == 5  # init, import, instantiate_template, preflight, completed
        for raw_ce in data_lines:
            _validate_cloudevent_against_contract(json.loads(raw_ce), schema)
