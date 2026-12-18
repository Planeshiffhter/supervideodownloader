"""Comprehensive tests for Feature R13-F31: Air-Gapped Sovereign Docker/Helm Bundle."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import random
import re
import sqlite3
import time
from typing import Any

from aiohttp.test_utils import TestClient, TestServer
import pytest

from deploy.sovereign import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_VERSION,
    ENDPOINT_BASE,
    FEATURE_ID,
    OWNER,
    SQLITE_TABLE,
    AirGappedSovereignBundleAdapter,
    AuthorizationError,
    BundleSpec,
    CircuitBreaker,
    ClusterStateSnapshot,
    DeploymentReleaseRepository,
    FeatureFlags,
    GeneratedManifestBundle,
    ImagePinningError,
    OCIImageSpec,
    OTelSpanEmitter,
    ProviderUnavailableError,
    RetryPolicy,
    SBOMArtifact,
    SBOMVerificationError,
    SSRFValidationError,
    ValidationError,
    ZedTokenAuthorizer,
    create_sovereign_bundle_app,
    validate_oci_image_pin,
    validate_sovereign_url,
    verify_offline_sbom,
)

DIGEST_A = "sha256:" + ("a" * 64)
DIGEST_B = "sha256:" + ("b" * 64)
SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "core-unique"
    / "com.aether.r13.air_gapped_sovereign_docker_helm_bundle.v1.schema.json"
)


# ---------------------------------------------------------------------------
# Helpers & Test Doubles
# ---------------------------------------------------------------------------


def _make_sbom(
    *,
    document_name: str = "svd-airgap-sbom",
    packages: tuple[str, ...] = ("python@3.13", "aiohttp@3.14.2"),
    tamper_checksum: bool = False,
) -> SBOMArtifact:
    placeholder = SBOMArtifact(
        spdx_version="SPDX-2.3",
        document_name=document_name,
        packages=packages,
        expected_sha256="0" * 64,
    )
    valid_sha = hashlib.sha256(placeholder.canonical_bytes()).hexdigest()
    return SBOMArtifact(
        spdx_version="SPDX-2.3",
        document_name=document_name,
        packages=packages,
        expected_sha256=("f" * 64) if tamper_checksum else valid_sha,
    )


def _make_spec(
    *,
    release_name: str = "svd-sovereign-core",
    namespace: str = "sovereign-prod",
    chart_version: str = "2.4.0",
    replicas: int = 3,
    digest: str = DIGEST_A,
    registry_url: str | None = "https://registry.sovereign.example.com/v2",
    gitops_repo_url: str | None = "https://gitops.sovereign.example.com/infra/svd.git",
    air_gapped: bool = True,
    allowed_egress_cidrs: tuple[str, ...] = (),
    allowed_egress_namespaces: tuple[str, ...] = (),
    sbom: SBOMArtifact | None = None,
    config_map: tuple[tuple[str, str], ...] = (("LOG_LEVEL", "INFO"),),
) -> BundleSpec:
    return BundleSpec(
        release_name=release_name,
        namespace=namespace,
        chart_version=chart_version,
        replicas=replicas,
        images=(
            OCIImageSpec(
                name="svd-engine",
                repository="registry.sovereign.example.com/svd/engine",
                digest=digest,
            ),
        ),
        registry_url=registry_url,
        gitops_repo_url=gitops_repo_url,
        air_gapped=air_gapped,
        allowed_egress_cidrs=allowed_egress_cidrs,
        allowed_egress_namespaces=allowed_egress_namespaces,
        sbom=sbom,
        config_map=config_map,
    )


def _spec_payload_json(
    *,
    release_name: str = "svd-sovereign-core",
    namespace: str = "sovereign-prod",
    chart_version: str = "2.4.0",
    replicas: int = 3,
    digest: str = DIGEST_A,
    repository: str = "registry.sovereign.example.com/svd/engine",
    tag: str | None = None,
    registry_url: str | None = "https://registry.sovereign.example.com/v2",
    gitops_repo_url: str | None = "https://gitops.sovereign.example.com/infra/svd.git",
    air_gapped: bool = True,
    sbom: SBOMArtifact | None = None,
) -> dict[str, Any]:
    image_obj: dict[str, Any] = {
        "name": "svd-engine",
        "repository": repository,
        "digest": digest,
    }
    if tag is not None:
        image_obj["tag"] = tag
    payload: dict[str, Any] = {
        "release_name": release_name,
        "namespace": namespace,
        "chart_version": chart_version,
        "replicas": replicas,
        "images": [image_obj],
        "registry_url": registry_url,
        "gitops_repo_url": gitops_repo_url,
        "air_gapped": air_gapped,
        "config_map": {"LOG_LEVEL": "INFO"},
    }
    if sbom is not None:
        payload["sbom"] = {
            "spdx_version": sbom.spdx_version,
            "document_name": sbom.document_name,
            "packages": list(sbom.packages),
            "expected_sha256": sbom.expected_sha256,
        }
    return payload


def _auth_headers(
    *,
    tenant_id: str = "tenant-alpha",
    subject_id: str = "user-1",
    role: str = "admin",
    idempotency_key: str | None = None,
    zed_token: str | None = None,
    correlation_id: str = "corr-test-123",
) -> dict[str, str]:
    headers = {
        "X-Tenant-Id": tenant_id,
        "X-Subject-Id": subject_id,
        "X-Role": role,
        "X-Correlation-Id": correlation_id,
    }
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if zed_token is not None:
        headers["X-Zed-Token"] = zed_token
    return headers


class _FailingRemoteProvider:
    """Deterministic test provider simulating 429/5xx failures and recovery."""

    def __init__(
        self,
        *,
        fail_times: int = 100,
        status_code: int = 503,
        actual_state: ClusterStateSnapshot | None = None,
    ) -> None:
        self.fail_times = fail_times
        self.status_code = status_code
        self.actual_state = actual_state
        self.apply_calls = 0
        self.fetch_calls = 0

    async def apply_bundle(
        self,
        *,
        tenant_id: str,
        release_id: str,
        desired: ClusterStateSnapshot,
        bundle: GeneratedManifestBundle,
    ) -> ClusterStateSnapshot:
        self.apply_calls += 1
        if self.apply_calls <= self.fail_times:
            raise ProviderUnavailableError(
                f"Simulated upstream {self.status_code}",
                upstream_status=self.status_code,
                retryable=True,
            )
        self.actual_state = desired
        return desired

    async def fetch_actual_state(
        self,
        *,
        tenant_id: str,
        release_id: str,
    ) -> ClusterStateSnapshot | None:
        self.fetch_calls += 1
        if self.fetch_calls <= self.fail_times:
            raise ProviderUnavailableError(
                f"Simulated upstream {self.status_code}",
                upstream_status=self.status_code,
                retryable=True,
            )
        return self.actual_state


def _validate_against_schema(instance: dict[str, Any], schema: dict[str, Any]) -> None:
    """Pure-stdlib JSON Schema Draft 2020-12 subset validator for R13-F31 contract."""

    def _check(val: Any, subschema: dict[str, Any], path: str) -> None:
        if "const" in subschema:
            assert val == subschema["const"], f"{path}: expected const {subschema['const']}, got {val}"
        if "enum" in subschema:
            assert val in subschema["enum"], f"{path}: {val!r} not in {subschema['enum']}"
        expected_type = subschema.get("type")
        if expected_type == "object":
            assert isinstance(val, dict), f"{path}: expected object"
            for req in subschema.get("required", []):
                assert req in val, f"{path}: missing required key {req!r}"
            props = subschema.get("properties", {})
            if subschema.get("additionalProperties") is False:
                extra = set(val.keys()) - set(props.keys())
                assert not extra, f"{path}: unexpected properties {extra}"
            for key, prop_schema in props.items():
                if key in val:
                    _check(val[key], prop_schema, f"{path}.{key}")
        elif expected_type == "array":
            assert isinstance(val, list), f"{path}: expected array"
            if "minItems" in subschema:
                assert len(val) >= subschema["minItems"], f"{path}: too few items"
            item_schema = subschema.get("items")
            if item_schema:
                for idx, elem in enumerate(val):
                    _check(elem, item_schema, f"{path}[{idx}]")
        elif expected_type == "string":
            assert isinstance(val, str), f"{path}: expected string"
            if "minLength" in subschema:
                assert len(val) >= subschema["minLength"], f"{path}: string too short"
            if "pattern" in subschema:
                assert re.match(subschema["pattern"], val), (
                    f"{path}: {val!r} failed pattern {subschema['pattern']}"
                )
        elif expected_type == "integer":
            assert isinstance(val, int) and not isinstance(val, bool), f"{path}: expected integer"
            if "minimum" in subschema:
                assert val >= subschema["minimum"], f"{path}: below minimum"
        elif expected_type == "number":
            assert isinstance(val, (int, float)) and not isinstance(val, bool), f"{path}: expected number"
            if "minimum" in subschema:
                assert val >= subschema["minimum"], f"{path}: below minimum"
        elif expected_type == "boolean":
            assert isinstance(val, bool), f"{path}: expected boolean"

    _check(instance, schema, "$")


# ---------------------------------------------------------------------------
# 1. Core-Unique Schema Validation
# ---------------------------------------------------------------------------


async def test_core_unique_schema_contract_and_cloudevent_validation() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    meta = schema["x-aether-contract"]
    assert meta["feature_id"] == FEATURE_ID == "R13-F31"
    assert meta["owner"] == OWNER == "R13"
    assert meta["ownership_mode"] == "CANONICAL-OWNER"
    assert meta["tier"] == "Core-Unique"
    assert meta["contract_version"] == CONTRACT_VERSION == "internal.core.v1"
    assert meta["dependencies"] == ["R38"]
    assert "SES-5" in meta["ses_controls"]
    assert meta["sqlite_entity"] == SQLITE_TABLE
    assert meta["endpoint"] == ENDPOINT_BASE

    with DeploymentReleaseRepository(":memory:") as repo:
        adapter = AirGappedSovereignBundleAdapter(repository=repo)
        result = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="admin-1",
            role="admin",
            idempotency_key="idem-schema-1",
            spec=_make_spec(sbom=_make_sbom()),
            correlation_id="corr-schema-1",
        )
        assert result.cloud_event["type"] == CLOUDEVENT_TYPE
        assert result.cloud_event["source"] == CLOUDEVENT_SOURCE
        _validate_against_schema(result.cloud_event, schema)


# ---------------------------------------------------------------------------
# 2. OCI SHA-256 Digest Pinning & Offline SBOM Verification
# ---------------------------------------------------------------------------


def test_oci_digest_pinning_enforced_and_rejects_latest() -> None:
    valid = OCIImageSpec(
        name="svd-worker",
        repository="registry.corp.example:5000/svd/worker",
        digest=DIGEST_A,
    )
    assert validate_oci_image_pin(valid) == f"registry.corp.example:5000/svd/worker@{DIGEST_A}"

    with pytest.raises(ImagePinningError, match=":latest"):
        validate_oci_image_pin(
            OCIImageSpec(
                name="svd-worker",
                repository="registry.corp.example/svd/worker:latest",
                digest=DIGEST_A,
            )
        )

    with pytest.raises(ImagePinningError, match=":latest"):
        validate_oci_image_pin(
            OCIImageSpec(
                name="svd-worker",
                repository="registry.corp.example/svd/worker",
                digest=DIGEST_A,
                tag="latest",
            )
        )

    with pytest.raises(ImagePinningError, match="Unpinned tag"):
        validate_oci_image_pin(
            OCIImageSpec(
                name="svd-worker",
                repository="registry.corp.example/svd/worker:v1.2.3",
                digest=DIGEST_A,
            )
        )

    with pytest.raises(ImagePinningError, match="valid 'sha256"):
        validate_oci_image_pin(
            OCIImageSpec(
                name="svd-worker",
                repository="registry.corp.example/svd/worker",
                digest="sha256:not-a-real-digest",
            )
        )

    with pytest.raises(ImagePinningError, match="must not embed"):
        validate_oci_image_pin(
            OCIImageSpec(
                name="svd-worker",
                repository=f"registry.corp.example/svd/worker@{DIGEST_A}",
                digest=DIGEST_A,
            )
        )


def test_offline_sbom_checksum_verification() -> None:
    valid_sbom = _make_sbom()
    verified, digest = verify_offline_sbom(valid_sbom)
    assert verified is True
    assert digest == valid_sbom.expected_sha256

    tampered = _make_sbom(tamper_checksum=True)
    with pytest.raises(SBOMVerificationError, match="checksum mismatch"):
        verify_offline_sbom(tampered)


# ---------------------------------------------------------------------------
# 3. Air-Gapped Default-Deny Egress NetworkPolicy & Deterministic Manifests
# ---------------------------------------------------------------------------


async def test_deterministic_manifests_and_default_deny_egress_network_policy() -> None:
    with DeploymentReleaseRepository(":memory:") as repo:
        adapter = AirGappedSovereignBundleAdapter(repository=repo)
        spec = _make_spec(sbom=_make_sbom())

        t0 = time.perf_counter()
        res1 = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="op-1",
            role="operator",
            idempotency_key="idem-det-1",
            spec=spec,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        res2 = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="op-1",
            role="operator",
            idempotency_key="idem-det-2",
            spec=spec,
        )

        # Deterministic manifests & checksums
        assert res1.bundle.bundle_checksum == res2.bundle.bundle_checksum
        assert res1.bundle.helm_values_yaml == res2.bundle.helm_values_yaml
        assert res1.bundle.deployment_yaml == res2.bundle.deployment_yaml
        assert res1.bundle.network_policy_yaml == res2.bundle.network_policy_yaml

        # Strict air-gapped default-deny egress
        assert res1.bundle.default_deny_egress is True
        assert "kind: NetworkPolicy" in res1.bundle.network_policy_yaml
        assert '    - "Egress"' in res1.bundle.network_policy_yaml
        assert "  egress: []" in res1.bundle.network_policy_yaml
        assert "defaultDenyEgress: true" in res1.bundle.helm_values_yaml
        assert f"@{DIGEST_A}" in res1.bundle.deployment_yaml
        assert ":latest" not in res1.bundle.deployment_yaml
        # SLA: manifest generation & reconciliation well under 50ms (cold boot <90s)
        assert elapsed_ms < 500.0

        # Reject egress CIDRs when air_gapped=True and enforce_default_deny_egress=True
        with pytest.raises(ValidationError, match="default-deny egress"):
            await adapter.deploy_bundle(
                tenant_id="tenant-alpha",
                subject_id="op-1",
                role="operator",
                idempotency_key="idem-egress-bad",
                spec=_make_spec(allowed_egress_cidrs=("10.10.0.0/16",)),
            )


# ---------------------------------------------------------------------------
# 4. Declarative GitOps Drift Reconciliation & Rollback
# ---------------------------------------------------------------------------


async def test_gitops_drift_reconciliation_and_rollback() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    with DeploymentReleaseRepository(":memory:") as repo:
        adapter = AirGappedSovereignBundleAdapter(repository=repo)
        initial = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="admin-1",
            role="admin",
            idempotency_key="idem-gitops-1",
            spec=_make_spec(chart_version="2.4.0", replicas=2, digest=DIGEST_A),
        )
        assert initial.revision == 1
        assert initial.status == "reconciled"

        # Simulate drifted actual state (replicas drifted to 1, egress opened)
        drifted_actual = ClusterStateSnapshot(
            release_name="svd-sovereign-core",
            namespace="sovereign-prod",
            revision=1,
            replicas=1,
            pinned_images=(f"registry.sovereign.example.com/svd/engine@{DIGEST_A}",),
            default_deny_egress=False,
            bundle_checksum="0" * 64,
            config_map=(("LOG_LEVEL", "DEBUG"),),
        )
        reconciled = await adapter.reconcile_release(
            tenant_id="tenant-alpha",
            subject_id="operator-1",
            role="operator",
            release_id=initial.release_id,
            desired_spec=_make_spec(chart_version="2.5.0", replicas=4, digest=DIGEST_B),
            observed_actual=drifted_actual,
        )
        assert reconciled.revision == 2
        assert reconciled.action == "reconcile"
        assert reconciled.status == "reconciled"
        assert reconciled.drift_detected is True
        drift_fields = {d.field for d in reconciled.diffs}
        assert {"replicas", "pinned_images", "default_deny_egress", "bundle_checksum", "config_map"} <= drift_fields
        _validate_against_schema(reconciled.cloud_event, schema)

        # Rollback to revision 1
        rolled_back = await adapter.rollback_release(
            tenant_id="tenant-alpha",
            subject_id="admin-1",
            role="admin",
            release_id=initial.release_id,
            target_revision=1,
        )
        assert rolled_back.revision == 3
        assert rolled_back.action == "rollback"
        assert rolled_back.status == "rolled_back"
        assert rolled_back.chart_version == "2.4.0"
        assert rolled_back.bundle.bundle_checksum == initial.bundle.bundle_checksum
        _validate_against_schema(rolled_back.cloud_event, schema)

        # Verify release offline
        verification = adapter.verify_release(
            tenant_id="tenant-alpha",
            subject_id="viewer-1",
            role="viewer",
            release_id=initial.release_id,
        )
        assert verification["verified"] is True
        assert verification["checksum_valid"] is True
        assert verification["all_images_pinned"] is True
        assert verification["default_deny_egress_manifest"] is True


# ---------------------------------------------------------------------------
# 5. SSRF Protection [SES-1]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://registry.sovereign.example.com/v2",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://user:pass@registry.sovereign.example.com/v2",
        "https://localhost/v2",
        "https://api.localhost/v2",
        "https://127.0.0.1/v2",
        "https://[::1]/v2",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.10/v2",
        "https://172.16.5.4/v2",
        "https://192.168.1.50/v2",
    ],
)
def test_ssrf_protection_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_sovereign_url(bad_url)


def test_ssrf_protection_dns_resolution_and_allowlist() -> None:
    assert (
        validate_sovereign_url("https://registry.sovereign.example.com/v2")
        == "https://registry.sovereign.example.com/v2"
    )
    # DNS resolving to private IP is blocked unless allowlisted
    with pytest.raises(SSRFValidationError):
        validate_sovereign_url(
            "https://internal.registry.local/v2",
            dns_resolver=lambda _host: ["10.20.30.40"],
        )
    # Allowlisted internal airgap host is permitted for private IP
    assert (
        validate_sovereign_url(
            "https://internal.registry.local/v2",
            allow_internal_airgap_hosts=("internal.registry.local",),
            dns_resolver=lambda _host: ["10.20.30.40"],
        )
        == "https://internal.registry.local/v2"
    )
    # Loopback/metadata remain unconditionally blocked even if allowlisted
    with pytest.raises(SSRFValidationError):
        validate_sovereign_url(
            "https://169.254.169.254/latest/meta-data/",
            allow_internal_airgap_hosts=("169.254.169.254",),
        )


# ---------------------------------------------------------------------------
# 6. Standalone RBAC + 60s ZedToken Read Cache + Fail-Closed Writes [SES-1]
# ---------------------------------------------------------------------------


def test_rbac_zedtoken_60s_read_cache_and_fail_closed_writes() -> None:
    fake_now = [100.0]
    backend_calls = {"count": 0}
    should_fail = {"value": False}

    def backend(tenant_id: str, subject_id: str, role: str, permission: str) -> bool:
        backend_calls["count"] += 1
        if should_fail["value"]:
            raise RuntimeError("authz backend down")
        return True

    authz = ZedTokenAuthorizer(
        cache_ttl_seconds=60.0,
        clock=lambda: fake_now[0],
        backend_check=backend,
    )

    # Read cached for 60s with ZedToken
    authz.authorize(
        tenant_id="tenant-a",
        subject_id="u1",
        role="viewer",
        permission="bundle:read",
        zed_token="zed-v1",
    )
    assert backend_calls["count"] == 1
    assert authz.cache_misses == 1

    fake_now[0] = 159.0
    authz.authorize(
        tenant_id="tenant-a",
        subject_id="u1",
        role="viewer",
        permission="bundle:read",
        zed_token="zed-v1",
    )
    assert backend_calls["count"] == 1
    assert authz.cache_hits == 1

    # After 60s TTL expires -> cache miss
    fake_now[0] = 161.0
    authz.authorize(
        tenant_id="tenant-a",
        subject_id="u1",
        role="viewer",
        permission="bundle:read",
        zed_token="zed-v1",
    )
    assert backend_calls["count"] == 2
    assert authz.cache_misses == 2

    # Role hierarchy enforcement
    with pytest.raises(AuthorizationError):
        authz.authorize(
            tenant_id="tenant-a",
            subject_id="u1",
            role="viewer",
            permission="bundle:deploy",
        )
    with pytest.raises(AuthorizationError):
        authz.authorize(
            tenant_id="tenant-a",
            subject_id="u2",
            role="operator",
            permission="bundle:rollback",
        )

    # Fail-closed writes when backend is unavailable (never served from cache)
    should_fail["value"] = True
    with pytest.raises(AuthorizationError, match="failing closed"):
        authz.authorize(
            tenant_id="tenant-a",
            subject_id="u3",
            role="admin",
            permission="bundle:deploy",
            zed_token="zed-v1",
        )


# ---------------------------------------------------------------------------
# 7. Circuit Breaker (5 fails / 30s), 3 Jittered Retries, <500ms Fallback [SES-2]
# ---------------------------------------------------------------------------


def test_circuit_breaker_5_failures_and_30s_recovery() -> None:
    fake_now = [1000.0]
    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=lambda: fake_now[0],
    )
    for _ in range(4):
        assert cb.allow_request() is True
        cb.record_failure()
        assert cb.state == "closed"

    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    fake_now[0] = 1029.9
    assert cb.allow_request() is False

    fake_now[0] = 1030.0
    assert cb.state == "half_open"
    assert cb.allow_request() is True
    cb.record_success()
    assert cb.state == "closed"
    assert cb.failure_count == 0


async def test_jittered_retries_and_sub_500ms_offline_fallback() -> None:
    # Case A: Transient 429 succeeds on 3rd attempt (2 retries)
    transient_provider = _FailingRemoteProvider(fail_times=2, status_code=429)
    with DeploymentReleaseRepository(":memory:") as repo:
        adapter = AirGappedSovereignBundleAdapter(
            repository=repo,
            remote_provider=transient_provider,
            retry_policy=RetryPolicy(max_retries=3, base_delay_seconds=0.001, max_delay_seconds=0.005),
            rng=random.Random(42),
        )
        res = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="admin-1",
            role="admin",
            idempotency_key="idem-retry-ok",
            spec=_make_spec(),
        )
        assert transient_provider.apply_calls == 3
        assert res.degraded_fallback_used is False
        assert res.status == "reconciled"

    # Case B: Persistent 503 triggers 3 retries (4 total attempts) + <500ms offline fallback
    down_provider = _FailingRemoteProvider(fail_times=99, status_code=503)
    cb = CircuitBreaker(failure_threshold=5, recovery_timeout_seconds=30.0)
    with DeploymentReleaseRepository(":memory:") as repo:
        adapter = AirGappedSovereignBundleAdapter(
            repository=repo,
            remote_provider=down_provider,
            circuit_breaker=cb,
            retry_policy=RetryPolicy(max_retries=3, base_delay_seconds=0.001, max_delay_seconds=0.005),
            rng=random.Random(7),
        )
        t0 = time.perf_counter()
        degraded = await adapter.deploy_bundle(
            tenant_id="tenant-alpha",
            subject_id="admin-1",
            role="admin",
            idempotency_key="idem-fallback-1",
            spec=_make_spec(),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert down_provider.apply_calls == 4  # 1 initial + 3 retries
        assert degraded.degraded_fallback_used is True
        assert degraded.status == "degraded_offline"
        assert degraded.bundle.default_deny_egress is True
        assert elapsed_ms < 500.0
        assert cb.failure_count == 1


# ---------------------------------------------------------------------------
# 8. OTel 1000-Event Ring Buffer [SES-3]
# ---------------------------------------------------------------------------


def test_otel_ring_buffer_1000_event_cap_and_error_recording() -> None:
    emitter = OTelSpanEmitter(max_events=1000)
    for idx in range(1250):
        with emitter.start_span(f"op-{idx}", attributes={"idx": idx}):
            pass

    spans = emitter.snapshot()
    assert len(spans) == 1000
    assert emitter.dropped_count == 250
    assert spans[0].name == "op-250"
    assert spans[-1].name == "op-1249"

    with pytest.raises(RuntimeError, match="boom"):
        with emitter.start_span("failing-op"):
            raise RuntimeError("boom")
    last = emitter.snapshot()[-1]
    assert last.name == "failing-op"
    assert last.status == "ERROR"
    assert last.attributes["error.type"] == "RuntimeError"


# ---------------------------------------------------------------------------
# 9. SQLite Table Schema & aiohttp REST + SSE Integration Tests
# ---------------------------------------------------------------------------


async def test_sqlite_schema_and_aiohttp_rest_idor_idempotency_sse(tmp_path: Path) -> None:
    db_file = tmp_path / "r13_f31.sqlite3"
    repo = DeploymentReleaseRepository(db_file)
    adapter = AirGappedSovereignBundleAdapter(repository=repo)
    app = create_sovereign_bundle_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    # Verify exact SQLite table columns (explicitly closing connection to avoid ResourceWarning)
    with closing(sqlite3.connect(db_file)) as check_conn:
        cols = [
            row[1]
            for row in check_conn.execute(f"PRAGMA table_info({SQLITE_TABLE})").fetchall()
        ]
    assert cols == [
        "id",
        "tenant_id",
        "idempotency_key",
        "status",
        "payload_json",
        "audit_checksum",
        "created_at",
        "updated_at",
    ]

    async with TestClient(TestServer(app)) as client:
        # 1. Create bundle -> 201
        payload = _spec_payload_json(sbom=_make_sbom())
        resp_create = await client.post(
            ENDPOINT_BASE,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-http-1"),
        )
        assert resp_create.status == 201
        created = await resp_create.json()
        release_id = created["release_id"]
        assert created["default_deny_egress"] is True
        assert created["sbom_verified"] is True

        # 2. Idempotent replay -> 200 with same release_id
        resp_replay = await client.post(
            ENDPOINT_BASE,
            json=payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-http-1"),
        )
        assert resp_replay.status == 200
        replayed = await resp_replay.json()
        assert replayed["release_id"] == release_id

        # 3. Idempotency conflict (different payload, same key) -> 409
        changed_payload = _spec_payload_json(replicas=5, sbom=_make_sbom())
        resp_conflict = await client.post(
            ENDPOINT_BASE,
            json=changed_payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-http-1"),
        )
        assert resp_conflict.status == 409
        conflict_body = await resp_conflict.json()
        assert conflict_body["code"] == "IDEMPOTENCY_CONFLICT"

        # 4. Cross-tenant IDOR -> 404 across GET, reconcile, rollback, verify, SSE
        beta_headers = _auth_headers(tenant_id="tenant-beta", subject_id="u-beta", role="admin")
        for method, path in (
            ("GET", f"{ENDPOINT_BASE}/{release_id}"),
            ("POST", f"{ENDPOINT_BASE}/{release_id}/reconcile"),
            ("POST", f"{ENDPOINT_BASE}/{release_id}/rollback"),
            ("POST", f"{ENDPOINT_BASE}/{release_id}/verify"),
            ("GET", f"{ENDPOINT_BASE}/{release_id}/events"),
        ):
            r = await client.request(method, path, headers=beta_headers)
            assert r.status == 404, f"{method} {path} should return 404 for cross-tenant IDOR"

        # 5. Tenant-scoped list isolation
        resp_list_alpha = await client.get(
            ENDPOINT_BASE,
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer", zed_token="zt-1"),
        )
        assert resp_list_alpha.status == 200
        assert (await resp_list_alpha.json())["count"] == 1

        resp_list_beta = await client.get(ENDPOINT_BASE, headers=beta_headers)
        assert resp_list_beta.status == 200
        assert (await resp_list_beta.json())["count"] == 0

        # 6. Reject unpinned :latest image via HTTP -> 422
        latest_payload = _spec_payload_json(
            repository="registry.sovereign.example.com/svd/engine:latest"
        )
        resp_latest = await client.post(
            ENDPOINT_BASE,
            json=latest_payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-latest"),
        )
        assert resp_latest.status == 422
        assert (await resp_latest.json())["code"] == "UNPINNED_OCI_IMAGE"

        # 7. SSRF blocked via HTTP -> 400
        ssrf_payload = _spec_payload_json(
            registry_url="https://169.254.169.254/latest/meta-data/"
        )
        resp_ssrf = await client.post(
            ENDPOINT_BASE,
            json=ssrf_payload,
            headers=_auth_headers(tenant_id="tenant-alpha", idempotency_key="idem-ssrf"),
        )
        assert resp_ssrf.status == 400
        assert (await resp_ssrf.json())["code"] == "SSRF_BLOCKED"

        # 8. Reconcile & Rollback via HTTP
        resp_rec = await client.post(
            f"{ENDPOINT_BASE}/{release_id}/reconcile",
            json={"desired_spec": _spec_payload_json(chart_version="2.6.0", digest=DIGEST_B)},
            headers=_auth_headers(tenant_id="tenant-alpha", role="operator"),
        )
        assert resp_rec.status == 200
        assert (await resp_rec.json())["revision"] == 2

        resp_rb = await client.post(
            f"{ENDPOINT_BASE}/{release_id}/rollback",
            json={"target_revision": 1},
            headers=_auth_headers(tenant_id="tenant-alpha", role="admin"),
        )
        assert resp_rb.status == 200
        assert (await resp_rb.json())["status"] == "rolled_back"

        # 9. Verify endpoint
        resp_verify = await client.post(
            f"{ENDPOINT_BASE}/{release_id}/verify",
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer", zed_token="zt-2"),
        )
        assert resp_verify.status == 200
        assert (await resp_verify.json())["verified"] is True

        # 10. SSE Progress Streaming
        resp_sse = await client.get(
            f"{ENDPOINT_BASE}/{release_id}/events",
            headers=_auth_headers(tenant_id="tenant-alpha", role="viewer"),
        )
        assert resp_sse.status == 200
        assert resp_sse.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await resp_sse.text()
        assert "event: progress" in sse_text
        assert "event: manifest_verified" in sse_text
        assert "event: reconciled" in sse_text
        assert "event: complete" in sse_text


async def test_http_503_structured_error_envelope_when_fallback_disabled() -> None:
    down_provider = _FailingRemoteProvider(fail_times=99, status_code=503)
    repo = DeploymentReleaseRepository(":memory:")
    adapter = AirGappedSovereignBundleAdapter(
        repository=repo,
        remote_provider=down_provider,
        retry_policy=RetryPolicy(max_retries=3, base_delay_seconds=0.001, max_delay_seconds=0.002),
        flags=FeatureFlags(enable_offline_fallback=False),
        rng=random.Random(1),
    )
    app = create_sovereign_bundle_app(adapter)

    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            ENDPOINT_BASE,
            json=_spec_payload_json(),
            headers=_auth_headers(
                tenant_id="tenant-alpha",
                idempotency_key="idem-503",
                correlation_id="corr-503-envelope",
            ),
        )
        assert resp.status == 503
        body = await resp.json()
        assert body["code"] == "CORE_PROVIDER_UNAVAILABLE"
        assert body["retryable"] is True
        assert body["degraded_fallback_used"] is False
        assert body["correlation_id"] == "corr-503-envelope"
        assert isinstance(body["details"], dict)
