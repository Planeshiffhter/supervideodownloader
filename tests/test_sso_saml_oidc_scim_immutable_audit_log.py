"""Comprehensive test suite for R13-F27: SSO (SAML/OIDC), SCIM 2.0 & Immutable Audit Log."""

from __future__ import annotations

import json
import random
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from enterprise.sso import (
    ADAPTER_APP_KEY,
    BASE_ENDPOINT,
    CLOUDEVENT_TYPE,
    CONTRACT_REF,
    FEATURE_ID,
    GENESIS_HASH,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    AiohttpR22RebacTransport,
    CircuitBreaker,
    CircuitBreakerConfig,
    FeatureFlags,
    OTelRingBuffer,
    RebacTuple,
    RebacTupleDiff,
    ScimSyncRequest,
    SSRFValidationError,
    SSRFValidator,
    SSOAssertionError,
    SSOAssertionVerifier,
    SsoScimAuditAdapter,
    SsoScimAuditStore,
    TrustedIssuerConfig,
    UpstreamTransportError,
    build_aiohttp_app,
    create_oidc_id_token,
    create_saml_assertion,
    validate_cloudevent_against_schema,
)

OIDC_ISSUER = "https://idp.example.com/oidc"
SAML_ISSUER = "https://idp.example.com/saml"
AUDIENCE = "supervideodownloader-enterprise"
SHARED_SECRET = "super-secret-signing-key-r13-f27"


class FakeClock:
    """Deterministic monotonic clock for circuit breaker tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class ScriptedR22Transport:
    """In-memory scripted R22 ReBAC transport for retry/circuit-breaker testing."""

    def __init__(self, outcomes: list[Exception | dict[str, Any]] | None = None) -> None:
        self._outcomes: list[Exception | dict[str, Any]] = list(outcomes or [])
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def apply_tuple_diff(
        self,
        *,
        tenant_id: str,
        sync_id: str,
        diff: RebacTupleDiff,
        correlation_id: str,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "tenant_id": tenant_id,
                "sync_id": sync_id,
                "diff": diff,
                "correlation_id": correlation_id,
            }
        )
        if self._outcomes:
            outcome = self._outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return {"applied": True, "sync_id": sync_id}

    async def close(self) -> None:
        self.closed = True


def _make_verifier() -> SSOAssertionVerifier:
    return SSOAssertionVerifier(
        {
            OIDC_ISSUER: TrustedIssuerConfig(
                issuer=OIDC_ISSUER,
                audience=AUDIENCE,
                shared_secret=SHARED_SECRET,
                group_role_map={
                    "idp-admins": "tenant_admin",
                    "idp-editors": "media_editor",
                    "idp-viewers": "viewer",
                },
                jwks_url="https://idp.example.com/.well-known/jwks.json",
                max_clock_skew_seconds=30,
            ),
            SAML_ISSUER: TrustedIssuerConfig(
                issuer=SAML_ISSUER,
                audience=AUDIENCE,
                shared_secret=SHARED_SECRET,
                group_role_map={
                    "saml-ops": "operator",
                    "saml-admins": "tenant_admin",
                },
                metadata_url="https://idp.example.com/saml/metadata.xml",
                max_clock_skew_seconds=30,
            ),
        }
    )


def _make_adapter(
    tmp_path: Path,
    *,
    transport: ScriptedR22Transport | None = None,
    clock: FakeClock | None = None,
    feature_flags: FeatureFlags | None = None,
    max_retries: int = 3,
) -> SsoScimAuditAdapter:
    store = SsoScimAuditStore(tmp_path / "r13_f27.sqlite3")
    breaker = CircuitBreaker(
        CircuitBreakerConfig(failure_threshold=5, recovery_timeout_seconds=30.0),
        clock=clock or FakeClock(),
    )
    return SsoScimAuditAdapter(
        store=store,
        verifier=_make_verifier(),
        transport=transport,
        circuit_breaker=breaker,
        otel=OTelRingBuffer(capacity=1000),
        feature_flags=feature_flags or FeatureFlags(),
        max_retries=max_retries,
        base_backoff_seconds=0.001,
        max_backoff_seconds=0.005,
        rng=random.Random(42),
    )


# ---------------------------------------------------------------------------
# 1. OWN-19 CloudEvent Schema Validation
# ---------------------------------------------------------------------------


async def test_own19_schema_validation_for_emitted_events(tmp_path: Path) -> None:
    adapter = _make_adapter(tmp_path)
    try:
        now = datetime.now(UTC)
        token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "user-alice",
                "aud": AUDIENCE,
                "nonce": "nonce-123",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=10)).timestamp()),
                "groups": ["idp-admins"],
            },
            SHARED_SECRET,
        )
        sso_res = await adapter.verify_sso_assertion(
            tenant_id="tenant-acme",
            protocol="oidc",
            assertion=token,
            expected_nonce="nonce-123",
        )
        assert validate_cloudevent_against_schema(sso_res.cloudevent.to_dict()) == []

        scim_res = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="idem-schema-1",
                operation="PUT",
                resource_type="Group",
                resource_id="eng",
                actor_id="scim-bot",
                members=("alice", "bob"),
                roles=("admin",),
            )
        )
        assert scim_res.cloudevent is not None
        ce_dict = scim_res.cloudevent.to_dict()
        assert ce_dict["type"] == CLOUDEVENT_TYPE
        assert ce_dict["data"]["contract_ref"] == CONTRACT_REF
        assert ce_dict["data"]["owner"] == OWNER_ID
        assert ce_dict["data"]["feature_id"] == FEATURE_ID
        assert validate_cloudevent_against_schema(ce_dict) == []

        # Negative schema validation checks
        bad_event = dict(ce_dict)
        bad_event["unexpected_field"] = "nope"
        bad_event["data"] = dict(ce_dict["data"], audit_entry_hash="not-a-sha256")
        violations = validate_cloudevent_against_schema(bad_event)
        assert any("unexpected_field" in v for v in violations)
        assert any("audit_entry_hash" in v for v in violations)
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 2. OIDC & SAML Assertion Verification & Rejection Cases
# ---------------------------------------------------------------------------


async def test_oidc_and_saml_verification_and_role_mapping(tmp_path: Path) -> None:
    adapter = _make_adapter(tmp_path)
    try:
        now = datetime.now(UTC)
        oidc_token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice@acme.io",
                "aud": [AUDIENCE, "other-app"],
                "nonce": "n-oidc-1",
                "nbf": int((now - timedelta(seconds=5)).timestamp()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=5)).timestamp()),
                "groups": ["idp-admins", "idp-editors", "unmapped-group"],
            },
            SHARED_SECRET,
        )
        oidc_res = await adapter.verify_sso_assertion(
            tenant_id="tenant-acme",
            protocol="oidc",
            assertion=oidc_token,
            expected_nonce="n-oidc-1",
            now=now,
        )
        assert oidc_res.protocol == "oidc"
        assert oidc_res.subject == "alice@acme.io"
        assert oidc_res.mapped_roles == ("media_editor", "tenant_admin")

        saml_env = create_saml_assertion(
            {
                "Issuer": SAML_ISSUER,
                "Audience": AUDIENCE,
                "Subject": "bob@acme.io",
                "InResponseTo": "req-saml-99",
                "NotBefore": (now - timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
                "NotOnOrAfter": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
                "Groups": ["saml-ops", "saml-admins"],
            },
            SHARED_SECRET,
        )
        saml_res = await adapter.verify_sso_assertion(
            tenant_id="tenant-acme",
            protocol="saml",
            assertion=saml_env,
            expected_nonce="req-saml-99",
            now=now,
        )
        assert saml_res.protocol == "saml"
        assert saml_res.subject == "bob@acme.io"
        assert saml_res.mapped_roles == ("operator", "tenant_admin")
    finally:
        await adapter.close()


async def test_oidc_and_saml_fail_closed_rejections(tmp_path: Path) -> None:
    adapter = _make_adapter(tmp_path)
    try:
        now = datetime.now(UTC)

        # Tampered OIDC signature
        valid_token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice",
                "aud": AUDIENCE,
                "nonce": "n1",
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            SHARED_SECRET,
        )
        hdr, payload, sig = valid_token.split(".")
        tampered = f"{hdr}.{payload}.{'A' * len(sig)}"
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="oidc", assertion=tampered, now=now
            )
        assert exc_info.value.code == "SSO_BAD_SIGNATURE"

        # Expired OIDC token (beyond 30s skew)
        expired_token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice",
                "aud": AUDIENCE,
                "exp": int((now - timedelta(seconds=60)).timestamp()),
            },
            SHARED_SECRET,
        )
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="oidc", assertion=expired_token, now=now
            )
        assert exc_info.value.code == "SSO_EXPIRED"

        # Future clock skew (nbf > now + 30s)
        future_token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice",
                "aud": AUDIENCE,
                "nbf": int((now + timedelta(seconds=90)).timestamp()),
                "exp": int((now + timedelta(minutes=10)).timestamp()),
            },
            SHARED_SECRET,
        )
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="oidc", assertion=future_token, now=now
            )
        assert exc_info.value.code == "SSO_CLOCK_SKEW"

        # Unknown issuer
        unknown_iss_token = create_oidc_id_token(
            {
                "iss": "https://evil.example.com",
                "sub": "alice",
                "aud": AUDIENCE,
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            SHARED_SECRET,
        )
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="oidc", assertion=unknown_iss_token, now=now
            )
        assert exc_info.value.code == "SSO_UNKNOWN_ISSUER"

        # Audience mismatch
        bad_aud_token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice",
                "aud": "wrong-audience",
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            SHARED_SECRET,
        )
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="oidc", assertion=bad_aud_token, now=now
            )
        assert exc_info.value.code == "SSO_AUDIENCE_MISMATCH"

        # Nonce mismatch
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme",
                protocol="oidc",
                assertion=valid_token,
                expected_nonce="different-nonce",
                now=now,
            )
        assert exc_info.value.code == "SSO_NONCE_MISMATCH"

        # SAML tampered payload
        saml_valid = create_saml_assertion(
            {
                "Issuer": SAML_ISSUER,
                "Audience": AUDIENCE,
                "Subject": "bob",
                "NotOnOrAfter": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
                "Groups": ["saml-ops"],
            },
            SHARED_SECRET,
        )
        saml_tampered = dict(saml_valid, Groups=["saml-admins"])
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="saml", assertion=saml_tampered, now=now
            )
        assert exc_info.value.code == "SSO_BAD_SIGNATURE"

        # SAML expired
        saml_expired = create_saml_assertion(
            {
                "Issuer": SAML_ISSUER,
                "Audience": AUDIENCE,
                "Subject": "bob",
                "NotOnOrAfter": (now - timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
            },
            SHARED_SECRET,
        )
        with pytest.raises(SSOAssertionError) as exc_info:
            await adapter.verify_sso_assertion(
                tenant_id="tenant-acme", protocol="saml", assertion=saml_expired, now=now
            )
        assert exc_info.value.code == "SSO_EXPIRED"

        # All rejections were recorded in the immutable audit log and chain remains valid
        verification = adapter.store.verify_audit_chain("tenant-acme")
        assert verification.valid is True
        assert verification.checked_entries == 8
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 3. Atomic SCIM-to-R22 Tuple Diffs & <50ms Propagation SLA
# ---------------------------------------------------------------------------


async def test_atomic_scim_group_and_user_tuple_diffs_and_sla(tmp_path: Path) -> None:
    adapter = _make_adapter(tmp_path)
    try:
        # 1. Group PUT
        put_res = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="scim-1",
                operation="PUT",
                resource_type="Group",
                resource_id="eng",
                actor_id="okta-scim",
                members=("u1", "u2", "u3"),
                roles=("editor", "viewer"),
            )
        )
        assert put_res.http_status == 201
        assert put_res.propagation_latency_ms < 50.0
        assert set(put_res.diff.to_dict()["added"]) == {
            "group:eng#member@user:u1",
            "group:eng#member@user:u2",
            "group:eng#member@user:u3",
            "tenant:tenant-acme#editor@group:eng",
            "tenant:tenant-acme#viewer@group:eng",
        }
        assert put_res.diff.removed == ()

        # 2. Group PATCH: add u4, remove u2, replace roles with admin
        patch_res = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="scim-2",
                operation="PATCH",
                resource_type="Group",
                resource_id="eng",
                actor_id="okta-scim",
                patch_operations=(
                    {"op": "add", "path": "members", "value": ["u4"]},
                    {"op": "remove", "path": "members", "value": ["u2"]},
                    {"op": "replace", "path": "roles", "value": ["admin"]},
                ),
            )
        )
        assert patch_res.http_status == 201
        assert patch_res.propagation_latency_ms < 50.0
        # Minimal diff: u1 and u3 are unchanged and NOT in added or removed
        assert set(patch_res.diff.to_dict()["added"]) == {
            "group:eng#member@user:u4",
            "tenant:tenant-acme#admin@group:eng",
        }
        assert set(patch_res.diff.to_dict()["removed"]) == {
            "group:eng#member@user:u2",
            "tenant:tenant-acme#editor@group:eng",
            "tenant:tenant-acme#viewer@group:eng",
        }

        # 3. User PUT & PATCH deactivation (active=False removes all user tuples)
        user_put = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="scim-3",
                operation="PUT",
                resource_type="User",
                resource_id="u9",
                actor_id="okta-scim",
                groups=("eng", "design"),
                roles=("auditor",),
            )
        )
        assert set(user_put.diff.to_dict()["added"]) == {
            "group:design#member@user:u9",
            "group:eng#member@user:u9",
            "tenant:tenant-acme#auditor@user:u9",
        }
        user_deact = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="scim-4",
                operation="PATCH",
                resource_type="User",
                resource_id="u9",
                actor_id="okta-scim",
                patch_operations=({"op": "replace", "path": "active", "value": False},),
            )
        )
        assert user_deact.diff.added == ()
        assert len(user_deact.diff.removed) == 3

        # 4. Group DELETE removes remaining group tuples
        del_res = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-acme",
                idempotency_key="scim-5",
                operation="DELETE",
                resource_type="Group",
                resource_id="eng",
                actor_id="okta-scim",
            )
        )
        assert del_res.diff.added == ()
        assert set(del_res.diff.to_dict()["removed"]) == {
            "group:eng#member@user:u1",
            "group:eng#member@user:u3",
            "group:eng#member@user:u4",
            "tenant:tenant-acme#admin@group:eng",
        }
        assert adapter.store.list_tuples("tenant-acme") == []

        # 5. Fail-closed write on invalid PATCH operation rolls back cleanly
        with pytest.raises(ValueError):
            await adapter.sync_scim(
                ScimSyncRequest(
                    tenant_id="tenant-acme",
                    idempotency_key="scim-bad",
                    operation="PATCH",
                    resource_type="Group",
                    resource_id="eng",
                    actor_id="okta-scim",
                    patch_operations=({"op": "explode", "path": "members", "value": ["u1"]},),
                )
            )
        assert adapter.store.verify_audit_chain("tenant-acme").valid is True
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 4. Immutable Hash-Chained Audit Log & Tamper / Deletion Detection
# ---------------------------------------------------------------------------


async def test_immutable_audit_triggers_and_tamper_deletion_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_tamper.sqlite3"
    store = SsoScimAuditStore(db_file)
    try:
        prev1, h1 = store.append_audit_entry(
            tenant_id="tenant-sec",
            event_type="SSO_OIDC_VERIFY",
            actor_id="alice",
            resource_ref="sso:oidc",
            payload={"step": 1},
        )
        assert prev1 == GENESIS_HASH
        prev2, h2 = store.append_audit_entry(
            tenant_id="tenant-sec",
            event_type="SCIM_PUT",
            actor_id="scim",
            resource_ref="group:eng",
            payload={"step": 2},
        )
        assert prev2 == h1
        prev3, _h3 = store.append_audit_entry(
            tenant_id="tenant-sec",
            event_type="SCIM_PATCH",
            actor_id="scim",
            resource_ref="group:eng",
            payload={"step": 3},
        )
        assert prev3 == h2

        ok = store.verify_audit_chain("tenant-sec")
        assert ok.valid is True
        assert ok.checked_entries == 3

        # Append-only SQLite triggers block UPDATE and DELETE directly
        raw_conn = sqlite3.connect(db_file)
        try:
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                raw_conn.execute(
                    "UPDATE supervideodownloader_immutable_audit_f27 SET payload_json = '{}' WHERE seq = 1"
                )
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                raw_conn.execute("DELETE FROM supervideodownloader_immutable_audit_f27 WHERE seq = 2")

            # Simulate rogue DBA dropping triggers and tampering with entry #2 payload
            raw_conn.execute("DROP TRIGGER trg_audit_f27_no_update;")
            raw_conn.execute("DROP TRIGGER trg_audit_f27_no_delete;")
            raw_conn.execute(
                """
                UPDATE supervideodownloader_immutable_audit_f27
                SET payload_json = '{"step":999}'
                WHERE seq = 2
                """
            )
            raw_conn.commit()
        finally:
            raw_conn.close()

        tampered = store.verify_audit_chain("tenant-sec")
        assert tampered.valid is False
        assert tampered.broken_index == 1
        assert tampered.reason is not None and "Hash tamper detected" in tampered.reason

        # Simulate rogue deletion of entry #2 (breaks chain link at index 1)
        raw_conn2 = sqlite3.connect(db_file)
        try:
            raw_conn2.execute("DELETE FROM supervideodownloader_immutable_audit_f27 WHERE seq = 2")
            raw_conn2.commit()
        finally:
            raw_conn2.close()

        deleted = store.verify_audit_chain("tenant-sec")
        assert deleted.valid is False
        assert deleted.broken_index == 1
        assert deleted.reason is not None and "Chain link mismatch" in deleted.reason
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. SSRF Blocking
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://idp.example.com/jwks",
        "file:///etc/passwd",
        "ftp://idp.example.com/jwks",
        "https://localhost/jwks",
        "https://127.0.0.1/jwks",
        "https://[::1]/jwks",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.5/r22",
        "https://172.16.0.10/r22",
        "https://192.168.1.50/r22",
        "https://rebac.service.internal/v1/tuples",
        "https://user:secret@idp.example.com/jwks",
    ],
)
def test_ssrf_validator_blocks_unsafe_urls(bad_url: str) -> None:
    validator = SSRFValidator()
    with pytest.raises(SSRFValidationError):
        validator.validate(bad_url)


def test_ssrf_validator_allows_public_https_and_enforces_on_verifier_and_transport() -> None:
    validator = SSRFValidator()
    ok = validator.validate("https://idp.example.com/.well-known/jwks.json")
    assert ok == "https://idp.example.com/.well-known/jwks.json"

    with pytest.raises(SSRFValidationError):
        SSOAssertionVerifier(
            {
                OIDC_ISSUER: TrustedIssuerConfig(
                    issuer=OIDC_ISSUER,
                    audience=AUDIENCE,
                    shared_secret=SHARED_SECRET,
                    jwks_url="https://169.254.169.254/jwks.json",
                )
            }
        )

    with pytest.raises(SSRFValidationError):
        AiohttpR22RebacTransport("https://127.0.0.1:8443/rebac")


# ---------------------------------------------------------------------------
# 6. Circuit Breaker (5 fails / 30s), 3 Jittered Retries & <500ms Fallback
# ---------------------------------------------------------------------------


async def test_retries_recover_on_429_and_5xx(tmp_path: Path) -> None:
    transport = ScriptedR22Transport(
        [
            UpstreamTransportError("rate limited", status_code=429, retryable=True),
            UpstreamTransportError("bad gateway", status_code=502, retryable=True),
            {"applied": True},
        ]
    )
    adapter = _make_adapter(tmp_path, transport=transport, max_retries=3)
    try:
        res = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-retry",
                idempotency_key="retry-1",
                operation="PUT",
                resource_type="Group",
                resource_id="ops",
                actor_id="scim",
                members=("u1",),
                roles=("operator",),
            )
        )
        assert res.http_status == 201
        assert res.degraded_fallback_used is False
        assert len(transport.calls) == 3
        assert adapter.circuit_breaker.state == "closed"
    finally:
        await adapter.close()


async def test_circuit_breaker_opens_and_degraded_fallback_under_500ms(tmp_path: Path) -> None:
    clock = FakeClock(initial=5000.0)
    # 5 consecutive 503 failures across 2 calls (call 1: 4 attempts; call 2: 1 attempt -> 5 fails -> open)
    transport = ScriptedR22Transport(
        [
            UpstreamTransportError("unavailable", status_code=503, retryable=True)
            for _ in range(10)
        ]
    )
    adapter = _make_adapter(tmp_path, transport=transport, clock=clock, max_retries=3)
    try:
        t0 = time.perf_counter()
        res1 = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-cb",
                idempotency_key="cb-1",
                operation="PUT",
                resource_type="Group",
                resource_id="sec",
                actor_id="scim",
                members=("u1",),
            )
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 500.0
        assert res1.http_status == 503
        assert res1.degraded_fallback_used is True
        assert res1.error_envelope is not None
        env1 = res1.error_envelope.to_dict()
        assert env1["code"] == PROVIDER_UNAVAILABLE_CODE
        assert env1["retryable"] is True
        assert env1["degraded_fallback_used"] is True
        assert len(transport.calls) == 4  # 1 initial + 3 retries

        # 5th failure opens the circuit immediately
        res2 = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-cb",
                idempotency_key="cb-2",
                operation="PUT",
                resource_type="Group",
                resource_id="sec2",
                actor_id="scim",
                members=("u2",),
            )
        )
        assert res2.http_status == 503
        assert adapter.circuit_breaker.state == "open"
        calls_when_opened = len(transport.calls)
        assert calls_when_opened == 5

        # While open, transport is NOT called at all and fallback stays <500ms
        res3 = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-cb",
                idempotency_key="cb-3",
                operation="PUT",
                resource_type="Group",
                resource_id="sec3",
                actor_id="scim",
                members=("u3",),
            )
        )
        assert res3.http_status == 503
        assert res3.propagation_latency_ms < 500.0
        assert len(transport.calls) == calls_when_opened
        assert len(adapter.store.list_fallback_staged("tenant-cb")) == 3

        # Advance 30s -> half_open, then recover on success
        clock.advance(30.0)
        assert adapter.circuit_breaker.state == "half_open"
        transport._outcomes.clear()  # next call succeeds
        res4 = await adapter.sync_scim(
            ScimSyncRequest(
                tenant_id="tenant-cb",
                idempotency_key="cb-4",
                operation="PUT",
                resource_type="Group",
                resource_id="sec4",
                actor_id="scim",
                members=("u4",),
            )
        )
        assert res4.http_status == 201
        assert adapter.circuit_breaker.state == "closed"
    finally:
        await adapter.close()


# ---------------------------------------------------------------------------
# 7. aiohttp REST + Tenant Isolation + IDOR (404) + Idempotency (201/200/409) + SSE + OTel
# ---------------------------------------------------------------------------


async def test_aiohttp_endpoints_idempotency_idor_sse_and_telemetry(tmp_path: Path) -> None:
    transport = ScriptedR22Transport()
    adapter = _make_adapter(tmp_path, transport=transport)
    app = build_aiohttp_app(adapter)
    assert app[ADAPTER_APP_KEY] is adapter

    async with TestClient(TestServer(app)) as client:
        # 1. SSO verify over HTTP (OIDC)
        now = datetime.now(UTC)
        token = create_oidc_id_token(
            {
                "iss": OIDC_ISSUER,
                "sub": "alice",
                "aud": AUDIENCE,
                "nonce": "http-nonce",
                "exp": int((now + timedelta(minutes=5)).timestamp()),
                "groups": ["idp-admins"],
            },
            SHARED_SECRET,
        )
        resp = await client.post(
            f"{BASE_ENDPOINT}/sso/verify",
            headers={"X-Tenant-ID": "tenant-a"},
            json={"protocol": "oidc", "assertion": token, "expected_nonce": "http-nonce"},
        )
        assert resp.status == 200
        sso_body = await resp.json()
        assert sso_body["mapped_roles"] == ["tenant_admin"]

        # Bad SSO assertion -> 401
        bad_resp = await client.post(
            f"{BASE_ENDPOINT}/sso/verify",
            headers={"X-Tenant-ID": "tenant-a"},
            json={"protocol": "oidc", "assertion": "not.a.jwt"},
        )
        assert bad_resp.status == 401

        # 2. SCIM sync idempotency: 201 -> 200 replay -> 409 conflict
        scim_payload = {
            "operation": "PUT",
            "resource_type": "Group",
            "resource_id": "admins",
            "actor_id": "okta-scim",
            "members": ["alice", "bob"],
            "roles": ["admin"],
        }
        r1 = await client.post(
            f"{BASE_ENDPOINT}/scim/sync",
            headers={"X-Tenant-ID": "tenant-a", "Idempotency-Key": "idem-http-1"},
            json=scim_payload,
        )
        assert r1.status == 201
        body1 = await r1.json()
        sync_id = body1["sync_id"]
        assert body1["replayed"] is False
        assert len(transport.calls) == 1

        # Identical replay -> 200 OK, no extra upstream call
        r2 = await client.post(
            f"{BASE_ENDPOINT}/scim/sync",
            headers={"X-Tenant-ID": "tenant-a", "Idempotency-Key": "idem-http-1"},
            json=scim_payload,
        )
        assert r2.status == 200
        body2 = await r2.json()
        assert body2["sync_id"] == sync_id
        assert body2["replayed"] is True
        assert len(transport.calls) == 1

        # Conflicting payload on same Idempotency-Key -> 409 Conflict
        r3 = await client.post(
            f"{BASE_ENDPOINT}/scim/sync",
            headers={"X-Tenant-ID": "tenant-a", "Idempotency-Key": "idem-http-1"},
            json={**scim_payload, "members": ["charlie"]},
        )
        assert r3.status == 409

        # Same Idempotency-Key on tenant-b -> 201 Created (isolated)
        r_b = await client.post(
            BASE_ENDPOINT,
            headers={"X-Tenant-ID": "tenant-b", "Idempotency-Key": "idem-http-1"},
            json=scim_payload,
        )
        assert r_b.status == 201

        # 3. Cross-tenant IDOR check -> 404 Not Found
        own_get = await client.get(
            f"{BASE_ENDPOINT}/scim/sync/{sync_id}",
            headers={"X-Tenant-ID": "tenant-a"},
        )
        assert own_get.status == 200

        idor_get = await client.get(
            f"{BASE_ENDPOINT}/scim/sync/{sync_id}",
            headers={"X-Tenant-ID": "tenant-b"},
        )
        assert idor_get.status == 404

        # 4. List tuples & audit log & verify chain
        tuples_resp = await client.get(
            f"{BASE_ENDPOINT}/scim/tuples",
            headers={"X-Tenant-ID": "tenant-a"},
        )
        assert tuples_resp.status == 200
        tuples_body = await tuples_resp.json()
        assert "group:admins#member@user:alice" in tuples_body["tuples"]

        audit_resp = await client.get(
            f"{BASE_ENDPOINT}/audit?verify=true",
            headers={"X-Tenant-ID": "tenant-a"},
        )
        assert audit_resp.status == 200
        audit_body = await audit_resp.json()
        assert audit_body["verification"]["valid"] is True
        assert len(audit_body["entries"]) == 3

        verify_resp = await client.get(
            f"{BASE_ENDPOINT}/audit/verify",
            headers={"X-Tenant-ID": "tenant-a"},
        )
        assert verify_resp.status == 200
        assert (await verify_resp.json())["valid"] is True

        # 5. SSE progress streaming
        sse_resp = await client.get(
            f"{BASE_ENDPOINT}/stream",
            headers={"X-Tenant-ID": "tenant-a"},
        )
        assert sse_resp.status == 200
        assert sse_resp.headers["Content-Type"].startswith("text/event-stream")
        sse_text = await sse_resp.text()
        assert "event: sso.verified" in sse_text
        assert "event: scim.synced" in sse_text
        assert "event: progress.complete" in sse_text

        # 6. OTel telemetry & feature flags
        tel_resp = await client.get(f"{BASE_ENDPOINT}/telemetry")
        assert tel_resp.status == 200
        tel_body = await tel_resp.json()
        assert tel_body["otel_buffer_capacity"] == 1000
        assert tel_body["otel_buffer_size"] >= 3
        assert tel_body["feature_flags"]["scim_atomic_sync_enabled"] is True

    assert transport.closed is True


def test_otel_ring_buffer_evicts_oldest_at_1000_capacity() -> None:
    ring = OTelRingBuffer(capacity=1000)
    for i in range(1050):
        ring.emit(name=f"span.{i}", status="OK", duration_ms=0.25, attributes={"seq": i})
    snap = ring.snapshot()
    assert ring.size == 1000
    assert len(snap) == 1000
    assert snap[0].name == "span.50"
    assert snap[-1].name == "span.1049"


def test_rebac_tuple_roundtrip_and_validation() -> None:
    t = RebacTuple.from_zanzibar("group:eng#member@user:alice")
    assert t.to_zanzibar() == "group:eng#member@user:alice"
    with pytest.raises(ValueError):
        RebacTuple.from_zanzibar("invalid-tuple-without-delimiters")
