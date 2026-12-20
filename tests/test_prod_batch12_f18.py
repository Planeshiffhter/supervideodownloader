"""Tests for Production Batch 12 Feature R13-F18 (R08 Zero-Knowledge E2EE Sensitive Vault Mode)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch12.f18_r08_e2ee_vault import (
    F18_EVENT_TYPE,
    ZeroKnowledgeE2eeVaultService,
)
from core.prod_batch12.repositories import (
    Batch12SharedRepository,
    Batch12SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
    hmac_sha256_hex,
    pbkdf2_sha256_hex,
)

SIGNING_SECRET = "test-b12-f18-signing-secret-material"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def db(tmp_path: Path) -> Batch12SqliteDatabase:
    return Batch12SqliteDatabase(tmp_path / "batch12_f18.db")


@pytest.fixture
def service(db: Batch12SqliteDatabase) -> ZeroKnowledgeE2eeVaultService:
    return ZeroKnowledgeE2eeVaultService(db, signing_secret=SIGNING_SECRET)


@pytest.fixture
def shared(db: Batch12SqliteDatabase) -> Batch12SharedRepository:
    return Batch12SharedRepository(db, signing_secret=SIGNING_SECRET)


def test_vault_crud_and_hash_chained_audit_ledger(
    service: ZeroKnowledgeE2eeVaultService,
) -> None:
    v1 = service.create_vault(
        "tenant-a",
        "actor-1",
        vault_name="primary-vault",
        cipher_suite="MLS_128_DHKEMX25519_AES128GCM_SHA256",
        rebac_graph={"viewer": ["editor"], "editor": ["owner"], "owner": []},
    )
    assert v1["id"].startswith("vlt_")
    assert v1["tenant_id"] == "tenant-a"
    assert v1["vault_name"] == "primary-vault"
    assert v1["allow_downgrade"] is False
    assert len(v1["key_salt_hex"]) == 32
    assert v1["kdf_iterations"] == 120000
    assert v1["prev_ledger_hash"] == "0" * 64
    assert len(v1["audit_checksum"]) == 64
    assert v1["status"] == "active"
    assert v1["version"] == 1

    v2 = service.create_vault(
        "tenant-a",
        "actor-1",
        vault_name="secondary-vault",
        cipher_suite="MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512",
    )
    assert v2["prev_ledger_hash"] == v1["audit_checksum"]
    assert v2["audit_checksum"] != v1["audit_checksum"]

    vaults = service.list_vaults("tenant-a")
    assert {v["id"] for v in vaults} == {v1["id"], v2["id"]}

    fetched = service.get_vault("tenant-a", v1["id"])
    assert fetched["audit_checksum"] == v1["audit_checksum"]

    updated = service.update_vault(
        "tenant-a",
        "actor-1",
        v1["id"],
        expected_version=1,
        rebac_graph={"auditor": ["owner"], "owner": []},
        status="sealed",
    )
    assert updated["version"] == 2
    assert updated["status"] == "sealed"
    assert updated["prev_ledger_hash"] == v1["audit_checksum"]
    assert updated["audit_checksum"] != v1["audit_checksum"]
    assert updated["rebac_graph"] == {"auditor": ["owner"], "owner": []}


def test_e2ee_downgrade_rejected_on_create_and_update(
    service: ZeroKnowledgeE2eeVaultService,
) -> None:
    with pytest.raises(DomainValidationError) as exc_flag:
        service.create_vault(
            "tenant-a",
            "actor-1",
            vault_name="bad-flag-vault",
            allow_downgrade=True,
        )
    assert exc_flag.value.code == "E2EE_DOWNGRADE_FORBIDDEN"

    for bad_suite in ("PLAINTEXT", "NONE", "AES128_ECB", "TLS_12_NULL"):
        with pytest.raises(DomainValidationError) as exc_suite:
            service.create_vault(
                "tenant-a",
                "actor-1",
                vault_name=f"bad-{bad_suite.lower()}",
                cipher_suite=bad_suite,
            )
        assert exc_suite.value.code == "E2EE_DOWNGRADE_FORBIDDEN"

    vault = service.create_vault(
        "tenant-a",
        "actor-1",
        vault_name="immutable-e2ee-vault",
    )
    with pytest.raises(DomainValidationError) as exc_upd:
        service.update_vault(
            "tenant-a",
            "actor-1",
            vault["id"],
            expected_version=1,
            allow_downgrade=True,
        )
    assert exc_upd.value.code == "E2EE_DOWNGRADE_FORBIDDEN"


def test_rebac_dag_cycle_rejected(service: ZeroKnowledgeE2eeVaultService) -> None:
    with pytest.raises(DomainValidationError) as exc_self:
        service.create_vault(
            "tenant-a",
            "actor-1",
            vault_name="self-cycle",
            rebac_graph={"admin": ["admin"]},
        )
    assert exc_self.value.code == "DAG_CYCLE_DETECTED"

    with pytest.raises(DomainValidationError) as exc_cycle:
        service.create_vault(
            "tenant-a",
            "actor-1",
            vault_name="multi-cycle",
            rebac_graph={"a": ["b"], "b": ["c"], "c": ["a"]},
        )
    assert exc_cycle.value.code == "DAG_CYCLE_DETECTED"

    vault = service.create_vault("tenant-a", "actor-1", vault_name="acyclic-vault")
    with pytest.raises(DomainValidationError) as exc_upd_cycle:
        service.update_vault(
            "tenant-a",
            "actor-1",
            vault["id"],
            expected_version=1,
            rebac_graph={"r1": ["r2"], "r2": ["r1"]},
        )
    assert exc_upd_cycle.value.code == "DAG_CYCLE_DETECTED"


def test_envelope_seal_and_pbkdf2_hmac_verification(
    service: ZeroKnowledgeE2eeVaultService,
) -> None:
    vault = service.create_vault("tenant-a", "actor-1", vault_name="envelope-vault")
    secret_material = "client-side-ephemeral-key-material-xyz"
    nonce_hex = "a1b2c3d4e5f60708090a0b0c"
    ciphertext_b64 = "ZW5jcnlwdGVkLXNlbnNpdGl2ZS1wYXlsb2Fk"

    env = service.seal_envelope(
        "tenant-a",
        "actor-1",
        vault["id"],
        object_key="videos/secret.mp4.enc",
        ciphertext_b64=ciphertext_b64,
        nonce_hex=nonce_hex,
        client_key_material=secret_material,
    )
    assert env["id"].startswith("env_")
    assert env["vault_id"] == vault["id"]
    assert env["tenant_id"] == "tenant-a"
    assert env["object_key"] == "videos/secret.mp4.enc"
    assert env["cipher_suite"] == vault["cipher_suite"]

    expected_key = pbkdf2_sha256_hex(
        secret_material, vault["key_salt_hex"], iterations=vault["kdf_iterations"]
    )
    expected_mac = hmac_sha256_hex(
        expected_key,
        f"{vault['id']}|videos/secret.mp4.enc|{nonce_hex}|{ciphertext_b64}",
    )
    assert env["envelope_mac"] == expected_mac

    ok = service.verify_envelope(
        "tenant-a",
        vault["id"],
        env["id"],
        client_key_material=secret_material,
    )
    assert ok == {"verified": True, "envelope_id": env["id"]}

    wrong = service.verify_envelope(
        "tenant-a",
        vault["id"],
        env["id"],
        client_key_material="wrong-key-material",
    )
    assert wrong == {"verified": False, "envelope_id": env["id"]}

    envelopes = service.list_envelopes("tenant-a", vault["id"])
    assert len(envelopes) == 1
    assert envelopes[0]["id"] == env["id"]


def test_idempotency_replay_and_mismatch(
    service: ZeroKnowledgeE2eeVaultService,
) -> None:
    first = service.create_vault(
        "tenant-a",
        "actor-1",
        vault_name="idem-vault",
        idempotency_key="key-vault-1",
    )
    replay = service.create_vault(
        "tenant-a",
        "actor-1",
        vault_name="idem-vault",
        idempotency_key="key-vault-1",
    )
    assert replay == first

    with pytest.raises(DomainValidationError) as exc_mismatch:
        service.create_vault(
            "tenant-a",
            "actor-1",
            vault_name="different-vault-name",
            idempotency_key="key-vault-1",
        )
    assert exc_mismatch.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"

    env_first = service.seal_envelope(
        "tenant-a",
        "actor-1",
        first["id"],
        object_key="doc/1.enc",
        ciphertext_b64="Y2lwaGVyMQ==",
        nonce_hex="001122334455",
        client_key_material="secret-1",
        idempotency_key="key-env-1",
    )
    env_replay = service.seal_envelope(
        "tenant-a",
        "actor-1",
        first["id"],
        object_key="doc/1.enc",
        ciphertext_b64="Y2lwaGVyMQ==",
        nonce_hex="001122334455",
        client_key_material="secret-1",
        idempotency_key="key-env-1",
    )
    assert env_replay == env_first

    with pytest.raises(DomainValidationError) as exc_env_mismatch:
        service.seal_envelope(
            "tenant-a",
            "actor-1",
            first["id"],
            object_key="doc/1.enc",
            ciphertext_b64="Y2lwaGVyMg==",
            nonce_hex="001122334455",
            client_key_material="secret-1",
            idempotency_key="key-env-1",
        )
    assert exc_env_mismatch.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_optimistic_lock_and_cascading_delete(
    service: ZeroKnowledgeE2eeVaultService,
    db: Batch12SqliteDatabase,
) -> None:
    vault = service.create_vault("tenant-a", "actor-1", vault_name="lock-vault")
    service.seal_envelope(
        "tenant-a",
        "actor-1",
        vault["id"],
        object_key="obj/1.enc",
        ciphertext_b64="YWJjZA==",
        nonce_hex="deadbeef",
        client_key_material="k1",
    )
    service.update_vault(
        "tenant-a",
        "actor-1",
        vault["id"],
        expected_version=1,
        status="sealed",
    )

    with pytest.raises(OptimisticLockError) as exc_upd:
        service.update_vault(
            "tenant-a",
            "actor-1",
            vault["id"],
            expected_version=1,
            status="archived",
        )
    assert exc_upd.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_del:
        service.delete_vault("tenant-a", "actor-1", vault["id"], expected_version=1)
    assert exc_del.value.current_version == 2

    deleted = service.delete_vault(
        "tenant-a", "actor-1", vault["id"], expected_version=2
    )
    assert deleted["deleted"] is True
    assert deleted["deleted_envelopes"] == 1

    with db.connect() as conn:
        rem = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b12_f18_vault_envelopes WHERE vault_id = ?",
            (vault["id"],),
        ).fetchone()["cnt"]
    assert rem == 0


def test_cross_tenant_isolation(service: ZeroKnowledgeE2eeVaultService) -> None:
    vault = service.create_vault("tenant-a", "actor-a", vault_name="isolated-vault")
    env = service.seal_envelope(
        "tenant-a",
        "actor-a",
        vault["id"],
        object_key="secret.bin",
        ciphertext_b64="c2VjcmV0",
        nonce_hex="01020304",
        client_key_material="owner-key",
    )

    assert service.list_vaults("tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        service.get_vault("tenant-b", vault["id"])
    with pytest.raises(ResourceNotFoundError):
        service.update_vault(
            "tenant-b", "actor-b", vault["id"], expected_version=1, status="archived"
        )
    with pytest.raises(ResourceNotFoundError):
        service.delete_vault("tenant-b", "actor-b", vault["id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        service.list_envelopes("tenant-b", vault["id"])
    with pytest.raises(ResourceNotFoundError):
        service.verify_envelope(
            "tenant-b", vault["id"], env["id"], client_key_material="owner-key"
        )


def test_rate_limiter_and_circuit_breaker(db: Batch12SqliteDatabase) -> None:
    clock = FakeClock()
    limiter = TenantTokenBucketLimiter(capacity=2.0, refill_per_second=0.1, clock=clock)
    breaker = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=clock,
    )
    svc = ZeroKnowledgeE2eeVaultService(
        db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=limiter,
        circuit_breaker=breaker,
    )

    svc.create_vault("tenant-rl", "actor-1", vault_name="v1")
    svc.list_vaults("tenant-rl")
    with pytest.raises(RateLimitExceededError):
        svc.list_vaults("tenant-rl")

    # Independent tenant circuit breaker: 5 failures within 30s opens circuit
    for i in range(4):
        assert svc.record_upstream_failure("tenant-cb") is False
    assert svc.record_upstream_failure("tenant-cb") is True
    with pytest.raises(CircuitOpenError):
        svc.list_vaults("tenant-cb")

    clock.advance(31.0)
    assert svc.list_vaults("tenant-cb") == []


def test_usage_ledger_and_cloudevents_outbox(
    service: ZeroKnowledgeE2eeVaultService,
    shared: Batch12SharedRepository,
) -> None:
    vault = service.create_vault("tenant-obs", "actor-1", vault_name="obs-vault")
    service.seal_envelope(
        "tenant-obs",
        "actor-1",
        vault["id"],
        object_key="obs/item.enc",
        ciphertext_b64="b2Jz",
        nonce_hex="abcdef01",
        client_key_material="obs-secret",
    )
    service.update_vault(
        "tenant-obs", "actor-1", vault["id"], expected_version=1, status="sealed"
    )
    service.delete_vault("tenant-obs", "actor-1", vault["id"], expected_version=2)

    usage = shared.list_usage(tenant_id="tenant-obs", feature_code="R13-F18")
    assert {u["operation"] for u in usage} == {
        "create_vault",
        "seal_envelope",
        "update_vault",
        "delete_vault",
    }

    events = shared.list_cloudevents(tenant_id="tenant-obs", event_type=F18_EVENT_TYPE)
    assert len(events) == 4
    assert all(e["specversion"] == "1.0" for e in events)
    assert all(len(e["signature_hmac"]) == 64 for e in events)
    assert {e["data"]["action"] for e in events} == {
        "vault.created",
        "envelope.sealed",
        "vault.updated",
        "vault.deleted",
    }
