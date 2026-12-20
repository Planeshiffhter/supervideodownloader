"""Unit tests for R13-F64 Immutable Transfer Audit Ledger."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch5.f64_audit_ledger import (
    GENESIS_HASH,
    ImmutableAuditLedgerService,
)
from core.prod_batch5.repositories import (
    Batch5SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    sha256_hex,
)


def _make_service(
    tmp_path: Path,
) -> tuple[Batch5SqliteDatabase, ImmutableAuditLedgerService]:
    db = Batch5SqliteDatabase(
        tmp_path / "batch5_f64.db",
        signing_secret="test-signing-secret-f64",
        encryption_key="test-encryption-key-f64",
    )
    return db, ImmutableAuditLedgerService(db)


def test_ledger_crud_and_events(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    status, created = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Primary Custody Ledger",
        retention_years=10,
        tsa_authority="rfc3161-corp-tsa",
        max_clock_skew_ms=3000,
    )
    assert status == 201
    assert created["head_hash"] == GENESIS_HASH
    assert created["entry_count"] == 0
    assert created["retention_years"] == 10
    assert created["status"] == "active"
    assert created["version"] == 1
    stream_id = created["ledger_stream_id"]

    fetched = svc.get_ledger(tenant_id="tenant-a", ledger_stream_id=stream_id)
    assert fetched == created

    listed = svc.list_ledgers(tenant_id="tenant-a")
    assert len(listed) == 1
    assert listed[0]["ledger_stream_id"] == stream_id

    updated = svc.update_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        expected_version=1,
        name="Renamed Custody Ledger",
        max_clock_skew_ms=4500,
    )
    assert updated["name"] == "Renamed Custody Ledger"
    assert updated["max_clock_skew_ms"] == 4500
    assert updated["version"] == 2
    assert updated["head_hash"] == GENESIS_HASH
    assert updated["retention_years"] == 10

    deleted = svc.delete_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        expected_version=2,
    )
    assert deleted["deleted"] is True
    assert deleted["purged_entries"] == 0

    with pytest.raises(ResourceNotFoundError):
        svc.get_ledger(tenant_id="tenant-a", ledger_stream_id=stream_id)
    assert svc.list_ledgers(tenant_id="tenant-a") == []

    events = db.list_cloudevents(tenant_id="tenant-a")
    event_types = {ev["type"] for ev in events}
    assert {
        "svd.r13_f64.ledger.created",
        "svd.r13_f64.ledger.updated",
        "svd.r13_f64.ledger.deleted",
    }.issubset(event_types)

    usage = db.list_usage(tenant_id="tenant-a", feature_id="R13-F64")
    assert len(usage) == 3


def test_worm_minimum_retention_rejected(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    with pytest.raises(DomainValidationError) as exc_low:
        svc.create_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Too Short",
            retention_years=3,
        )
    assert exc_low.value.code == "INVALID_RETENTION_YEARS"

    with pytest.raises(DomainValidationError) as exc_high:
        svc.create_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Too Long",
            retention_years=31,
        )
    assert exc_high.value.code == "INVALID_RETENTION_YEARS"

    with pytest.raises(DomainValidationError) as exc_skew:
        svc.create_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Bad Skew",
            max_clock_skew_ms=50,
        )
    assert exc_skew.value.code == "INVALID_CLOCK_SKEW_LIMIT"


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    code1, body1 = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Idempotent Stream",
        retention_years=7,
        idempotency_key="idem-001",
    )
    code2, body2 = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Idempotent Stream",
        retention_years=7,
        idempotency_key="idem-001",
    )
    assert code1 == code2 == 201
    assert body1 == body2

    with pytest.raises(DomainValidationError) as exc_conflict:
        svc.create_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            name="Different Stream Name",
            retention_years=7,
            idempotency_key="idem-001",
        )
    assert exc_conflict.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_locking_and_tenant_isolation(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    _, created = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Tenant A Ledger",
    )
    stream_id = created["ledger_stream_id"]

    with pytest.raises(ResourceNotFoundError):
        svc.get_ledger(tenant_id="tenant-b", ledger_stream_id=stream_id)
    assert svc.list_ledgers(tenant_id="tenant-b") == []

    svc.update_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        expected_version=1,
        name="Version 2 Name",
    )

    with pytest.raises(OptimisticLockError) as exc_upd:
        svc.update_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            expected_version=1,
            name="Stale Write",
        )
    assert exc_upd.value.current_version == 2

    with pytest.raises(OptimisticLockError) as exc_del:
        svc.delete_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            expected_version=1,
        )
    assert exc_del.value.current_version == 2


def test_append_three_chained_entries_and_verify(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, ledger = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Transfer Chain",
    )
    stream_id = ledger["ledger_stream_id"]

    e1 = svc.append_entry(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        transfer_ref="xfer-001",
        sha256_manifest=sha256_hex(b"manifest-1"),
        bytes_transferred=1024,
        custody_actor="svc-ingest",
    )
    e2 = svc.append_entry(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        transfer_ref="xfer-002",
        sha256_manifest=sha256_hex(b"manifest-2"),
        bytes_transferred=2048,
        custody_actor="svc-relay",
    )
    e3 = svc.append_entry(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        transfer_ref="xfer-003",
        sha256_manifest=sha256_hex(b"manifest-3"),
        bytes_transferred=4096,
        custody_actor="svc-archive",
    )

    assert e1["seq_no"] == 1 and e1["prev_hash"] == GENESIS_HASH
    assert e2["seq_no"] == 2 and e2["prev_hash"] == e1["entry_hash"]
    assert e3["seq_no"] == 3 and e3["prev_hash"] == e2["entry_hash"]
    assert e1["tsa_token"].startswith("rfc3161v1:")

    verdict = svc.verify_chain(tenant_id="tenant-a", ledger_stream_id=stream_id)
    assert verdict["verified"] is True
    assert verdict["chain_length"] == 3
    assert verdict["head_hash"] == e3["entry_hash"]
    assert verdict["tampered_seq_nos"] == []
    assert verdict["tsa_authority"] == "rfc3161-svd-local-tsa"

    appended_events = db.list_cloudevents(
        tenant_id="tenant-a", event_type="svd.r13_f64.entry.appended"
    )
    assert len(appended_events) == 3


def test_tamper_detection_manifest_and_tsa_token(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, ledger = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Tamper Check",
    )
    stream_id = ledger["ledger_stream_id"]

    for idx in range(1, 4):
        svc.append_entry(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            transfer_ref=f"xfer-{idx}",
            sha256_manifest=sha256_hex(f"payload-{idx}".encode()),
            bytes_transferred=512 * idx,
            custody_actor="svc-worker",
        )

    tampered_manifest = sha256_hex(b"forged-payload")
    with db.connect() as conn:
        conn.execute(
            """
            UPDATE svd_b5_audit_entries
            SET sha256_manifest = ?
            WHERE ledger_stream_id = ? AND seq_no = 2
            """,
            (tampered_manifest, stream_id),
        )

    verdict_manifest = svc.verify_chain(
        tenant_id="tenant-a", ledger_stream_id=stream_id
    )
    assert verdict_manifest["verified"] is False
    assert verdict_manifest["chain_length"] == 3
    assert verdict_manifest["tampered_seq_nos"] == [2]

    _, ledger2 = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="TSA Tamper Check",
    )
    stream_id2 = ledger2["ledger_stream_id"]
    for idx in range(1, 4):
        svc.append_entry(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id2,
            transfer_ref=f"tsa-xfer-{idx}",
            sha256_manifest=sha256_hex(f"tsa-payload-{idx}".encode()),
            bytes_transferred=256 * idx,
            custody_actor="svc-tsa",
        )

    with db.connect() as conn:
        conn.execute(
            """
            UPDATE svd_b5_audit_entries
            SET tsa_token = 'rfc3161v1:' || ?
            WHERE ledger_stream_id = ? AND seq_no = 3
            """,
            ("f" * 64, stream_id2),
        )

    verdict_tsa = svc.verify_chain(tenant_id="tenant-a", ledger_stream_id=stream_id2)
    assert verdict_tsa["verified"] is False
    assert verdict_tsa["tampered_seq_nos"] == [3]


def test_clock_skew_manifest_sealed_and_worm_delete_guards(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)
    _, ledger = svc.create_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        name="Guarded Ledger",
        max_clock_skew_ms=1000,
    )
    stream_id = ledger["ledger_stream_id"]

    with pytest.raises(DomainValidationError) as exc_skew:
        svc.append_entry(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            transfer_ref="xfer-skew",
            sha256_manifest=sha256_hex(b"ok"),
            bytes_transferred=100,
            custody_actor="svc-ingest",
            tsa_clock_skew_ms=1500,
        )
    assert exc_skew.value.code == "CLOCK_SKEW_EXCEEDED"

    with pytest.raises(DomainValidationError) as exc_manifest:
        svc.append_entry(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            transfer_ref="xfer-bad-hash",
            sha256_manifest="ABCDEF" * 10 + "abcd",
            bytes_transferred=100,
            custody_actor="svc-ingest",
        )
    assert exc_manifest.value.code == "INVALID_SHA256_MANIFEST"

    svc.append_entry(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        transfer_ref="xfer-valid",
        sha256_manifest=sha256_hex(b"valid"),
        bytes_transferred=500,
        custody_actor="svc-ingest",
        tsa_clock_skew_ms=-1000,
    )

    with pytest.raises(DomainValidationError) as exc_worm:
        svc.delete_ledger(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            expected_version=1,
            force_purge=False,
        )
    assert exc_worm.value.code == "WORM_RETENTION_LOCKED"

    sealed = svc.update_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        expected_version=1,
        status="sealed",
    )
    assert sealed["status"] == "sealed"

    with pytest.raises(DomainValidationError) as exc_sealed:
        svc.append_entry(
            tenant_id="tenant-a",
            actor_id="actor-1",
            ledger_stream_id=stream_id,
            transfer_ref="xfer-after-seal",
            sha256_manifest=sha256_hex(b"blocked"),
            bytes_transferred=10,
            custody_actor="svc-ingest",
        )
    assert exc_sealed.value.code == "LEDGER_SEALED"

    purged = svc.delete_ledger(
        tenant_id="tenant-a",
        actor_id="actor-1",
        ledger_stream_id=stream_id,
        expected_version=2,
        force_purge=True,
    )
    assert purged["deleted"] is True
    assert purged["purged_entries"] == 1

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b5_audit_entries "
            "WHERE ledger_stream_id = ?",
            (stream_id,),
        ).fetchone()["cnt"]
    assert remaining == 0
