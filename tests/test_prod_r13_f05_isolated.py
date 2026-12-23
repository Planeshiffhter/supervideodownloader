"""Isolated 1-feature-per-PR regression tests for R13-F05."""

from __future__ import annotations

from pathlib import Path
from contextlib import closing
import pytest

from core.prod_batch9.f05_headless_json_rpc import HeadlessJsonRpcDaemonService
from core.prod_batch9.repositories import (
    Batch9SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
)


def test_r13_f05_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch9SqliteDatabase(
        tmp_path / "r13_f05.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = HeadlessJsonRpcDaemonService(db)
    assert svc is not None


def test_rpc_keeps_explicit_policy_and_rejects_invalid_calls(tmp_path):
    db = Batch9SqliteDatabase(
        tmp_path / "rpc.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = HeadlessJsonRpcDaemonService(db)
    identity = {"tenant_id": "owner", "actor_id": "operator"}
    for bad in ([], ["invalid"], [{}]):
        with pytest.raises(DomainValidationError, match="allowed_methods"):
            svc.create_daemon(**identity, daemon_name="local", allowed_methods=bad)
    _, daemon = svc.create_daemon(
        **identity, daemon_name="local", allowed_methods=["svd.status"]
    )
    args = identity | {"daemon_id": daemon["id"]}
    call = args | {
        "jsonrpc": "2.0",
        "method": "svd.status",
        "params": {},
        "request_id": "check",
    }
    for invalid in (
        {"method": []},
        {"params": []},
        {"params": {"value": float("nan")}},
        {"request_id": " "},
    ):
        with pytest.raises(DomainValidationError):
            svc.dispatch_rpc(**(call | invalid))
    with pytest.raises(ResourceNotFoundError):
        svc.dispatch_rpc(**(call | {"tenant_id": "foreign"}))
    with pytest.raises(DomainValidationError) as denied:
        svc.dispatch_rpc(**(call | {"method": "svd.resume"}))
    assert denied.value.code == "RPC_METHOD_DENIED"
    with pytest.raises(DomainValidationError):
        svc.update_daemon(**args, expected_version=1, status=[])
    result = svc.dispatch_rpc(**call)
    assert result["result"]["accepted"] is True
    svc.update_daemon(**args, expected_version=1, status="paused")
    with pytest.raises(OptimisticLockError):
        svc.update_daemon(**args, expected_version=1, status="active")
    with pytest.raises(DomainValidationError) as paused:
        svc.dispatch_rpc(**call)
    assert paused.value.code == "DAEMON_NOT_ACTIVE"
    with closing(db.connect()) as connection:
        rows = connection.execute(
            "SELECT COUNT(*) FROM svd_b9_f05_rpc_audit_chain"
        ).fetchone()
    assert rows[0] == 1


def test_daemon_dispatch_outbox_failure_rolls_back_and_retry_is_once(
    tmp_path, monkeypatch
):
    db = Batch9SqliteDatabase(
        tmp_path / "atomic.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = HeadlessJsonRpcDaemonService(db)
    identity = {"tenant_id": "a", "actor_id": "operator"}
    _, daemon = svc.create_daemon(
        **identity, daemon_name="fixture", allowed_methods=["svd.status"]
    )
    call = identity | {
        "daemon_id": daemon["id"],
        "jsonrpc": "2.0",
        "method": "svd.status",
        "params": {},
        "request_id": "same",
    }
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError, match="fixture outbox"):
        svc.dispatch_rpc(**call)
    with closing(db.connect()) as conn:
        assert (
            conn.execute("SELECT COUNT(*) FROM svd_b9_f05_rpc_audit_chain").fetchone()[
                0
            ]
            == 0
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM svd_b9_usage_ledger WHERE operation='rpc:svd.status'"
            ).fetchone()[0]
            == 0
        )
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.dispatch_rpc(**call)
    assert result["result"]["daemon_status"] == "active"
    assert svc.dispatch_rpc(**call) == result
    assert (
        svc.verify_audit_chain(tenant_id="a", daemon_id=daemon["id"])["checked_entries"]
        == 1
    )
    with pytest.raises(DomainValidationError):
        svc.dispatch_rpc(**(call | {"params": {"other": True}}))
    with pytest.raises(DomainValidationError):
        svc.dispatch_rpc(**(call | {"actor_id": "other"}))


def test_daemon_configuration_is_atomic_and_actor_bound(tmp_path, monkeypatch):
    db = Batch9SqliteDatabase(
        tmp_path / "config.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    svc = HeadlessJsonRpcDaemonService(db)
    args = {
        "tenant_id": "a",
        "actor_id": "operator",
        "daemon_name": "fixture",
        "allowed_methods": ["svd.status"],
        "idempotency_key": "create",
    }
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.create_daemon(**args)
    assert svc.list_daemons(tenant_id="a") == []
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.create_daemon(**args)
    assert svc.create_daemon(**args) == result
    with pytest.raises(DomainValidationError):
        svc.create_daemon(**(args | {"actor_id": "other"}))
    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.update_daemon(
            tenant_id="a",
            actor_id="operator",
            daemon_id=result[1]["id"],
            expected_version=1,
            status="paused",
        )
    assert (
        svc.get_daemon(tenant_id="a", daemon_id=result[1]["id"])["status"] == "active"
    )
