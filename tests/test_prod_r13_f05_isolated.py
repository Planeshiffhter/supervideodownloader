"""Isolated 1-feature-per-PR regression tests for R13-F05."""

from __future__ import annotations

from pathlib import Path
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
    with db.connect() as connection:
        rows = connection.execute(
            "SELECT COUNT(*) FROM svd_b9_f05_rpc_audit_chain"
        ).fetchone()
    assert rows[0] == 1
