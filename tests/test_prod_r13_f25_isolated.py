"""Isolated 1-feature-per-PR regression tests for R13-F25."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f25_r16_feature_flags import FeatureFlagsRolloutService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f25_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f25.db", signing_secret="s" * 32)
    svc = FeatureFlagsRolloutService(db)
    assert svc is not None
    assert svc.list_flags("tenant-alpha") == []
    assert svc.list_flags("tenant-beta") == []


def test_transitive_prerequisite_rollout_is_same_subject(tmp_path):
    svc = FeatureFlagsRolloutService(
        Batch13SqliteDatabase(tmp_path / "flags.db", signing_secret="s" * 32)
    )
    identity = dict(tenant_id="a", actor_id="admin")
    _, root = svc.create_flag(**identity, flag_key="root", rollout_pct=0)
    _, child = svc.create_flag(
        **identity, flag_key="child", rollout_pct=100, prerequisites=["root"]
    )
    _, leaf = svc.create_flag(
        **identity, flag_key="leaf", rollout_pct=100, prerequisites=["child"]
    )

    def evaluate():
        return svc.evaluate_flag(
            **identity, flag_id=leaf["flag_id"], subject_id="fixture"
        )

    assert evaluate()["assigned_variant"] == "control"
    svc.update_flag(
        **identity, flag_id=root["flag_id"], expected_version=1, rollout_pct=100
    )
    assert evaluate()["assigned_variant"] == "treatment"
    svc.update_flag(
        **identity, flag_id=root["flag_id"], expected_version=2, kill_switch=True
    )
    assert evaluate()["assigned_variant"] == "control"


def test_flag_create_is_atomic(tmp_path, monkeypatch):
    import pytest

    db = Batch13SqliteDatabase(tmp_path / "atomic.db", signing_secret="s" * 32)
    svc = FeatureFlagsRolloutService(db)
    args = dict(
        tenant_id="a", actor_id="admin", flag_key="fixture", idempotency_key="create"
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.create_flag(**args)
    assert svc.list_flags("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.create_flag(**args)
    assert svc.create_flag(**args) == result


def test_rollout_inputs_and_dependency_constraints(tmp_path):
    import pytest
    from core.prod_batch13.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    svc = FeatureFlagsRolloutService(
        Batch13SqliteDatabase(tmp_path / "validate.db", signing_secret="s" * 32)
    )
    identity = dict(tenant_id="a", actor_id="admin")
    args = identity | {"flag_key": "root"}
    for patch in (
        {"variants": ["control", "control"]},
        {"enabled": "false"},
        {"rollout_pct": True},
        {"rollout_pct": float("nan")},
        {"prerequisites": ["absent"]},
        {"salt": ""},
    ):
        with pytest.raises(DomainValidationError):
            svc.create_flag(**(args | patch))
    _, root = svc.create_flag(**args)
    _, child = svc.create_flag(**identity, flag_key="child", prerequisites=["root"])
    with pytest.raises(DomainValidationError):
        svc.update_flag(
            **identity,
            flag_id=root["flag_id"],
            expected_version=1,
            prerequisites=["child"],
        )
    with pytest.raises(DomainValidationError):
        svc.delete_flag(**identity, flag_id=root["flag_id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        svc.evaluate_flag(
            tenant_id="b",
            actor_id="admin",
            flag_id=child["flag_id"],
            subject_id="fixture",
        )


def test_failed_assignment_and_kill_switch_writes_roll_back(tmp_path, monkeypatch):
    import pytest
    from contextlib import closing

    db = Batch13SqliteDatabase(tmp_path / "receipt.db", signing_secret="s" * 32)
    svc = FeatureFlagsRolloutService(db)
    identity = dict(tenant_id="a", actor_id="admin")
    _, flag = svc.create_flag(**identity, flag_key="fixture", rollout_pct=100)
    args = identity | {"flag_id": flag["flag_id"], "subject_id": "subject"}
    original = db.append_usage_ledger

    def fail(**kwargs):
        raise RuntimeError("fixture usage")

    monkeypatch.setattr(db, "append_usage_ledger", fail)
    with pytest.raises(RuntimeError):
        svc.evaluate_flag(**args)
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_experiment_assignments_f25"
            ).fetchone()[0]
            == 0
        )
    with pytest.raises(RuntimeError):
        svc.update_flag(
            **identity, flag_id=flag["flag_id"], expected_version=1, kill_switch=True
        )
    monkeypatch.setattr(db, "append_usage_ledger", original)
    result = svc.evaluate_flag(**args)
    assert result["rollout_eligible"] and svc.evaluate_flag(**args) == result
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM supervideodownloader_experiment_assignments_f25"
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM svd_batch13_usage_ledger WHERE operation='evaluate_flag'"
            ).fetchone()[0]
            == 1
        )
