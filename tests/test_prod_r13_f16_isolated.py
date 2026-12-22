"""Isolated 1-feature-per-PR regression tests for R13-F16."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch12.f16_openapi_grpc_sdks import OpenApiGrpcSdkService
from core.prod_batch12.repositories import Batch12SqliteDatabase


def test_r13_f16_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch12SqliteDatabase(tmp_path / "r13_f16.db")
    svc = OpenApiGrpcSdkService(db, signing_secret="s" * 32)
    assert svc is not None
    assert svc.list_grants("tenant-alpha") == []
    assert svc.list_grants("tenant-beta") == []


def test_grant_credential_is_issued_once_and_revocation_is_terminal(tmp_path):
    from contextlib import closing
    import pytest
    from core.prod_batch12.repositories import DomainValidationError

    db = Batch12SqliteDatabase(tmp_path / "grant.db")
    svc = OpenApiGrpcSdkService(db, signing_secret="s" * 32)
    args = dict(grant_name="fixture", idempotency_key="once", scopes=[])
    issued = svc.create_grant("tenant", "actor", **args)
    token = issued["issued_token"]
    with closing(db.connect()) as conn:
        row = conn.execute(
            "SELECT response_json FROM svd_b12_idempotency_keys"
        ).fetchone()
        if token in row[0]:
            pytest.fail(
                "Credential material persisted in replay storage.", pytrace=False
            )
    assert issued["token_available"] is True
    retry = svc.create_grant("tenant", "actor", **args)
    assert retry["id"] == issued["id"] and retry["token_available"] is False
    assert "issued_token" not in retry and retry["scopes"] == []
    with pytest.raises(DomainValidationError):
        svc.create_grant("tenant", "different", **args)
    assert svc.verify_grant_token("tenant", token)["valid"]
    assert not svc.verify_grant_token("other", token)["valid"]
    revoked = svc.update_grant(
        "tenant", "actor", issued["id"], expected_version=1, status="revoked"
    )
    assert not svc.verify_grant_token("tenant", token)["valid"]
    with pytest.raises(DomainValidationError, match="cannot be reactivated"):
        svc.update_grant(
            "tenant",
            "actor",
            issued["id"],
            expected_version=revoked["version"],
            status="active",
        )


def test_grant_outbox_failure_rolls_back_and_parallel_replay_never_issues_twice(
    tmp_path,
):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor
    import pytest

    db = Batch12SqliteDatabase(tmp_path / "atomic.db")
    svc = OpenApiGrpcSdkService(db, signing_secret="s" * 32)
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "CREATE TRIGGER stop_event BEFORE INSERT ON svd_b12_cloudevents_outbox BEGIN SELECT RAISE(ABORT,'fixture failure'); END"
        )

    def create():
        return svc.create_grant(
            "tenant", "actor", grant_name="fixture", idempotency_key="once"
        )

    with pytest.raises(sqlite3.IntegrityError):
        create()
    assert svc.list_grants("tenant") == []
    with closing(db.connect()) as conn, conn:
        assert (
            conn.execute("SELECT count(*) FROM svd_b12_usage_ledger").fetchone()[0] == 0
        )
        assert (
            conn.execute("SELECT count(*) FROM svd_b12_idempotency_keys").fetchone()[0]
            == 0
        )
        conn.execute("DROP TRIGGER stop_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: create(), range(2)))
    assert results[0]["id"] == results[1]["id"]
    assert sum("issued_token" in x for x in results) == 1
    assert len(svc.list_grants("tenant")) == 1


def test_legacy_replay_is_redacted_without_reissuing(tmp_path):
    import json
    from contextlib import closing

    db = Batch12SqliteDatabase(tmp_path / "legacy.db")
    svc = OpenApiGrpcSdkService(db, signing_secret="s" * 32)
    args = dict(grant_name="fixture", idempotency_key="legacy")
    issued = svc.create_grant("tenant", "actor", **args)
    with closing(db.connect()) as conn, conn:
        # Emulate pre-upgrade replay metadata using an isolated synthetic grant.
        conn.execute(
            "UPDATE svd_b12_idempotency_keys SET response_json=?", (json.dumps(issued),)
        )
    replay = svc.create_grant("tenant", "actor", **args)
    assert "issued_token" not in replay and not replay["token_available"]
    with closing(db.connect()) as conn:
        raw = conn.execute(
            "SELECT response_json FROM svd_b12_idempotency_keys"
        ).fetchone()[0]
        assert "issued_token" not in json.loads(raw)
