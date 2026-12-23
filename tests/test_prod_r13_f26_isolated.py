"""Isolated 1-feature-per-PR regression tests for R13-F26."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch14.f26_r25_branded_email import BrandedEmailEdgeService
from core.prod_batch14.repositories import Batch14SqliteDatabase


def test_r13_f26_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch14SqliteDatabase(tmp_path / "r13_f26.db", signing_secret="s" * 32)
    svc = BrandedEmailEdgeService(db)
    assert svc is not None
    assert svc.list_domains("tenant-alpha") == []
    assert svc.list_domains("tenant-beta") == []


def test_domain_registration_is_pending_and_atomic(tmp_path, monkeypatch):
    import pytest
    from contextlib import closing

    db = Batch14SqliteDatabase(tmp_path / "comms.db", signing_secret="s" * 32)
    svc = BrandedEmailEdgeService(db)
    args = dict(
        tenant_id="a",
        actor_id="admin",
        domain_name="example.invalid",
        idempotency_key="create",
    )
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.create_domain(**args)
    assert svc.list_domains("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", original)
    _, created = svc.create_domain(**args)
    assert created["status"] == "pending_verification"
    assert not created["dns_verified"]
    _, replay = svc.create_domain(**args)
    assert "reply_webhook_secret" not in replay
    with closing(db.connect()) as conn:
        assert (
            created["reply_webhook_secret"]
            not in conn.execute(
                "SELECT response_json FROM svd_batch14_idempotency WHERE idempotency_key='create'"
            ).fetchone()[0]
        )


def test_outbound_is_only_local_draft_metadata(tmp_path):
    import pytest
    from core.prod_batch14.repositories import DomainValidationError

    svc = BrandedEmailEdgeService(
        Batch14SqliteDatabase(tmp_path / "draft.db", signing_secret="s" * 32)
    )
    identity = dict(tenant_id="a", actor_id="admin")
    _, dom = svc.create_domain(**identity, domain_name="example.invalid")
    args = identity | dict(
        domain_id=dom["domain_id"],
        from_addr="sender@example.invalid",
        to_addr="recipient@example.invalid",
        subject="Fixture",
        body_text="Local only",
        expected_version=1,
    )
    with pytest.raises(DomainValidationError):
        svc.dispatch_outbound(**(args | {"from_addr": "sender@foreign.invalid"}))
    draft = svc.dispatch_outbound(**args)
    assert (
        draft["status"] == "draft_metadata"
        and not draft["sent"]
        and not draft["dkim_verified"]
    )


def test_local_reply_receipt_is_held_and_idempotent(tmp_path, monkeypatch):
    import pytest
    from contextlib import closing
    from core.prod_batch14.repositories import (
        DomainValidationError,
        canonical_json,
        hmac_sha256_hex,
        sha256_hex,
    )

    db = Batch14SqliteDatabase(tmp_path / "reply.db", signing_secret="s" * 32)
    svc = BrandedEmailEdgeService(db)
    identity = dict(tenant_id="a", actor_id="admin")
    _, dom = svc.create_domain(**identity, domain_name="example.invalid")
    draft = svc.dispatch_outbound(
        **identity,
        domain_id=dom["domain_id"],
        from_addr="team@example.invalid",
        to_addr="fixture@recipient.invalid",
        subject="Local draft",
        body_text="Fixture only",
        expected_version=1,
    )
    args = identity | dict(
        domain_id=dom["domain_id"],
        from_addr="fixture@recipient.invalid",
        to_addr="team@example.invalid",
        subject="Fixture reply",
        body_text="Reply only",
        thread_id=draft["thread_id"],
        event_id="fixture-event",
        webhook_secret=dom["reply_webhook_secret"],
    )
    envelope = {
        k: args[k]
        for k in (
            "tenant_id",
            "domain_id",
            "event_id",
            "thread_id",
            "from_addr",
            "to_addr",
            "subject",
        )
    } | {"version": 2, "body_sha256": sha256_hex(args["body_text"].encode())}
    args["signature_hmac"] = hmac_sha256_hex(
        args["webhook_secret"], canonical_json(envelope)
    )
    with pytest.raises(DomainValidationError):
        svc.ingest_inbound_reply(**(args | {"subject": "changed"}))
    original = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.ingest_inbound_reply(**args)
    assert svc.review_overview("a")["held_replies"] == 0
    monkeypatch.setattr(db, "emit_cloudevent", original)
    result = svc.ingest_inbound_reply(**args)
    assert result["status"] == "held_review" and not result["automatically_routed"]
    assert svc.ingest_inbound_reply(**args) == result
    assert svc.review_overview("a")["held_replies"] == 1
    assert svc.review_overview("foreign")["held_replies"] == 0
    with closing(db.connect()) as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM svd_batch14_usage_ledger WHERE operation='reply.held'"
            ).fetchone()[0]
            == 1
        )


def test_domain_and_draft_reject_bad_metadata(tmp_path):
    import pytest
    from core.prod_batch14.repositories import DomainValidationError

    svc = BrandedEmailEdgeService(
        Batch14SqliteDatabase(tmp_path / "bad.db", signing_secret="s" * 32)
    )
    identity = dict(tenant_id="a", actor_id="admin")
    for value in ("bad..invalid", "-bad.invalid", "example.123"):
        with pytest.raises(DomainValidationError):
            svc.create_domain(**identity, domain_name=value)
    _, dom = svc.create_domain(**identity, domain_name="example.invalid")
    args = identity | dict(
        domain_id=dom["domain_id"],
        from_addr="team@example.invalid",
        to_addr="recipient@fixture.invalid",
        subject="Fixture",
        body_text="Local",
        expected_version=1,
    )
    for patch in (
        {"subject": "line\nnext"},
        {"to_addr": "recipient@ fixture.invalid"},
        {"body_text": "x" * 65537},
    ):
        with pytest.raises(DomainValidationError):
            svc.dispatch_outbound(**(args | patch))
    assert svc.review_overview("a")["drafts"] == 0
