"""Isolated 1-feature-per-PR regression tests for R13-F24."""

from __future__ import annotations

from pathlib import Path

from core.prod_batch13.f24_r01_pdf_report_export import DeterministicPdfExportService
from core.prod_batch13.repositories import Batch13SqliteDatabase


def test_r13_f24_isolated_service_bootstrap(tmp_path: Path) -> None:
    db = Batch13SqliteDatabase(tmp_path / "r13_f24.db", signing_secret="s" * 32)
    svc = DeterministicPdfExportService(db)
    assert svc is not None
    assert svc.list_templates("tenant-alpha") == []
    assert svc.list_templates("tenant-beta") == []


def test_pdf_preserves_all_text_and_pages(tmp_path):
    from core.prod_batch13.f24_r01_pdf_report_export import (
        build_deterministic_pdf_bytes,
    )

    args = dict(
        title="Fixture",
        header_text="Header",
        footer_text="Footer",
        watermark_text="",
        brand_primary_hex="#123456",
        sections=[
            {
                "heading": f"Section {i}",
                "body": "Long report content " * 15 + f"END-MARKER-{i:02d}",
            }
            for i in range(30)
        ],
    )
    pdf = build_deterministic_pdf_bytes(**args)
    assert pdf == build_deterministic_pdf_bytes(**args)
    assert b"END-MARKER-29" in pdf
    assert b"END-MARKER-00" in pdf
    assert pdf.count(b"/Type /Page ") > 1
    (tmp_path / "fixture.pdf").write_bytes(pdf)


def test_failed_render_is_atomic(tmp_path, monkeypatch):
    import pytest

    db = Batch13SqliteDatabase(tmp_path / "atomic.db", signing_secret="s" * 32)
    svc = DeterministicPdfExportService(db)
    _, tpl = svc.create_template(tenant_id="a", actor_id="operator", name="fixture")
    args = dict(
        tenant_id="a",
        actor_id="operator",
        template_id=tpl["template_id"],
        title="Fixture",
        sections=[{"body": "A complete report"}],
        idempotency_key="report",
    )
    old = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.render_report(**args)
    assert svc.list_jobs("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", old)
    result = svc.render_report(**args)
    assert svc.render_report(**args) == result


def test_pdf_replay_is_actor_bound_and_deleted_job_not_replayed(tmp_path):
    import pytest
    from contextlib import closing
    from core.prod_batch13.repositories import (
        DomainValidationError,
        ResourceNotFoundError,
    )

    db = Batch13SqliteDatabase(tmp_path / "replay.db", signing_secret="s" * 32)
    svc = DeterministicPdfExportService(db)
    _, tpl = svc.create_template(tenant_id="a", actor_id="admin", name="Fixture")
    args = dict(
        tenant_id="a",
        actor_id="admin",
        template_id=tpl["template_id"],
        title="Fixture",
        sections=[{"body": "Café (sample) \\ text"}],
        idempotency_key="render",
    )
    _, job = svc.render_report(**args)
    assert not job["pdfa_conformance_verified"]
    with closing(db.connect()) as conn:
        replay = conn.execute(
            "SELECT response_json FROM svd_batch13_idempotency WHERE idempotency_key='render'"
        ).fetchone()[0]
        assert job["pdf_base64"] not in replay and "Café" not in replay
    with pytest.raises(DomainValidationError):
        svc.render_report(**(args | {"actor_id": "other"}))
    with pytest.raises(ResourceNotFoundError):
        svc.get_job("b", job["job_id"])
    svc.delete_job(
        tenant_id="a", actor_id="admin", job_id=job["job_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        svc.render_report(**args)


def test_renderer_rejects_unsupported_or_excess_content():
    import pytest
    from core.prod_batch13.f24_r01_pdf_report_export import (
        build_deterministic_pdf_bytes,
    )
    from core.prod_batch13.repositories import DomainValidationError

    args = dict(
        title="Fixture",
        header_text="",
        footer_text="",
        watermark_text="",
        brand_primary_hex="#123456",
        sections=[{"body": "valid"}],
    )
    for patch in (
        {"title": "বাংলা"},
        {"sections": [{"body": "x" * 32769}]},
        {"sections": [{"body": "\x00"}]},
        {"sections": [{"body": 123}]},
        {"brand_primary_hex": "#fff"},
        {"sections": [{"body": "a\n" * 3000}]},
    ):
        with pytest.raises(DomainValidationError):
            build_deterministic_pdf_bytes(**(args | patch))
