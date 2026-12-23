"""F30 imported OCR metadata and atomic lifecycle regressions."""

import pytest

from core.prod_batch14.f30_r34_neural_ocr import NeuralOcrIngestionService
from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)


@pytest.fixture
def state(tmp_path):
    db = Batch14SqliteDatabase(tmp_path / "ocr.db", signing_secret="s" * 32)
    return db, NeuralOcrIngestionService(db)


def ingest(svc, **kwargs):
    return svc.ingest_attachment(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "filename": "fixture.png",
                "mime_type": "image/png",
                "content_bytes": b"fixture",
                "page_tokens": [
                    {
                        "page_num": 1,
                        "text": "<b>[link](example)</b>",
                        "confidence": 0.9,
                        "bbox": [0.1, 0.2, 0.3, 0.4],
                    }
                ],
                "idempotency_key": "first",
            }
            | kwargs
        )
    )


def test_ingestion_atomicity(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        ingest(svc)
    assert svc.list_jobs("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, job = ingest(svc)
    assert ingest(svc)[1] == job
    assert len(svc.list_jobs("a")) == 1


def test_import_is_not_verified_extraction(state):
    _, svc = state
    _, job = ingest(svc)
    assert job["status"] == "review_required"
    assert job["engine_invoked"] is False
    assert job["release_authoritative"] is False
    assert (
        "<b>" not in job["markdown_output"] and "[link](" not in job["markdown_output"]
    )
    with pytest.raises(DomainValidationError):
        svc.update_job_status(
            tenant_id="a",
            actor_id="alice",
            job_id=job["job_id"],
            status="verified",
            expected_version=1,
        )


def test_actor_bound_replay_and_deleted_record(state):
    _, svc = state
    _, job = ingest(svc)
    with pytest.raises(DomainValidationError):
        ingest(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_job(
            tenant_id="a", actor_id="bob", job_id=job["job_id"], expected_version=1
        )
    svc.delete_job(
        tenant_id="a", actor_id="alice", job_id=job["job_id"], expected_version=1
    )
    with pytest.raises(ResourceNotFoundError):
        ingest(svc)


@pytest.mark.parametrize(
    "bbox",
    [
        [0, 0, float("inf"), 1],
        [0, 0, 0.5, float("nan")],
        [0.5, 0.2, 0.1, 0.4],
        [-0.1, 0, 0.5, 1],
        [0, 0, 1.1, 1],
    ],
)
def test_invalid_boxes(state, bbox):
    _, svc = state
    with pytest.raises(DomainValidationError):
        ingest(
            svc,
            page_tokens=[
                {"page_num": 1, "text": "fixture", "confidence": 0.5, "bbox": bbox}
            ],
        )


def test_review_atomicity(state, monkeypatch):
    db, svc = state
    _, job = ingest(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.update_job_status(
            tenant_id="a",
            actor_id="alice",
            job_id=job["job_id"],
            status="reviewed",
            expected_version=1,
        )
    assert svc.get_job("a", job["job_id"])["version"] == 1


def test_legacy_metadata_never_promoted(state):
    db, svc = state
    _, job = ingest(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_ocr_extraction_jobs_f30 SET status='verified', routed_engine='surya-layout', markdown_output='<img src=x>'"
        )
    current = svc.get_job("a", job["job_id"])
    assert current["status"] == "review_required" and current["markdown_output"] == ""
    assert current["engine_invoked"] is False and current["boxes"] == []


def test_png_validation_and_missing_engine():
    import struct
    import zlib
    from core.prod_batch14.f30_local_ocr import (
        png_dimensions,
        local_preview,
        LocalOcrUnavailable,
    )

    def chunk(kind, data):
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data))
        )

    def png(width, height, raw):
        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b"")
        )

    fixture = png(1, 1, b"\x00\xff")
    assert png_dimensions(fixture) == (1, 1)
    for malformed in (
        fixture[:-1],
        fixture + b"trailing",
        png(5000, 1, b"\x00"),
        png(1, 1, b"\x00" * 1000),
        b"not png",
    ):
        with pytest.raises(DomainValidationError):
            png_dimensions(malformed)
    with pytest.raises(LocalOcrUnavailable):
        local_preview(fixture, executable="/nonexistent/fixture-tesseract")


def test_delete_atomic_and_no_duplicate_text_receipt(state, monkeypatch):
    db, svc = state
    _, job = ingest(svc)
    with db.use_connection() as conn:
        receipt = conn.execute(
            "SELECT response_json FROM svd_batch14_idempotency"
        ).fetchone()
        assert "link" not in receipt["response_json"]

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_job(
            tenant_id="a", actor_id="alice", job_id=job["job_id"], expected_version=1
        )
    assert svc.get_job("a", job["job_id"])["version"] == 1


def test_review_archive_and_tenant_scope(state):
    _, svc = state
    _, job = ingest(svc)
    with pytest.raises(ResourceNotFoundError):
        svc.get_job("foreign", job["job_id"])
    reviewed = svc.update_job_status(
        tenant_id="a",
        actor_id="alice",
        job_id=job["job_id"],
        status="reviewed",
        expected_version=1,
    )
    assert reviewed["version"] == 2 and not reviewed["release_authoritative"]
    archived = svc.update_job_status(
        tenant_id="a",
        actor_id="alice",
        job_id=job["job_id"],
        status="archived",
        expected_version=2,
    )
    assert archived["version"] == 3
    with pytest.raises(ResourceNotFoundError):
        ingest(svc)
