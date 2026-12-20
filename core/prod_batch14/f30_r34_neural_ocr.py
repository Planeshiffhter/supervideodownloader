"""R13-F30: R34 Neural OCR & R43 Attachment Ingestion."""

from __future__ import annotations

import json
import secrets
from typing import Any

from core.prod_batch14.repositories import (
    Batch14SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

ALLOWED_JOB_STATUSES: frozenset[str] = frozenset({"completed", "verified", "archived"})
TESSERACT_CONFIDENCE_THRESHOLD = 0.85
SURYA_CONFIDENCE_THRESHOLD = 0.65


def _select_ocr_engine(avg_confidence: float) -> str:
    """Route OCR workload based on average token confidence."""
    if avg_confidence >= TESSERACT_CONFIDENCE_THRESHOLD:
        return "tesseract-fast"
    if avg_confidence >= SURYA_CONFIDENCE_THRESHOLD:
        return "surya-layout"
    return "minicpm-v-fallback"


def _escape_md_cell(value: str) -> str:
    """Escape pipes and newlines for safe Markdown table rendering."""
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _normalize_page_tokens(page_tokens: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate and normalize OCR page tokens."""
    if not page_tokens:
        raise DomainValidationError("page_tokens must not be empty.")

    normalized: list[dict[str, Any]] = []
    for idx, token in enumerate(page_tokens):
        if not isinstance(token, dict):
            raise DomainValidationError(f"page_tokens[{idx}] must be a dict.")

        raw_page_num = token.get("page_num")
        if (
            isinstance(raw_page_num, bool)
            or not isinstance(raw_page_num, int)
            or raw_page_num < 1
        ):
            raise DomainValidationError(
                f"page_tokens[{idx}].page_num must be an integer >= 1."
            )

        raw_text = token.get("text")
        if not isinstance(raw_text, str):
            raise DomainValidationError(f"page_tokens[{idx}].text must be a string.")
        text = raw_text.strip()
        if not text:
            raise DomainValidationError(f"page_tokens[{idx}].text must not be empty.")

        raw_conf = token.get("confidence")
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            raise DomainValidationError(
                f"page_tokens[{idx}].confidence must be a number."
            )
        confidence = float(raw_conf)
        if not (0.0 <= confidence <= 1.0):
            raise DomainValidationError(
                f"page_tokens[{idx}].confidence must be between 0.0 and 1.0."
            )

        raw_bbox = token.get("bbox")
        if not isinstance(raw_bbox, (list, tuple)) or len(raw_bbox) != 4:
            raise DomainValidationError(
                f"page_tokens[{idx}].bbox must be a 4-element [x1, y1, x2, y2] sequence."
            )
        bbox: list[float] = []
        for coord_idx, coord in enumerate(raw_bbox):
            if isinstance(coord, bool) or not isinstance(coord, (int, float)):
                raise DomainValidationError(
                    f"page_tokens[{idx}].bbox[{coord_idx}] must be a number."
                )
            bbox.append(float(coord))

        normalized.append(
            {
                "page_num": raw_page_num,
                "text": text,
                "confidence": confidence,
                "bbox": bbox,
            }
        )
    return normalized


def _build_markdown_table(tokens: list[dict[str, Any]]) -> str:
    """Build a deterministic Markdown table summarizing extracted OCR tokens."""
    lines = [
        "| Page | Text | Confidence | BBox |",
        "| --- | --- | --- | --- |",
    ]
    for token in tokens:
        cell_text = _escape_md_cell(token["text"])
        conf_str = f"{token['confidence']:.4f}"
        bbox_str = "[" + ", ".join(f"{coord:g}" for coord in token["bbox"]) + "]"
        lines.append(
            f"| {token['page_num']} | {cell_text} | {conf_str} | `{bbox_str}` |"
        )
    return "\n".join(lines)


class NeuralOcrIngestionService:
    """Service layer for R13-F30: Neural OCR extraction & attachment ingestion."""

    FEATURE_CODE = "R13-F30"
    CLOUDEVENT_TYPE = "com.aether.r13.r34_neural_ocr_r43_attachment_ingestion.v1"

    def __init__(self, db: Batch14SqliteDatabase) -> None:
        self._db = db

    def list_jobs(self, tenant_id: str) -> list[dict[str, Any]]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_job(self, tenant_id: str, job_id: str) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"OCR job '{job_id}' not found for tenant '{tenant_id}'."
                )
            box_rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_ocr_page_boxes_f30
                WHERE tenant_id = ? AND job_id = ?
                ORDER BY page_num ASC, rowid ASC
                """,
                (tenant_id, job_id),
            ).fetchall()
        job = dict(row)
        boxes: list[dict[str, Any]] = []
        for box_row in box_rows:
            box = dict(box_row)
            box["bbox"] = json.loads(box["bbox_json"])
            boxes.append(box)
        job["boxes"] = boxes
        return job

    def ingest_attachment(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        filename: str,
        mime_type: str,
        content_bytes: bytes,
        page_tokens: list[dict[str, Any]],
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self._db.enforce_guards(tenant_id)

        clean_filename = filename.strip()
        clean_mime_type = mime_type.strip().lower()
        if not clean_filename:
            raise DomainValidationError("filename must not be empty.")
        if not clean_mime_type:
            raise DomainValidationError("mime_type must not be empty.")
        if not content_bytes:
            raise DomainValidationError("content_bytes must not be empty.")

        normalized_tokens = _normalize_page_tokens(page_tokens)
        content_sha256 = sha256_hex(content_bytes)

        request_payload = {
            "filename": clean_filename,
            "mime_type": clean_mime_type,
            "content_sha256": content_sha256,
            "page_tokens": normalized_tokens,
        }
        cached = self._db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        avg_confidence = round(
            sum(t["confidence"] for t in normalized_tokens) / len(normalized_tokens),
            6,
        )
        routed_engine = _select_ocr_engine(avg_confidence)
        page_count = len({t["page_num"] for t in normalized_tokens})
        markdown_output = _build_markdown_table(normalized_tokens)

        job_id = f"ocr_{secrets.token_hex(8)}"
        now = utc_now_iso()
        stored_boxes: list[dict[str, Any]] = []

        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ocr_extraction_jobs_f30 (
                    job_id, tenant_id, actor_id, filename, mime_type,
                    content_sha256, routed_engine, avg_confidence, page_count,
                    markdown_output, status, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', 1, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    actor_id,
                    clean_filename,
                    clean_mime_type,
                    content_sha256,
                    routed_engine,
                    avg_confidence,
                    page_count,
                    markdown_output,
                    now,
                    now,
                ),
            )
            for token in normalized_tokens:
                box_id = f"box_{secrets.token_hex(8)}"
                bbox_json = canonical_json(token["bbox"])
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_ocr_page_boxes_f30 (
                        box_id, job_id, tenant_id, page_num, text_token,
                        confidence, bbox_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        box_id,
                        job_id,
                        tenant_id,
                        token["page_num"],
                        token["text"],
                        token["confidence"],
                        bbox_json,
                    ),
                )
                stored_boxes.append(
                    {
                        "box_id": box_id,
                        "job_id": job_id,
                        "tenant_id": tenant_id,
                        "page_num": token["page_num"],
                        "text_token": token["text"],
                        "confidence": token["confidence"],
                        "bbox_json": bbox_json,
                        "bbox": token["bbox"],
                    }
                )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="ingest_attachment",
            resource_id=job_id,
            units=float(page_count),
            unit_type="ocr_page",
            metadata={
                "filename": clean_filename,
                "mime_type": clean_mime_type,
                "content_sha256": content_sha256,
                "routed_engine": routed_engine,
                "avg_confidence": avg_confidence,
                "box_count": len(stored_boxes),
            },
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"job/{job_id}",
            data={
                "action": "attachment_ingested",
                "job_id": job_id,
                "filename": clean_filename,
                "mime_type": clean_mime_type,
                "content_sha256": content_sha256,
                "routed_engine": routed_engine,
                "avg_confidence": avg_confidence,
                "page_count": page_count,
                "box_count": len(stored_boxes),
                "status": "completed",
                "version": 1,
            },
        )

        response: dict[str, Any] = {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "filename": clean_filename,
            "mime_type": clean_mime_type,
            "content_sha256": content_sha256,
            "routed_engine": routed_engine,
            "avg_confidence": avg_confidence,
            "page_count": page_count,
            "markdown_output": markdown_output,
            "status": "completed",
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "boxes": stored_boxes,
            "cloudevent_id": event["id"],
        }
        self._db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=self.FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=response,
        )
        return 201, response

    def update_job_status(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        status: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        clean_status = status.strip().lower()
        if clean_status not in ALLOWED_JOB_STATUSES:
            raise DomainValidationError(
                f"status must be one of {sorted(ALLOWED_JOB_STATUSES)}."
            )

        now = utc_now_iso()
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"OCR job '{job_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on OCR job '{job_id}': "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                """
                UPDATE supervideodownloader_ocr_extraction_jobs_f30
                SET status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND job_id = ? AND version = ?
                """,
                (clean_status, now, tenant_id, job_id, expected_version),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_ocr_extraction_jobs_f30
                    WHERE tenant_id = ? AND job_id = ?
                    """,
                    (tenant_id, job_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict on OCR job '{job_id}'.",
                    current_version=int(refreshed["version"]) if refreshed else -1,
                )

            updated_row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()

        new_version = expected_version + 1
        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="update_job_status",
            resource_id=job_id,
            units=1.0,
            unit_type="ocr_job",
            metadata={"status": clean_status, "version": new_version},
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"job/{job_id}",
            data={
                "action": "job_status_updated",
                "job_id": job_id,
                "status": clean_status,
                "previous_version": expected_version,
                "version": new_version,
            },
        )

        result = dict(updated_row) if updated_row is not None else {"job_id": job_id}
        result["cloudevent_id"] = event["id"]
        return result

    def delete_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._db.enforce_guards(tenant_id)

        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"OCR job '{job_id}' not found for tenant '{tenant_id}'."
                )
            current_version = int(row["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version conflict on OCR job '{job_id}': "
                    f"expected {expected_version}, found {current_version}.",
                    current_version=current_version,
                )

            cursor = conn.execute(
                """
                DELETE FROM supervideodownloader_ocr_extraction_jobs_f30
                WHERE tenant_id = ? AND job_id = ? AND version = ?
                """,
                (tenant_id, job_id, expected_version),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM supervideodownloader_ocr_extraction_jobs_f30
                    WHERE tenant_id = ? AND job_id = ?
                    """,
                    (tenant_id, job_id),
                ).fetchone()
                raise OptimisticLockError(
                    f"Version conflict on OCR job '{job_id}'.",
                    current_version=int(refreshed["version"]) if refreshed else -1,
                )

        self._db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            operation="delete_job",
            resource_id=job_id,
            units=1.0,
            unit_type="ocr_job",
            metadata={"deleted_version": expected_version},
        )
        event = self._db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=self.FEATURE_CODE,
            event_type=self.CLOUDEVENT_TYPE,
            subject=f"job/{job_id}",
            data={
                "action": "job_deleted",
                "job_id": job_id,
                "deleted_version": expected_version,
            },
        )

        return {
            "deleted": True,
            "job_id": job_id,
            "version": expected_version,
            "cloudevent_id": event["id"],
        }
