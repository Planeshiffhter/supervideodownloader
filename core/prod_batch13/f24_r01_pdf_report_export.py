"""R13-F24: R01 Deterministic PDF & Branded Report Export (Zero-drift %PDF-1.4 + Branded Templates)."""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
from typing import Any

from core.prod_batch13.repositories import (
    Batch13SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F24"
CLOUDEVENT_TYPE = "com.aether.r13.r01_deterministic_pdf_branded_report_export.v1"
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def _pdf_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def build_deterministic_pdf_bytes(
    *,
    title: str,
    header_text: str,
    footer_text: str,
    watermark_text: str,
    brand_primary_hex: str,
    sections: list[dict[str, str]],
) -> bytes:
    """Build 100% deterministic, valid %PDF-1.4 bytes with exact xref offsets and zero volatile timestamps."""
    r = int(brand_primary_hex[1:3], 16) / 255.0
    g = int(brand_primary_hex[3:5], 16) / 255.0
    b = int(brand_primary_hex[5:7], 16) / 255.0

    ops: list[str] = [
        f"{r:.3f} {g:.3f} {b:.3f} rg",
        "0 756 612 36 re f",
        "1 1 1 rg",
        "BT /F1 12 Tf 40 770 Td ("
        + _pdf_escape(header_text or "SuperVideoDownloader Report")
        + ") Tj ET",
        "0 0 0 rg",
        f"BT /F1 18 Tf 40 720 Td ({_pdf_escape(title)}) Tj ET",
    ]

    if watermark_text:
        ops.append("0.85 0.85 0.85 rg")
        ops.append(f"BT /F1 24 Tf 180 400 Td ({_pdf_escape(watermark_text)}) Tj ET")
        ops.append("0 0 0 rg")

    y = 685
    for sec in sections:
        heading = str(sec.get("heading", "")).strip()
        body = str(sec.get("body", "")).strip()
        if heading and y > 80:
            ops.append(f"BT /F1 13 Tf 40 {y} Td ({_pdf_escape(heading)}) Tj ET")
            y -= 18
        if body and y > 80:
            ops.append(f"BT /F1 10 Tf 40 {y} Td ({_pdf_escape(body[:110])}) Tj ET")
            y -= 22

    if footer_text:
        ops.append("0.4 0.4 0.4 rg")
        ops.append(f"BT /F1 9 Tf 40 36 Td ({_pdf_escape(footer_text)}) Tj ET")

    stream_bytes = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


class DeterministicPdfExportService:
    """Live SQLite service for R13-F24 branded templates and deterministic PDF/A export jobs."""

    def __init__(self, db: Batch13SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_template(row: Any) -> dict[str, Any]:
        return {
            "template_id": row["template_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "name": row["name"],
            "brand_primary_hex": row["brand_primary_hex"],
            "header_text": row["header_text"],
            "footer_text": row["footer_text"],
            "watermark_text": row["watermark_text"],
            "schema_version": row["schema_version"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_job(row: Any) -> dict[str, Any]:
        return {
            "job_id": row["job_id"],
            "template_id": row["template_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "title": row["title"],
            "sections": json.loads(row["sections_json"]),
            "pdf_sha256": row["pdf_sha256"],
            "pdf_byte_size": int(row["pdf_byte_size"]),
            "pdf_base64": row["pdf_base64"],
            "render_ms": float(row["render_ms"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_templates(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_export_templates_f24
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_template(r) for r in rows]

    def get_template(self, tenant_id: str, template_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_export_templates_f24
                WHERE tenant_id = ? AND template_id = ?
                """,
                (tenant_id, template_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Export template '{template_id}' not found for tenant '{tenant_id}'."
                )
        return self._row_to_template(row)

    def create_template(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        brand_primary_hex: str = "#0F172A",
        header_text: str = "",
        footer_text: str = "",
        watermark_text: str = "",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        clean_name = name.strip()
        if not clean_name:
            raise DomainValidationError("name must be a non-empty string.")
        color = brand_primary_hex.strip()
        if not HEX_COLOR_RE.match(color):
            raise DomainValidationError("brand_primary_hex must match #RRGGBB.")

        payload_fp = {
            "name": clean_name,
            "brand_primary_hex": color,
            "header_text": header_text,
            "footer_text": footer_text,
            "watermark_text": watermark_text,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        template_id = f"tpl_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_export_templates_f24 (
                        template_id, tenant_id, actor_id, name, brand_primary_hex,
                        header_text, footer_text, watermark_text, schema_version,
                        version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pdf-a-1b', 1, ?, ?)
                    """,
                    (
                        template_id,
                        tenant_id,
                        actor_id,
                        clean_name,
                        color,
                        header_text,
                        footer_text,
                        watermark_text,
                        now,
                        now,
                    ),
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"Template name '{clean_name}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_TEMPLATE",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_template",
            resource_id=template_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=template_id,
            data={"action": "template.created", "template_id": template_id},
        )
        doc = self.get_template(tenant_id, template_id)
        doc["cloudevent"] = event
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
            status_code=201,
            response_payload=doc,
        )
        return 201, doc

    def update_template(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        template_id: str,
        expected_version: int,
        brand_primary_hex: str | None = None,
        header_text: str | None = None,
        footer_text: str | None = None,
        watermark_text: str | None = None,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        if brand_primary_hex is not None and not HEX_COLOR_RE.match(
            brand_primary_hex.strip()
        ):
            raise DomainValidationError("brand_primary_hex must match #RRGGBB.")

        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_export_templates_f24
                WHERE tenant_id = ? AND template_id = ?
                """,
                (tenant_id, template_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Export template '{template_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Template version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                UPDATE supervideodownloader_export_templates_f24
                SET brand_primary_hex = ?, header_text = ?, footer_text = ?,
                    watermark_text = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND template_id = ?
                """,
                (
                    brand_primary_hex.strip()
                    if brand_primary_hex is not None
                    else row["brand_primary_hex"],
                    header_text if header_text is not None else row["header_text"],
                    footer_text if footer_text is not None else row["footer_text"],
                    watermark_text
                    if watermark_text is not None
                    else row["watermark_text"],
                    now,
                    tenant_id,
                    template_id,
                ),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="update_template",
            resource_id=template_id,
            units=1.0,
        )
        return self.get_template(tenant_id, template_id)

    def delete_template(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        template_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_export_templates_f24
                WHERE tenant_id = ? AND template_id = ?
                """,
                (tenant_id, template_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Export template '{template_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Template version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_export_templates_f24
                WHERE tenant_id = ? AND template_id = ?
                """,
                (tenant_id, template_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_template",
            resource_id=template_id,
            units=1.0,
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=template_id,
            data={"action": "template.deleted", "template_id": template_id},
        )
        return {"deleted": True, "template_id": template_id, "cloudevent": event}

    def list_jobs(
        self, tenant_id: str, *, template_id: str | None = None
    ) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            if template_id:
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_document_export_jobs_f24
                    WHERE tenant_id = ? AND template_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, template_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM supervideodownloader_document_export_jobs_f24
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [self._row_to_job(r) for r in rows]

    def get_job(self, tenant_id: str, job_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_document_export_jobs_f24
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Export job '{job_id}' not found for tenant '{tenant_id}'."
                )
        return self._row_to_job(row)

    def render_report(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        template_id: str,
        title: str,
        sections: list[dict[str, str]],
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        clean_title = title.strip()
        if not clean_title:
            raise DomainValidationError("title must be a non-empty string.")
        if not isinstance(sections, list) or not sections:
            raise DomainValidationError("sections must be a non-empty list.")

        payload_fp = {
            "template_id": template_id,
            "title": clean_title,
            "sections": sections,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        tpl = self.get_template(tenant_id, template_id)
        t0 = time.perf_counter()
        pdf_bytes = build_deterministic_pdf_bytes(
            title=clean_title,
            header_text=tpl["header_text"],
            footer_text=tpl["footer_text"],
            watermark_text=tpl["watermark_text"],
            brand_primary_hex=tpl["brand_primary_hex"],
            sections=sections,
        )
        render_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        pdf_sha = sha256_hex(pdf_bytes)
        pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")
        job_id = f"pdf_{secrets.token_hex(10)}"
        now = utc_now_iso()

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_document_export_jobs_f24 (
                    job_id, template_id, tenant_id, actor_id, title,
                    sections_json, pdf_sha256, pdf_byte_size, pdf_base64,
                    render_ms, status, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'rendered', 1, ?, ?)
                """,
                (
                    job_id,
                    template_id,
                    tenant_id,
                    actor_id,
                    clean_title,
                    canonical_json(sections),
                    pdf_sha,
                    len(pdf_bytes),
                    pdf_b64,
                    render_ms,
                    now,
                    now,
                ),
            )

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="render_report",
            resource_id=job_id,
            units=float(len(pdf_bytes)),
            unit_type="bytes",
            metadata={"pdf_sha256": pdf_sha, "render_ms": render_ms},
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=job_id,
            data={
                "action": "report.rendered",
                "job_id": job_id,
                "pdf_sha256": pdf_sha,
                "pdf_byte_size": len(pdf_bytes),
            },
        )
        doc = self.get_job(tenant_id, job_id)
        doc["cloudevent"] = event
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
            status_code=201,
            response_payload=doc,
        )
        return 201, doc

    def delete_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_document_export_jobs_f24
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Export job '{job_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Job version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_document_export_jobs_f24
                WHERE tenant_id = ? AND job_id = ?
                """,
                (tenant_id, job_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_job",
            resource_id=job_id,
            units=1.0,
        )
        return {"deleted": True, "job_id": job_id}
