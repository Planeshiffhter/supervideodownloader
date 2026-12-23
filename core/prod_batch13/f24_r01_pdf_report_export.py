"""R13-F24: R01 Deterministic PDF & Branded Report Export (Zero-drift %PDF-1.4 + Branded Templates)."""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
import textwrap
from contextlib import closing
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


MAX_SECTIONS = 100
MAX_TEXT = 32768
MAX_PAGES = 64


def _text(value: Any, limit: int, *, multiline: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise DomainValidationError("Invalid or oversized report text.")
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    if any(not c.isprintable() and not (multiline and c == "\n") for c in value):
        raise DomainValidationError("Unsupported control character in report text.")
    try:
        value.encode("cp1252")
    except UnicodeEncodeError as exc:
        raise DomainValidationError(
            "Text requires a font outside this PDF renderer's supported character set."
        ) from exc
    return value


def _color(value: Any) -> str:
    if not isinstance(value, str) or not HEX_COLOR_RE.fullmatch(value.strip()):
        raise DomainValidationError("brand_primary_hex must match #RRGGBB.")
    return value.strip().upper()


def build_deterministic_pdf_bytes(
    *,
    title: str,
    header_text: str,
    footer_text: str,
    watermark_text: str,
    brand_primary_hex: str,
    sections: list[dict[str, str]],
) -> bytes:
    """Deterministic paginated PDF 1.4, not certified PDF/A."""
    title = _text(title, 120)
    header = _text(header_text, 70) or "SuperVideoDownloader Report"
    footer = _text(footer_text, 80)
    watermark = _text(watermark_text, 30)
    color = _color(brand_primary_hex)
    if (
        not title.strip()
        or not isinstance(sections, list)
        or not 1 <= len(sections) <= MAX_SECTIONS
    ):
        raise DomainValidationError("A title and bounded report sections are required.")
    lines: list[tuple[str, int]] = []
    total = 0
    for sec in sections:
        if not isinstance(sec, dict) or set(sec) - {"heading", "body"}:
            raise DomainValidationError(
                "Sections accept only heading and body strings."
            )
        heading = _text(sec.get("heading", ""), 240, multiline=True)
        body = _text(sec.get("body", ""), MAX_TEXT, multiline=True)
        total += len(heading) + len(body)
        if total > MAX_TEXT:
            raise DomainValidationError("Report text exceeds the total size limit.")
        for value, size, width in ((heading, 13, 65), (body, 10, 85)):
            if value:
                for paragraph in value.split("\n"):
                    lines.extend(
                        (line, size)
                        for line in (
                            textwrap.wrap(
                                paragraph, width=width, replace_whitespace=False
                            )
                            or [""]
                        )
                    )
        lines.append(("", 10))
    if not any(line for line, _ in lines):
        raise DomainValidationError("Report sections contain no text.")

    rgb = tuple(int(color[i : i + 2], 16) / 255.0 for i in (1, 3, 5))
    titles = textwrap.wrap(title, width=48)
    pages: list[list[str]] = []

    def text_at(value: str, size: int, x: int, y: int) -> str:
        return f"BT /F1 {size} Tf {x} {y} Td ({_pdf_escape(value)}) Tj ET"

    def new_page() -> tuple[list[str], int]:
        if len(pages) >= MAX_PAGES:
            raise DomainValidationError("Report exceeds the page limit.")
        ops = [
            f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg",
            "0 756 612 36 re f",
            "0 0 0 rg" if sum(rgb) / 3 > 0.55 else "1 1 1 rg",
            text_at(header, 12, 40, 770),
        ]
        if watermark:
            ops.extend(["0.9 0.9 0.9 rg", text_at(watermark, 24, 40, 400)])
        ops.append("0 0 0 rg")
        y = 720
        for line in titles:
            ops.append(text_at(line, 18, 40, y))
            y -= 23
        pages.append(ops)
        return ops, y - 14

    ops, y = new_page()
    for line, size in lines:
        if y < 78:
            ops, y = new_page()
        if line:
            ops.append(text_at(line, size, 40, y))
        y -= size + 5
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        f"2 0 obj\n<< /Type /Pages /Kids [{' '.join(f'{4 + i * 2} 0 R' for i in range(len(pages)))}] /Count {len(pages)} >>\nendobj\n".encode(
            "ascii"
        ),
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
    ]
    for i, page in enumerate(pages):
        page.extend(
            [
                "0.4 0.4 0.4 rg",
                text_at(footer, 9, 40, 36),
                text_at(f"Page {i + 1} of {len(pages)}", 9, 40, 50),
            ]
        )
        stream = ("\n".join(page) + "\n").encode("cp1252")
        obj = 4 + i * 2
        objects.extend(
            [
                f"{obj} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {obj + 1} 0 R >>\nendobj\n".encode(
                    "ascii"
                ),
                f"{obj + 1} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode(
                    "ascii"
                )
                + stream
                + b"endstream\nendobj\n",
            ]
        )
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets:
        buf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


class DeterministicPdfExportService:
    """Live SQLite service for R13-F24 branded templates and deterministic PDF 1.4 export jobs."""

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
            "schema_version": "pdf-1.4",
            "pdfa_conformance_verified": False,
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
            "pdfa_conformance_verified": False,
            "pdf_base64": row["pdf_base64"],
            "render_ms": float(row["render_ms"]),
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_templates(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with closing(self.db.connect()) as conn, conn:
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
        with closing(self.db.connect()) as conn, conn:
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
        clean_name = _text(name, 128).strip()
        if not clean_name:
            raise DomainValidationError("name must be a non-empty string.")
        color = _color(brand_primary_hex)
        _text(header_text, 70)
        _text(footer_text, 80)
        _text(watermark_text, 30)

        payload_fp = {
            "operation": "template.create",
            "actor_id": actor_id,
            "name": clean_name,
            "brand_primary_hex": color,
            "header_text": header_text,
            "footer_text": footer_text,
            "watermark_text": watermark_text,
        }
        template_id = f"tpl_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.transaction() as conn:
                cached = self.db.check_idempotency(
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=payload_fp,
                    connection=conn,
                )
                if cached is not None:
                    if not conn.execute(
                        "SELECT 1 FROM supervideodownloader_export_templates_f24 WHERE tenant_id=? AND template_id=?",
                        (tenant_id, cached[1]["template_id"]),
                    ).fetchone():
                        raise ResourceNotFoundError("Template no longer exists.")
                    return cached
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_export_templates_f24 (
                        template_id, tenant_id, actor_id, name, brand_primary_hex,
                        header_text, footer_text, watermark_text, schema_version,
                        version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pdf-1.4', 1, ?, ?)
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
                self.db.append_usage_ledger(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    operation="create_template",
                    resource_id=template_id,
                    units=1.0,
                )
                event = self.db.emit_cloudevent(
                    connection=conn,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    feature_code=FEATURE_CODE,
                    event_type=CLOUDEVENT_TYPE,
                    subject=template_id,
                    data={"action": "template.created", "template_id": template_id},
                )
                doc = self._row_to_template(
                    conn.execute(
                        "SELECT * FROM supervideodownloader_export_templates_f24 WHERE tenant_id=? AND template_id=?",
                        (tenant_id, template_id),
                    ).fetchone()
                )
                doc["cloudevent"] = event
                self.db.save_idempotency(
                    connection=conn,
                    tenant_id=tenant_id,
                    feature_code=FEATURE_CODE,
                    idempotency_key=idempotency_key,
                    request_payload=payload_fp,
                    status_code=201,
                    response_payload=doc,
                )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"Template name '{clean_name}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_TEMPLATE",
                ) from exc
            raise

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
        if brand_primary_hex is not None:
            brand_primary_hex = _color(brand_primary_hex)
        for value, limit in (
            (header_text, 70),
            (footer_text, 80),
            (watermark_text, 30),
        ):
            if value is not None:
                _text(value, limit)

        now = utc_now_iso()
        with self.db.transaction() as conn:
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="update_template",
                resource_id=template_id,
                units=1.0,
            )
            return self._row_to_template(
                conn.execute(
                    "SELECT * FROM supervideodownloader_export_templates_f24 WHERE tenant_id=? AND template_id=?",
                    (tenant_id, template_id),
                ).fetchone()
            )

    def delete_template(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        template_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_template",
                resource_id=template_id,
                units=1.0,
            )
            event = self.db.emit_cloudevent(
                connection=conn,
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
        with closing(self.db.connect()) as conn, conn:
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
        with closing(self.db.connect()) as conn, conn:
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
        clean_title = _text(title, 120).strip()
        if not clean_title:
            raise DomainValidationError("title must be a non-empty string.")
        if not isinstance(sections, list) or not 1 <= len(sections) <= MAX_SECTIONS:
            raise DomainValidationError("sections must be a non-empty list.")

        payload_fp = {
            "operation": "report.render",
            "actor_id": actor_id,
            "template_id": template_id,
            "title": clean_title,
            "sections": sections,
        }
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
                connection=conn,
            )
            if cached is not None:
                row = conn.execute(
                    "SELECT * FROM supervideodownloader_document_export_jobs_f24 WHERE tenant_id=? AND job_id=?",
                    (tenant_id, cached[1]["job_id"]),
                ).fetchone()
                if row is None:
                    raise ResourceNotFoundError("Export job no longer exists.")
                replay = self._row_to_job(row)
                replay["cloudevent"] = cached[1]["cloudevent"]
                return cached[0], replay

            tpl = conn.execute(
                "SELECT * FROM supervideodownloader_export_templates_f24 WHERE tenant_id=? AND template_id=?",
                (tenant_id, template_id),
            ).fetchone()
            if tpl is None:
                raise ResourceNotFoundError("Export template not found.")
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
                connection=conn,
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
                connection=conn,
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
            doc = self._row_to_job(
                conn.execute(
                    "SELECT * FROM supervideodownloader_document_export_jobs_f24 WHERE tenant_id=? AND job_id=?",
                    (tenant_id, job_id),
                ).fetchone()
            )
            doc["cloudevent"] = event
            self.db.save_idempotency(
                connection=conn,
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload_fp,
                status_code=201,
                response_payload={"job_id": job_id, "cloudevent": event},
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
        with self.db.transaction() as conn:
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
                connection=conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_job",
                resource_id=job_id,
                units=1.0,
            )
            return {"deleted": True, "job_id": job_id}
