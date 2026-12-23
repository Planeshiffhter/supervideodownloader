"""Download Lifecycle Bridge connecting completed downloads to F08, F11, F14, and F20."""

from __future__ import annotations

import hashlib
from typing import Any


class DownloadLifecycleBridge:
    """Orchestrates post-download scanning, telemetry, search indexing, and billing metering."""

    def __init__(
        self,
        *,
        f08_scanner: Any,
        f11_telemetry: Any,
        f14_search: Any,
        f20_billing: Any,
    ) -> None:
        self.f08_scanner = f08_scanner
        self.f11_telemetry = f11_telemetry
        self.f14_search = f14_search
        self.f20_billing = f20_billing

    def process_completed_download(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        window_id: str,
        scanner_id: str,
        search_checkpoint_id: str,
        billing_entitlement_id: str,
        period_label: str,
        download_id: str,
        filename: str,
        payload_bytes: bytes,
        duration_ms: float,
        embedding: list[float],
        is_error: bool = False,
    ) -> dict[str, Any]:
        """Run a completed download through F08 scan, F11 telemetry, F14 search, and F20 billing."""
        digest = hashlib.sha256(payload_bytes).hexdigest()
        size_bytes = len(payload_bytes)

        # Step 1: Scan and quarantine check via F08.
        scan_result = self.f08_scanner.scan_artifact(
            tenant_id=tenant_id,
            actor_id=actor_id,
            scanner_id=scanner_id,
            artifact_name=filename,
            artifact_bytes=payload_bytes,
        )
        quarantined = bool(scan_result["quarantined"])

        # Step 2: Record telemetry span via F11 (quarantined downloads are flagged as errors).
        span = self.f11_telemetry.ingest_span(
            tenant_id,
            actor_id,
            window_id,
            trace_id=f"dl-{download_id}",
            span_name="download.lifecycle",
            duration_ms=duration_ms,
            is_error=(is_error or quarantined),
        )
        span_id = span["id"]

        # Step 3: Index clean downloads in F14 hybrid search; skip quarantined artifacts.
        search_doc_id: str | None = None
        if not quarantined:
            doc = self.f14_search.index_document(
                tenant_id,
                actor_id,
                search_checkpoint_id,
                external_doc_id=download_id,
                title=filename,
                body_text=f"Download {filename} sha256={digest}",
                embedding=embedding,
                metadata={
                    "download_id": download_id,
                    "filename": filename,
                    "sha256": digest,
                    "size_bytes": size_bytes,
                },
            )
            search_doc_id = doc["id"]

        # Step 4: Meter download bandwidth and issue invoice via F20.
        delta_gb = max(0.0001, round(size_bytes / (1024**3), 6))
        invoice = self.f20_billing.meter_and_invoice(
            tenant_id,
            actor_id,
            billing_entitlement_id,
            period_label=period_label,
            delta_gb=delta_gb,
        )
        invoice_id = invoice["id"]

        return {
            "download_id": download_id,
            "filename": filename,
            "sha256": digest,
            "quarantined": quarantined,
            "scan_result": scan_result,
            "span_id": span_id,
            "search_doc_id": search_doc_id,
            "invoice_id": invoice_id,
            "size_bytes": size_bytes,
        }
