"""Layer 4 PySide6 Desktop Control Panel for Production Batch 7 (R13-F71-R13-F75).

Exposes all five Production Batch 7 modules in dedicated tabs with authenticated
HTTP controls (Bearer token / X-API-Key, zero spoofable headers), optimistic-locking
delete support, explicit UI state badges, and formatted status/output display.
"""

from __future__ import annotations

import http.client
import json
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import quote, urlparse

from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8087"

VALID_UI_STATES: Final[frozenset[str]] = frozenset(
    {"loading", "empty", "error", "degraded", "success"}
)

_CLIENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    OSError,
    http.client.HTTPException,
    ValueError,
    RuntimeError,
    KeyError,
    TypeError,
)


class HttpStatusError(RuntimeError):
    """Raised when the Batch 7 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        if not isinstance(status, int):
            raise TypeError(f"status must be int, got {type(status).__name__}")
        if not isinstance(message, str):
            raise TypeError(f"message must be str, got {type(message).__name__}")
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch7FeatureSpec:
    """Metadata describing a Production Batch 7 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH7_FEATURES: Final[tuple[Batch7FeatureSpec, ...]] = (
    Batch7FeatureSpec(
        code="R13-F71",
        slug="smart-archive",
        title="Smart Archive",
        endpoint="/api/v2/supervideodownloader/smart-archive",
    ),
    Batch7FeatureSpec(
        code="R13-F72",
        slug="cost-chargeback",
        title="Cost Chargeback",
        endpoint="/api/v2/supervideodownloader/cost-chargeback",
    ),
    Batch7FeatureSpec(
        code="R13-F73",
        slug="unified-sdk",
        title="Unified SDK",
        endpoint="/api/v2/supervideodownloader/unified-sdk",
    ),
    Batch7FeatureSpec(
        code="R13-F74",
        slug="cdn-origin-shield",
        title="CDN Origin Shield",
        endpoint="/api/v2/supervideodownloader/cdn-origin-shield",
    ),
    Batch7FeatureSpec(
        code="R13-F75",
        slug="retention-purge",
        title="Retention Purge",
        endpoint="/api/v2/supervideodownloader/retention-purge",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch7FeatureSpec]] = {
    spec.code: spec for spec in BATCH7_FEATURES
}


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of record dicts from common API collection envelopes."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("items", "records", "data"):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


def _parse_float(raw: str, default: float) -> float:
    text = raw.strip()
    return float(text) if text else default


def _parse_int(raw: str, default: int) -> int:
    text = raw.strip()
    return int(text) if text else default


class ProdBatch7ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 7 (R13-F71-R13-F75)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch7ControlPanel")
        self._ui_state: str = "empty"

        root = QVBoxLayout(self)

        auth_form = QFormLayout()
        self.base_url_input = QLineEdit(DEFAULT_BASE_URL)
        self.base_url_input.setObjectName("batch7BaseUrlInput")
        self.api_key_input = QLineEdit()
        self.api_key_input.setObjectName("batch7ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("Optional X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setObjectName("batch7BearerTokenInput")
        self.bearer_token_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.bearer_token_input.setPlaceholderText(
            "Optional Bearer token (in-memory only)"
        )
        auth_form.addRow("Base URL:", self.base_url_input)
        auth_form.addRow("API Key (X-API-Key):", self.api_key_input)
        auth_form.addRow("Bearer Token:", self.bearer_token_input)
        root.addLayout(auth_form)

        status_row = QHBoxLayout()
        self.state_badge = QLabel("EMPTY")
        self.state_badge.setObjectName("batch7StateBadge")
        self.status_label = QLabel("Ready. Select a tab and click Refresh.")
        self.status_label.setObjectName("batch7StatusLabel")
        status_row.addWidget(self.state_badge)
        status_row.addWidget(self.status_label, stretch=1)
        root.addLayout(status_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("batch7Tabs")
        self._tables: dict[str, QTableWidget] = {}
        self._id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}

        for spec in BATCH7_FEATURES:
            tab = self._build_feature_tab(spec)
            self.tabs.addTab(tab, f"{spec.code} {spec.title}")

        root.addWidget(self.tabs, stretch=1)

        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("batch7OutputView")
        self.output_view.setReadOnly(True)
        self.output_view.setMaximumHeight(160)
        root.addWidget(self.output_view)

    @property
    def ui_state(self) -> str:
        """Return the current explicit UI state."""
        return self._ui_state

    def _set_state(self, state: str, message: str, payload: Any = None) -> None:
        if not isinstance(state, str):
            raise TypeError(f"state must be str, got {type(state).__name__}")
        normalized = state if state in VALID_UI_STATES else "error"
        self._ui_state = normalized
        self.state_badge.setText(normalized.upper())
        self.status_label.setText(message)
        if payload is not None:
            if isinstance(payload, str):
                self.output_view.setPlainText(payload)
            else:
                self.output_view.setPlainText(json.dumps(payload, indent=2))

    def _build_headers(self, *, has_body: bool) -> dict[str, str]:
        """Build authenticated HTTP headers without spoofable identity headers."""
        headers: dict[str, str] = {"Accept": "application/json"}
        if has_body:
            headers["Content-Type"] = "application/json"
        api_key = self.api_key_input.text().strip()
        bearer = self.bearer_token_input.text().strip()
        if api_key:
            headers["X-API-Key"] = api_key
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        if not isinstance(method, str):
            raise TypeError(f"method must be str, got {type(method).__name__}")
        if not isinstance(path, str):
            raise TypeError(f"path must be str, got {type(path).__name__}")

        base = self.base_url_input.text().strip().rstrip("/") or DEFAULT_BASE_URL
        parsed = urlparse(base)
        host = parsed.hostname or "127.0.0.1"
        if parsed.scheme == "https":
            port = parsed.port or 443
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=15
            )
        else:
            port = parsed.port or 80
            conn = http.client.HTTPConnection(host, port, timeout=15)

        full_path = f"{parsed.path.rstrip('/')}{path}"
        encoded_body = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._build_headers(has_body=encoded_body is not None)
        try:
            conn.request(method, full_path, body=encoded_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
        finally:
            conn.close()

        parsed_payload: Any
        if raw.strip():
            try:
                parsed_payload = json.loads(raw)
            except json.JSONDecodeError:
                parsed_payload = {"raw": raw}
        else:
            parsed_payload = {}

        if resp.status >= 400:
            raise HttpStatusError(resp.status, json.dumps(parsed_payload))
        return parsed_payload

    def _run_call(
        self,
        label: str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> tuple[bool, Any]:
        self._set_state("loading", f"{label}: {method} {path} ...")
        try:
            payload = self._request(method, path, body=body)
        except HttpStatusError as exc:
            state = "degraded" if exc.is_degraded else "error"
            self._set_state(state, f"{label} failed ({exc})", str(exc))
            return False, None
        except _CLIENT_ERRORS as exc:
            self._set_state("error", f"{label} failed ({exc})", str(exc))
            return False, None
        self._set_state("success", f"{label} succeeded.", payload)
        return True, payload

    def _populate_table(self, code: str, items: list[dict[str, Any]]) -> None:
        table = self._tables[code]
        table.setRowCount(len(items))
        for row_idx, item in enumerate(items):
            rec_id = str(item.get("id", ""))
            name = str(item.get("name", ""))
            version = str(item.get("version", ""))
            summary = json.dumps(item)
            table.setItem(row_idx, 0, QTableWidgetItem(rec_id))
            table.setItem(row_idx, 1, QTableWidgetItem(name))
            table.setItem(row_idx, 2, QTableWidgetItem(version))
            table.setItem(row_idx, 3, QTableWidgetItem(summary))

    def _refresh_feature(self, spec: Batch7FeatureSpec) -> None:
        ok, payload = self._run_call(f"{spec.code} refresh", "GET", spec.endpoint)
        if not ok:
            return
        items = _extract_items(payload)
        self._populate_table(spec.code, items)
        if not items:
            self._set_state("empty", f"{spec.code}: 0 records found.", payload)
        else:
            self._set_state(
                "success",
                f"{spec.code}: loaded {len(items)} record(s).",
                payload,
            )

    def _delete_feature(self, spec: Batch7FeatureSpec) -> None:
        rec_id = self._id_inputs[spec.code].text().strip()
        version = self._version_inputs[spec.code].text().strip()
        if not rec_id:
            self._set_state("error", f"{spec.code}: record ID is required for delete.")
            return
        query = f"?expected_version={quote(version, safe='')}" if version else ""
        path = f"{spec.endpoint}/{quote(rec_id, safe='')}{query}"
        ok, _ = self._run_call(f"{spec.code} delete", "DELETE", path)
        if ok:
            self._refresh_feature(spec)

    def _build_feature_tab(self, spec: Batch7FeatureSpec) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)

        form = QFormLayout()
        id_input = QLineEdit()
        id_input.setPlaceholderText("Record ID for actions / delete")
        version_input = QLineEdit("1")
        version_input.setPlaceholderText("expected_version")
        self._id_inputs[spec.code] = id_input
        self._version_inputs[spec.code] = version_input

        btn_row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(lambda: self._refresh_feature(spec))
        create_btn = QPushButton("Create")
        delete_btn = QPushButton("Delete")
        delete_btn.clicked.connect(lambda: self._delete_feature(spec))
        btn_row.addWidget(refresh_btn)
        btn_row.addWidget(create_btn)
        btn_row.addWidget(delete_btn)

        if spec.code == "R13-F71":
            name_in = QLineEdit()
            fmt_in = QLineEdit("zip")
            ratio_in = QLineEdit("10")
            archive_b64_in = QLineEdit()
            archive_b64_in.setPlaceholderText("archive_base64")
            form.addRow("name:", name_in)
            form.addRow("archive_format:", fmt_in)
            form.addRow("max_compression_ratio:", ratio_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)
            form.addRow("archive_base64:", archive_b64_in)

            def _create_f71() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "archive_format": fmt_in.text().strip() or "zip",
                    "max_compression_ratio": _parse_float(ratio_in.text(), 10.0),
                }
                ok, _ = self._run_call("R13-F71 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _extract_f71() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F71 extract",
                    "POST",
                    f"{spec.endpoint}/{rid}/extract",
                    {"archive_base64": archive_b64_in.text().strip()},
                )

            def _entries_f71() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F71 entries", "GET", f"{spec.endpoint}/{rid}/entries"
                )

            create_btn.clicked.connect(_create_f71)
            extract_btn = QPushButton("Extract")
            extract_btn.clicked.connect(_extract_f71)
            entries_btn = QPushButton("List Entries")
            entries_btn.clicked.connect(_entries_f71)
            btn_row.addWidget(extract_btn)
            btn_row.addWidget(entries_btn)

        elif spec.code == "R13-F72":
            name_in = QLineEdit()
            customer_in = QLineEdit()
            rate_in = QLineEdit("0.08")
            budget_in = QLineEdit("500")
            tag_in = QLineEdit()
            gb_in = QLineEdit("12.5")
            form.addRow("name:", name_in)
            form.addRow("stripe_customer_ref:", customer_in)
            form.addRow("rate_per_gb_usd:", rate_in)
            form.addRow("monthly_budget_usd:", budget_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)
            form.addRow("project_tag:", tag_in)
            form.addRow("transfer_gb:", gb_in)

            def _create_f72() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "stripe_customer_ref": customer_in.text().strip(),
                    "rate_per_gb_usd": _parse_float(rate_in.text(), 0.08),
                    "monthly_budget_usd": _parse_float(budget_in.text(), 500.0),
                }
                ok, _ = self._run_call("R13-F72 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _usage_f72() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F72 usage",
                    "POST",
                    f"{spec.endpoint}/{rid}/usage",
                    {
                        "project_tag": tag_in.text().strip(),
                        "transfer_gb": _parse_float(gb_in.text(), 0.0),
                    },
                )

            def _invoice_f72() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F72 invoice", "POST", f"{spec.endpoint}/{rid}/invoice", {}
                )

            create_btn.clicked.connect(_create_f72)
            usage_btn = QPushButton("Record Usage")
            usage_btn.clicked.connect(_usage_f72)
            invoice_btn = QPushButton("Generate Invoice")
            invoice_btn.clicked.connect(_invoice_f72)
            btn_row.addWidget(usage_btn)
            btn_row.addWidget(invoice_btn)

        elif spec.code == "R13-F73":
            name_in = QLineEdit()
            aud_in = QLineEdit()
            grpc_in = QLineEdit()
            lang_in = QLineEdit("python")
            semver_in = QLineEdit("1.0.0")
            abi_in = QLineEdit()
            asset_in = QLineEdit()
            form.addRow("name:", name_in)
            form.addRow("oidc_audience:", aud_in)
            form.addRow("grpc_endpoint:", grpc_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)
            form.addRow("sdk_lang:", lang_in)
            form.addRow("semver:", semver_in)
            form.addRow("abi_sha256:", abi_in)
            form.addRow("asset_uri:", asset_in)

            def _create_f73() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "oidc_audience": aud_in.text().strip(),
                    "grpc_endpoint": grpc_in.text().strip(),
                }
                ok, _ = self._run_call("R13-F73 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _contracts_f73() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F73 contracts",
                    "POST",
                    f"{spec.endpoint}/{rid}/contracts",
                    {
                        "sdk_lang": lang_in.text().strip(),
                        "semver": semver_in.text().strip(),
                        "abi_sha256": abi_in.text().strip(),
                    },
                )

            def _codegen_f73() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F73 codegen",
                    "POST",
                    f"{spec.endpoint}/{rid}/codegen",
                    {
                        "sdk_lang": lang_in.text().strip(),
                        "asset_uri": asset_in.text().strip(),
                    },
                )

            create_btn.clicked.connect(_create_f73)
            contract_btn = QPushButton("Register Contract")
            contract_btn.clicked.connect(_contracts_f73)
            codegen_btn = QPushButton("Codegen")
            codegen_btn.clicked.connect(_codegen_f73)
            btn_row.addWidget(contract_btn)
            btn_row.addWidget(codegen_btn)

        elif spec.code == "R13-F74":
            name_in = QLineEdit()
            origin_in = QLineEdit()
            ttl_in = QLineEdit("3600")
            obj_in = QLineEdit()
            range_in = QLineEdit("bytes=0-1048575")
            pop_in = QLineEdit("ap-south-1")
            form.addRow("name:", name_in)
            form.addRow("origin_url:", origin_in)
            form.addRow("default_ttl_seconds:", ttl_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)
            form.addRow("object_path:", obj_in)
            form.addRow("byte_range:", range_in)
            form.addRow("pop_region:", pop_in)

            def _create_f74() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "origin_url": origin_in.text().strip(),
                    "default_ttl_seconds": _parse_int(ttl_in.text(), 3600),
                }
                ok, _ = self._run_call("R13-F74 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _sign_f74() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F74 sign-url",
                    "POST",
                    f"{spec.endpoint}/{rid}/sign-url",
                    {
                        "object_path": obj_in.text().strip(),
                        "byte_range": range_in.text().strip(),
                        "pop_region": pop_in.text().strip(),
                    },
                )

            def _prewarm_f74() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F74 prewarm", "POST", f"{spec.endpoint}/{rid}/prewarm", {}
                )

            create_btn.clicked.connect(_create_f74)
            sign_btn = QPushButton("Sign URL")
            sign_btn.clicked.connect(_sign_f74)
            prewarm_btn = QPushButton("Prewarm")
            prewarm_btn.clicked.connect(_prewarm_f74)
            btn_row.addWidget(sign_btn)
            btn_row.addWidget(prewarm_btn)

        else:
            name_in = QLineEdit()
            reg_in = QLineEdit("GDPR")
            ttl_h_in = QLineEdit("720")
            tx_in = QLineEdit()
            key_sha_in = QLineEdit()
            hold_cb = QCheckBox("legal_hold")
            form.addRow("name:", name_in)
            form.addRow("regulation:", reg_in)
            form.addRow("default_ttl_hours:", ttl_h_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)
            form.addRow("transfer_ref:", tx_in)
            form.addRow("data_key_sha256:", key_sha_in)
            form.addRow("Hold:", hold_cb)

            def _create_f75() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "regulation": reg_in.text().strip() or "GDPR",
                    "default_ttl_hours": _parse_int(ttl_h_in.text(), 720),
                }
                ok, _ = self._run_call("R13-F75 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _records_f75() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F75 records",
                    "POST",
                    f"{spec.endpoint}/{rid}/records",
                    {
                        "transfer_ref": tx_in.text().strip(),
                        "data_key_sha256": key_sha_in.text().strip(),
                        "legal_hold": hold_cb.isChecked(),
                    },
                )

            def _purge_f75() -> None:
                rid = quote(id_input.text().strip(), safe="")
                self._run_call(
                    "R13-F75 execute-purge",
                    "POST",
                    f"{spec.endpoint}/{rid}/execute-purge",
                    {},
                )

            create_btn.clicked.connect(_create_f75)
            rec_btn = QPushButton("Add Record")
            rec_btn.clicked.connect(_records_f75)
            purge_btn = QPushButton("Execute Purge")
            purge_btn.clicked.connect(_purge_f75)
            btn_row.addWidget(rec_btn)
            btn_row.addWidget(purge_btn)

        layout.addLayout(form)
        layout.addLayout(btn_row)

        table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Details"])
        table.horizontalHeader().setStretchLastSection(True)
        self._tables[spec.code] = table
        layout.addWidget(table, stretch=1)
        return widget


__all__ = [
    "BATCH7_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch7FeatureSpec",
    "HttpStatusError",
    "ProdBatch7ControlPanel",
]
