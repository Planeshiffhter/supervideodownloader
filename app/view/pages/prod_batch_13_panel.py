"""Layer 4 PySide6 Desktop Control Panel for Production Batch 13 (R13-F21-R13-F25).

Exposes all five Production Batch 13 modules in dedicated tabs with authenticated
HTTP controls (Bearer token / X-API-Key, zero spoofable headers), JSON payload
creation, optimistic-locking delete support, explicit UI state badges, and
formatted status/output display.
"""

from __future__ import annotations

import http.client
import json
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import quote, urlparse

from PySide6.QtWidgets import (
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8092"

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
    """Raised when the Batch 13 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        if not isinstance(status, int):
            raise TypeError(f"status must be int, got {type(status).__name__}")
        if not isinstance(message, str):
            raise TypeError(f"message must be str, got {type(message).__name__}")
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch13FeatureSpec:
    """Metadata describing a Production Batch 13 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH13_FEATURES: Final[tuple[Batch13FeatureSpec, ...]] = (
    Batch13FeatureSpec(
        code="R13-F21",
        slug="f21-edge-caching-streaming",
        title="Edge Caching & Streaming",
        endpoint=("/api/v2/supervideodownloader/f21-edge-caching-streaming/benchmarks"),
    ),
    Batch13FeatureSpec(
        code="R13-F22",
        slug="f22-r11-crdt-coediting",
        title="R11 CRDT Co-Editing & Presence",
        endpoint=("/api/v2/supervideodownloader/f22-r11-crdt-coediting/docs"),
    ),
    Batch13FeatureSpec(
        code="R13-F23",
        slug="f23-r37-embedded-analytics",
        title="R37 Embedded Analytics",
        endpoint=("/api/v2/supervideodownloader/f23-r37-embedded-analytics/dashboards"),
    ),
    Batch13FeatureSpec(
        code="R13-F24",
        slug="f24-r01-pdf-report-export",
        title="R01 PDF & Report Export",
        endpoint=("/api/v2/supervideodownloader/f24-r01-pdf-report-export/templates"),
    ),
    Batch13FeatureSpec(
        code="R13-F25",
        slug="f25-r16-feature-flags",
        title="R16 Feature Flags & Rollout SDK",
        endpoint=("/api/v2/supervideodownloader/f25-r16-feature-flags/flags"),
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch13FeatureSpec]] = {
    spec.code: spec for spec in BATCH13_FEATURES
}

_DEFAULT_CREATE_PAYLOADS: Final[dict[str, dict[str, Any]]] = {
    "R13-F21": {
        "name": "default-edge-benchmark",
        "cache_policy": "stale-while-revalidate",
        "streaming_enabled": True,
        "target_p95_ms": 120,
    },
    "R13-F22": {
        "name": "default-crdt-doc",
        "crdt_engine": "yjs",
        "presence_enabled": True,
        "max_peers": 50,
    },
    "R13-F23": {
        "name": "default-exec-dashboard",
        "refresh_interval_seconds": 60,
        "embed_mode": "signed_token",
        "widgets": ["throughput", "latency_p95", "error_rate"],
    },
    "R13-F24": {
        "name": "default-pdf-template",
        "brand_theme": "default",
        "deterministic": True,
        "page_size": "A4",
    },
    "R13-F25": {
        "name": "default-feature-flag",
        "flag_key": "new_downloader_pipeline",
        "enabled": False,
        "rollout_percentage": 10,
    },
}


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of record dicts from common API collection envelopes."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in (
            "items",
            "records",
            "benchmarks",
            "docs",
            "dashboards",
            "templates",
            "flags",
            "data",
        ):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


class ProdBatch13ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 13 (R13-F21-R13-F25)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch13ControlPanel")
        self._ui_state: str = "empty"

        root = QVBoxLayout(self)

        auth_form = QFormLayout()
        self.base_url_input = QLineEdit(base_url)
        self.base_url_input.setObjectName("batch13BaseUrlInput")
        self.api_key_input = QLineEdit()
        self.api_key_input.setObjectName("batch13ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("Optional X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setObjectName("batch13BearerTokenInput")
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
        self.state_badge.setObjectName("batch13StateBadge")
        self.status_label = QLabel("Ready. Select a tab and click Refresh.")
        self.status_label.setObjectName("batch13StatusLabel")
        status_row.addWidget(self.state_badge)
        status_row.addWidget(self.status_label, stretch=1)
        root.addLayout(status_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("batch13Tabs")
        self._tables: dict[str, QTableWidget] = {}
        self._id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}
        self._payload_inputs: dict[str, QPlainTextEdit] = {}

        for spec in BATCH13_FEATURES:
            tab = self._build_feature_tab(spec)
            self.tabs.addTab(tab, f"{spec.code} {spec.title}")

        root.addWidget(self.tabs, stretch=1)

        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("batch13OutputView")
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

    def _require_record_id(self, spec: Batch13FeatureSpec, action: str) -> str | None:
        rec_id = self._id_inputs[spec.code].text().strip()
        if not rec_id:
            self._set_state(
                "error", f"{spec.code}: record ID is required for {action}."
            )
            return None
        return quote(rec_id, safe="")

    def _populate_table(self, code: str, items: list[dict[str, Any]]) -> None:
        table = self._tables[code]
        table.setRowCount(len(items))
        for row_idx, item in enumerate(items):
            rec_id = str(item.get("id", ""))
            name = str(item.get("name") or item.get("title") or "")
            version = str(item.get("version", ""))
            summary = json.dumps(item)
            table.setItem(row_idx, 0, QTableWidgetItem(rec_id))
            table.setItem(row_idx, 1, QTableWidgetItem(name))
            table.setItem(row_idx, 2, QTableWidgetItem(version))
            table.setItem(row_idx, 3, QTableWidgetItem(summary))

    def _refresh_feature(self, spec: Batch13FeatureSpec) -> None:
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

    def _create_feature(self, spec: Batch13FeatureSpec) -> None:
        raw_json = self._payload_inputs[spec.code].toPlainText().strip()
        if not raw_json:
            self._set_state("error", f"{spec.code}: JSON payload is required.")
            return
        try:
            body = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            self._set_state("error", f"{spec.code} invalid JSON ({exc})", str(exc))
            return
        if not isinstance(body, dict):
            self._set_state(
                "error",
                f"{spec.code}: JSON payload must be an object, "
                f"got {type(body).__name__}.",
            )
            return
        ok, _ = self._run_call(f"{spec.code} create", "POST", spec.endpoint, body)
        if ok:
            self._refresh_feature(spec)

    def _delete_feature(self, spec: Batch13FeatureSpec) -> None:
        rid = self._require_record_id(spec, "delete")
        if rid is None:
            return
        version = self._version_inputs[spec.code].text().strip()
        query = f"?expected_version={quote(version, safe='')}" if version else ""
        path = f"{spec.endpoint}/{rid}{query}"
        ok, _ = self._run_call(f"{spec.code} delete", "DELETE", path)
        if ok:
            self._refresh_feature(spec)

    def _build_feature_tab(self, spec: Batch13FeatureSpec) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)

        form = QFormLayout()
        payload_input = QPlainTextEdit()
        payload_input.setObjectName(f"batch13PayloadInput_{spec.code}")
        payload_input.setMaximumHeight(120)
        default_payload = _DEFAULT_CREATE_PAYLOADS.get(spec.code, {})
        payload_input.setPlainText(json.dumps(default_payload, indent=2))
        self._payload_inputs[spec.code] = payload_input

        id_input = QLineEdit()
        id_input.setObjectName(f"batch13IdInput_{spec.code}")
        id_input.setPlaceholderText("Record ID for delete")
        version_input = QLineEdit("1")
        version_input.setObjectName(f"batch13VersionInput_{spec.code}")
        version_input.setPlaceholderText("expected_version")
        self._id_inputs[spec.code] = id_input
        self._version_inputs[spec.code] = version_input

        form.addRow("Create JSON payload:", payload_input)
        form.addRow("Record ID:", id_input)
        form.addRow("expected_version:", version_input)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        refresh_btn = QPushButton("List / Refresh")
        refresh_btn.clicked.connect(lambda: self._refresh_feature(spec))
        create_btn = QPushButton("Create")
        create_btn.clicked.connect(lambda: self._create_feature(spec))
        delete_btn = QPushButton("Delete")
        delete_btn.clicked.connect(lambda: self._delete_feature(spec))
        btn_row.addWidget(refresh_btn)
        btn_row.addWidget(create_btn)
        btn_row.addWidget(delete_btn)
        layout.addLayout(btn_row)

        table = QTableWidget(0, 4)
        table.setObjectName(f"batch13Table_{spec.code}")
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Details"])
        table.horizontalHeader().setStretchLastSection(True)
        self._tables[spec.code] = table
        layout.addWidget(table, stretch=1)
        return widget


__all__ = [
    "BATCH13_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch13FeatureSpec",
    "HttpStatusError",
    "ProdBatch13ControlPanel",
]
