"""Layer 4 PySide6 Desktop Control Panel for Production Batch 9 (R13-F01-R13-F05).

Exposes all five Production Batch 9 modules in dedicated tabs with authenticated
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8089"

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
    """Raised when the Batch 9 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        if not isinstance(status, int):
            raise TypeError(f"status must be int, got {type(status).__name__}")
        if not isinstance(message, str):
            raise TypeError(f"message must be str, got {type(message).__name__}")
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch9FeatureSpec:
    """Metadata describing a Production Batch 9 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH9_FEATURES: Final[tuple[Batch9FeatureSpec, ...]] = (
    Batch9FeatureSpec(
        code="R13-F01",
        slug="multi-stream-http-3-quic-accelerator",
        title="Multi-Stream HTTP/3 & QUIC Accelerator",
        endpoint=(
            "/api/v2/supervideodownloader/"
            "multi-stream-http-3-quic-accelerator/transfers"
        ),
    ),
    Batch9FeatureSpec(
        code="R13-F02",
        slug="resumable-blake3-weight-dataset-fetcher",
        title="Resumable BLAKE3 Weight/Dataset Fetcher",
        endpoint=(
            "/api/v2/supervideodownloader/"
            "resumable-blake3-weight-dataset-fetcher/fetches"
        ),
    ),
    Batch9FeatureSpec(
        code="R13-F03",
        slug="hls-dash-encrypted-stream-assembler",
        title="HLS/DASH Encrypted Stream Assembler",
        endpoint=(
            "/api/v2/supervideodownloader/hls-dash-encrypted-stream-assembler/sessions"
        ),
    ),
    Batch9FeatureSpec(
        code="R13-F04",
        slug="authenticated-browser-cookie-bridge",
        title="Authenticated Browser Cookie Bridge",
        endpoint=(
            "/api/v2/supervideodownloader/authenticated-browser-cookie-bridge/bridges"
        ),
    ),
    Batch9FeatureSpec(
        code="R13-F05",
        slug="headless-json-rpc-daemon-sdk",
        title="Headless JSON-RPC Daemon SDK",
        endpoint=("/api/v2/supervideodownloader/headless-json-rpc-daemon-sdk/daemons"),
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch9FeatureSpec]] = {
    spec.code: spec for spec in BATCH9_FEATURES
}


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of record dicts from common API collection envelopes."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in (
            "items",
            "records",
            "transfers",
            "fetches",
            "sessions",
            "bridges",
            "daemons",
            "data",
        ):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


def _parse_int(raw: str, default: int) -> int:
    text = raw.strip()
    return int(text) if text else default


class ProdBatch9ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 9 (R13-F01-R13-F05)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch9ControlPanel")
        self._ui_state: str = "empty"

        root = QVBoxLayout(self)

        auth_form = QFormLayout()
        self.base_url_input = QLineEdit(base_url)
        self.base_url_input.setObjectName("batch9BaseUrlInput")
        self.api_key_input = QLineEdit()
        self.api_key_input.setObjectName("batch9ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("Optional X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setObjectName("batch9BearerTokenInput")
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
        self.state_badge.setObjectName("batch9StateBadge")
        self.status_label = QLabel("Ready. Select a tab and click Refresh.")
        self.status_label.setObjectName("batch9StatusLabel")
        status_row.addWidget(self.state_badge)
        status_row.addWidget(self.status_label, stretch=1)
        root.addLayout(status_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("batch9Tabs")
        self._tables: dict[str, QTableWidget] = {}
        self._id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}

        for spec in BATCH9_FEATURES:
            tab = self._build_feature_tab(spec)
            self.tabs.addTab(tab, f"{spec.code} {spec.title}")

        root.addWidget(self.tabs, stretch=1)

        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("batch9OutputView")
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

    def _require_record_id(self, spec: Batch9FeatureSpec, action: str) -> str | None:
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

    def _refresh_feature(self, spec: Batch9FeatureSpec) -> None:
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

    def _delete_feature(self, spec: Batch9FeatureSpec) -> None:
        rid = self._require_record_id(spec, "delete")
        if rid is None:
            return
        version = self._version_inputs[spec.code].text().strip()
        query = f"?expected_version={quote(version, safe='')}" if version else ""
        path = f"{spec.endpoint}/{rid}{query}"
        ok, _ = self._run_call(f"{spec.code} delete", "DELETE", path)
        if ok:
            self._refresh_feature(spec)

    def _build_feature_tab(self, spec: Batch9FeatureSpec) -> QWidget:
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

        if spec.code == "R13-F01":
            name_in = QLineEdit()
            source_url_in = QLineEdit()
            source_url_in.setPlaceholderText("https://cdn.example.com/media.mp4")
            streams_in = QLineEdit("8")
            protocol_in = QLineEdit("http3")
            form.addRow("name:", name_in)
            form.addRow("source_url:", source_url_in)
            form.addRow("max_streams:", streams_in)
            form.addRow("protocol:", protocol_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f01() -> None:
                try:
                    max_streams = _parse_int(streams_in.text(), 8)
                except ValueError as exc:
                    self._set_state("error", f"R13-F01 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "source_url": source_url_in.text().strip(),
                    "max_streams": max_streams,
                    "protocol": protocol_in.text().strip(),
                }
                ok, _ = self._run_call("R13-F01 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _start_f01() -> None:
                rid = self._require_record_id(spec, "start")
                if rid is None:
                    return
                self._run_call(
                    "R13-F01 start", "POST", f"{spec.endpoint}/{rid}/start", {}
                )

            def _pause_f01() -> None:
                rid = self._require_record_id(spec, "pause")
                if rid is None:
                    return
                self._run_call(
                    "R13-F01 pause", "POST", f"{spec.endpoint}/{rid}/pause", {}
                )

            create_btn.clicked.connect(_create_f01)
            start_btn = QPushButton("Start Transfer")
            start_btn.clicked.connect(_start_f01)
            pause_btn = QPushButton("Pause Transfer")
            pause_btn.clicked.connect(_pause_f01)
            btn_row.addWidget(start_btn)
            btn_row.addWidget(pause_btn)

        elif spec.code == "R13-F02":
            name_in = QLineEdit()
            artifact_url_in = QLineEdit()
            artifact_url_in.setPlaceholderText(
                "https://models.example.com/weights.safetensors"
            )
            blake3_in = QLineEdit()
            blake3_in.setPlaceholderText("Expected BLAKE3 hex digest (optional)")
            chunk_in = QLineEdit("1048576")
            resume_cb = QCheckBox("enable_resume")
            resume_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("artifact_url:", artifact_url_in)
            form.addRow("expected_blake3:", blake3_in)
            form.addRow("chunk_size_bytes:", chunk_in)
            form.addRow("Resumable:", resume_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f02() -> None:
                try:
                    chunk_bytes = _parse_int(chunk_in.text(), 1048576)
                except ValueError as exc:
                    self._set_state("error", f"R13-F02 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "artifact_url": artifact_url_in.text().strip(),
                    "expected_blake3": blake3_in.text().strip(),
                    "chunk_size_bytes": chunk_bytes,
                    "enable_resume": resume_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F02 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _verify_f02() -> None:
                rid = self._require_record_id(spec, "verify")
                if rid is None:
                    return
                self._run_call(
                    "R13-F02 verify", "POST", f"{spec.endpoint}/{rid}/verify", {}
                )

            def _resume_f02() -> None:
                rid = self._require_record_id(spec, "resume")
                if rid is None:
                    return
                self._run_call(
                    "R13-F02 resume", "POST", f"{spec.endpoint}/{rid}/resume", {}
                )

            create_btn.clicked.connect(_create_f02)
            verify_btn = QPushButton("Verify BLAKE3")
            verify_btn.clicked.connect(_verify_f02)
            resume_btn = QPushButton("Resume Fetch")
            resume_btn.clicked.connect(_resume_f02)
            btn_row.addWidget(verify_btn)
            btn_row.addWidget(resume_btn)

        elif spec.code == "R13-F03":
            name_in = QLineEdit()
            manifest_in = QLineEdit()
            manifest_in.setPlaceholderText("https://stream.example.com/master.m3u8")
            format_in = QLineEdit("hls")
            output_dir_in = QLineEdit("/var/lib/supervideodownloader/assembled")
            form.addRow("name:", name_in)
            form.addRow("manifest_url:", manifest_in)
            form.addRow("stream_format:", format_in)
            form.addRow("output_dir:", output_dir_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f03() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "manifest_url": manifest_in.text().strip(),
                    "stream_format": format_in.text().strip(),
                    "output_dir": output_dir_in.text().strip(),
                }
                ok, _ = self._run_call("R13-F03 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _assemble_f03() -> None:
                rid = self._require_record_id(spec, "assemble")
                if rid is None:
                    return
                self._run_call(
                    "R13-F03 assemble",
                    "POST",
                    f"{spec.endpoint}/{rid}/assemble",
                    {},
                )

            def _inspect_f03() -> None:
                rid = self._require_record_id(spec, "inspect")
                if rid is None:
                    return
                self._run_call(
                    "R13-F03 inspect",
                    "GET",
                    f"{spec.endpoint}/{rid}/manifest",
                )

            create_btn.clicked.connect(_create_f03)
            assemble_btn = QPushButton("Assemble Stream")
            assemble_btn.clicked.connect(_assemble_f03)
            inspect_btn = QPushButton("Inspect Manifest")
            inspect_btn.clicked.connect(_inspect_f03)
            btn_row.addWidget(assemble_btn)
            btn_row.addWidget(inspect_btn)

        elif spec.code == "R13-F04":
            name_in = QLineEdit()
            browser_in = QLineEdit("chromium")
            domain_in = QLineEdit()
            domain_in.setPlaceholderText("example.com")
            ttl_in = QLineEdit("3600")
            read_only_cb = QCheckBox("read_only")
            read_only_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("browser:", browser_in)
            form.addRow("allowed_domain:", domain_in)
            form.addRow("ttl_seconds:", ttl_in)
            form.addRow("Read-Only Scope:", read_only_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f04() -> None:
                try:
                    ttl_seconds = _parse_int(ttl_in.text(), 3600)
                except ValueError as exc:
                    self._set_state("error", f"R13-F04 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "browser": browser_in.text().strip(),
                    "allowed_domain": domain_in.text().strip(),
                    "ttl_seconds": ttl_seconds,
                    "read_only": read_only_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F04 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _sync_f04() -> None:
                rid = self._require_record_id(spec, "sync")
                if rid is None:
                    return
                self._run_call(
                    "R13-F04 sync", "POST", f"{spec.endpoint}/{rid}/sync", {}
                )

            def _revoke_f04() -> None:
                rid = self._require_record_id(spec, "revoke")
                if rid is None:
                    return
                self._run_call(
                    "R13-F04 revoke", "POST", f"{spec.endpoint}/{rid}/revoke", {}
                )

            create_btn.clicked.connect(_create_f04)
            sync_btn = QPushButton("Sync Session")
            sync_btn.clicked.connect(_sync_f04)
            revoke_btn = QPushButton("Revoke Bridge")
            revoke_btn.clicked.connect(_revoke_f04)
            btn_row.addWidget(sync_btn)
            btn_row.addWidget(revoke_btn)

        else:
            name_in = QLineEdit()
            socket_in = QLineEdit("/run/supervideodownloader/rpc.sock")
            concurrency_in = QLineEdit("4")
            rpc_method_in = QLineEdit("daemon.ping")
            form.addRow("name:", name_in)
            form.addRow("listen_address:", socket_in)
            form.addRow("max_concurrency:", concurrency_in)
            form.addRow("rpc_method:", rpc_method_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f05() -> None:
                try:
                    max_concurrency = _parse_int(concurrency_in.text(), 4)
                except ValueError as exc:
                    self._set_state("error", f"R13-F05 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "listen_address": socket_in.text().strip(),
                    "max_concurrency": max_concurrency,
                }
                ok, _ = self._run_call("R13-F05 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _call_rpc_f05() -> None:
                rid = self._require_record_id(spec, "rpc")
                if rid is None:
                    return
                self._run_call(
                    "R13-F05 rpc",
                    "POST",
                    f"{spec.endpoint}/{rid}/rpc",
                    {
                        "jsonrpc": "2.0",
                        "method": rpc_method_in.text().strip(),
                        "params": {},
                        "id": 1,
                    },
                )

            def _health_f05() -> None:
                rid = self._require_record_id(spec, "health")
                if rid is None:
                    return
                self._run_call("R13-F05 health", "GET", f"{spec.endpoint}/{rid}/health")

            create_btn.clicked.connect(_create_f05)
            rpc_btn = QPushButton("Invoke RPC")
            rpc_btn.clicked.connect(_call_rpc_f05)
            health_btn = QPushButton("Check Health")
            health_btn.clicked.connect(_health_f05)
            btn_row.addWidget(rpc_btn)
            btn_row.addWidget(health_btn)

        layout.addLayout(form)
        layout.addLayout(btn_row)

        table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Details"])
        table.horizontalHeader().setStretchLastSection(True)
        self._tables[spec.code] = table
        layout.addWidget(table, stretch=1)
        return widget


__all__ = [
    "BATCH9_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch9FeatureSpec",
    "HttpStatusError",
    "ProdBatch9ControlPanel",
]
