"""Layer 4 PySide6 Desktop Control Panel for Production Batch 5 (R13-F61–R13-F65).

Exposes all five Production Batch 5 modules in dedicated tabs with authenticated
HTTP controls (Bearer token / X-API-Key, zero spoofable headers), optimistic-locking
delete support, explicit UI state badges, and formatted status/output display.
"""

from __future__ import annotations

import http.client
import json
import uuid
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8085"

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
    """Raised when the Batch 5 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch5FeatureSpec:
    """Metadata describing a Production Batch 5 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH5_FEATURES: Final[tuple[Batch5FeatureSpec, ...]] = (
    Batch5FeatureSpec(
        code="R13-F61",
        slug="mcp-transfers",
        title="MCP Transfers",
        endpoint="/api/v2/supervideodownloader/mcp-transfers",
    ),
    Batch5FeatureSpec(
        code="R13-F62",
        slug="workflow-hooks",
        title="R03 Workflow Hooks",
        endpoint="/api/v2/supervideodownloader/workflow-hooks",
    ),
    Batch5FeatureSpec(
        code="R13-F63",
        slug="rebac-governance",
        title="R22 ReBAC Governance",
        endpoint="/api/v2/supervideodownloader/rebac-governance",
    ),
    Batch5FeatureSpec(
        code="R13-F64",
        slug="audit-ledger",
        title="Audit Ledger",
        endpoint="/api/v2/supervideodownloader/audit-ledger",
    ),
    Batch5FeatureSpec(
        code="R13-F65",
        slug="browser-extension",
        title="Browser Extension",
        endpoint="/api/v2/supervideodownloader/browser-extension",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch5FeatureSpec]] = {
    spec.code: spec for spec in BATCH5_FEATURES
}


class HttpBatch5ServiceClient:
    """Minimal stdlib HTTP/HTTPS client for Batch 5 REST endpoints.

    Supports ``Authorization: Bearer <token>`` and ``X-API-Key`` headers, attaches
    ``Idempotency-Key`` on mutating requests, passes ``?expected_version=...`` on
    DELETE requests, and never emits spoofable identity headers.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        *,
        bearer_token: str | None = None,
        api_key: str | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = f"Invalid API base URL: {base_url!r}"
            raise ValueError(msg)
        self._scheme = parsed.scheme
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._bearer_token = (bearer_token or "").strip()
        self._api_key = (api_key or "").strip()
        self._timeout = timeout_seconds

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> Any:
        headers: dict[str, str] = {"Accept": "application/json"}
        body: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        if method in {"POST", "PATCH", "DELETE"}:
            headers["Idempotency-Key"] = idempotency_key or uuid.uuid4().hex

        conn_cls = (
            http.client.HTTPSConnection
            if self._scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(self._host, self._port, timeout=self._timeout)
        try:
            conn.request(method, f"{self._base_path}{path}", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise HttpStatusError(resp.status, raw or resp.reason)
            if not raw:
                return {}
            return json.loads(raw)
        finally:
            conn.close()

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
        """List records for the specified Batch 5 feature."""
        spec = FEATURE_BY_CODE[feature_code]
        data = self._request("GET", spec.endpoint)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("items", "records", "data"):
                val = data.get(key)
                if isinstance(val, list):
                    return [item for item in val if isinstance(item, dict)]
        return []

    def create_item(self, feature_code: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record for the specified Batch 5 feature."""
        spec = FEATURE_BY_CODE[feature_code]
        data = self._request("POST", spec.endpoint, payload)
        return data if isinstance(data, dict) else {"result": data}

    def post_action(
        self,
        feature_code: str,
        record_id: str,
        subpath: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Invoke a POST sub-action for a Batch 5 record."""
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        data = self._request("POST", f"{spec.endpoint}/{encoded_id}/{subpath}", payload)
        return data if isinstance(data, dict) else {"result": data}

    def get_action(
        self,
        feature_code: str,
        record_id: str,
        subpath: str,
    ) -> dict[str, Any]:
        """Invoke a GET sub-action for a Batch 5 record."""
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        data = self._request("GET", f"{spec.endpoint}/{encoded_id}/{subpath}")
        return data if isinstance(data, dict) else {"result": data}

    def delete_item(
        self,
        feature_code: str,
        record_id: str,
        *,
        expected_version: int = 1,
    ) -> bool:
        """Delete a Batch 5 record using optimistic version locking."""
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        path = f"{spec.endpoint}/{encoded_id}?expected_version={expected_version}"
        self._request("DELETE", path)
        return True


def _extract_record_id(item: dict[str, Any]) -> str:
    return str(
        item.get("id")
        or item.get("transfer_id")
        or item.get("hook_id")
        or item.get("policy_id")
        or item.get("ledger_id")
        or item.get("extension_id")
        or ""
    )


def _parse_json_object(raw_text: str, field_name: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if not cleaned:
        return {}
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        msg = f"{field_name} must be a JSON object"
        raise TypeError(msg)
    return parsed


class ProdBatch5ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 5 (R13-F61–R13-F65)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch5ControlPanel")
        self.setWindowTitle("Production Batch 5 Control Panel (R13-F61–R13-F65)")

        self._ui_state = "empty"
        self._tables: dict[str, QTableWidget] = {}
        self._record_id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root_layout = QVBoxLayout(self)

        # Header & state badge
        header_row = QHBoxLayout()
        self.title_label = QLabel(
            "Production Batch 5 Control Panel (R13-F61–R13-F65)", self
        )
        self.title_label.setObjectName("batch5TitleLabel")
        self.state_badge = QLabel("EMPTY", self)
        self.state_badge.setObjectName("batch5StateBadge")
        header_row.addWidget(self.title_label)
        header_row.addWidget(self.state_badge)
        root_layout.addLayout(header_row)

        # Connection / authentication bar (zero spoofable headers)
        auth_row = QHBoxLayout()
        self.base_url_input = QLineEdit(DEFAULT_BASE_URL, self)
        self.base_url_input.setObjectName("batch5BaseUrlInput")
        self.base_url_input.setPlaceholderText(DEFAULT_BASE_URL)

        self.api_key_input = QLineEdit(self)
        self.api_key_input.setObjectName("batch5ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("X-API-Key (optional)")

        self.bearer_token_input = QLineEdit(self)
        self.bearer_token_input.setObjectName("batch5BearerTokenInput")
        self.bearer_token_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.bearer_token_input.setPlaceholderText("Bearer Token (optional)")

        auth_row.addWidget(QLabel("Base URL:", self))
        auth_row.addWidget(self.base_url_input)
        auth_row.addWidget(QLabel("API Key:", self))
        auth_row.addWidget(self.api_key_input)
        auth_row.addWidget(QLabel("Bearer Token:", self))
        auth_row.addWidget(self.bearer_token_input)
        root_layout.addLayout(auth_row)

        # Feature tabs (R13-F61 through R13-F65)
        self.tabs = QTabWidget(self)
        self.tabs.setObjectName("batch5FeatureTabs")
        self.tabs.addTab(self._build_f61_tab(), "R13-F61 MCP Transfers")
        self.tabs.addTab(self._build_f62_tab(), "R13-F62 Workflow Hooks")
        self.tabs.addTab(self._build_f63_tab(), "R13-F63 ReBAC Governance")
        self.tabs.addTab(self._build_f64_tab(), "R13-F64 Audit Ledger")
        self.tabs.addTab(self._build_f65_tab(), "R13-F65 Browser Extension")
        root_layout.addWidget(self.tabs)

        # Status & formatted response output
        self.feedback_label = QLabel(
            "Ready. Configure auth if required and select a Batch 5 tab.", self
        )
        self.feedback_label.setObjectName("batch5FeedbackLabel")
        root_layout.addWidget(self.feedback_label)

        self.output_view = QPlainTextEdit(self)
        self.output_view.setObjectName("batch5OutputView")
        self.output_view.setReadOnly(True)
        self.output_view.setPlaceholderText("API response output appears here.")
        self.output_view.setMaximumHeight(160)
        root_layout.addWidget(self.output_view)

    def _build_client(self) -> HttpBatch5ServiceClient:
        return HttpBatch5ServiceClient(
            base_url=self.base_url_input.text().strip() or DEFAULT_BASE_URL,
            bearer_token=self.bearer_token_input.text(),
            api_key=self.api_key_input.text(),
        )

    def _create_table_and_target_row(
        self, code: str, parent_layout: QVBoxLayout
    ) -> tuple[QLineEdit, QLineEdit, QTableWidget]:
        target_row = QHBoxLayout()
        record_id_input = QLineEdit(self)
        record_id_input.setObjectName(f"{code}_recordIdInput")
        record_id_input.setPlaceholderText("Record ID")

        version_input = QLineEdit("1", self)
        version_input.setObjectName(f"{code}_expectedVersionInput")
        version_input.setPlaceholderText("expected_version")

        target_row.addWidget(QLabel("Record ID:", self))
        target_row.addWidget(record_id_input)
        target_row.addWidget(QLabel("Expected Version:", self))
        target_row.addWidget(version_input)
        parent_layout.addLayout(target_row)

        table = QTableWidget(0, 4, self)
        table.setObjectName(f"{code}_recordsTable")
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Status"])

        def _on_row_clicked(row: int, _col: int) -> None:
            id_item = table.item(row, 0)
            ver_item = table.item(row, 2)
            if id_item is not None:
                record_id_input.setText(id_item.text().strip())
            if ver_item is not None and ver_item.text().strip().isdigit():
                version_input.setText(ver_item.text().strip())

        table.cellClicked.connect(_on_row_clicked)
        parent_layout.addWidget(table)

        self._record_id_inputs[code] = record_id_input
        self._version_inputs[code] = version_input
        self._tables[code] = table
        return record_id_input, version_input, table

    def _build_f61_tab(self) -> QWidget:
        code = "R13-F61"
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.f61_name = QLineEdit(tab)
        self.f61_agent_scope = QLineEdit("transfers:write", tab)
        self.f61_byte_quota = QLineEdit("1073741824", tab)
        self.f61_max_dispatch = QLineEdit("5000", tab)
        self.f61_rpc_id = QLineEdit("rpc-001", tab)
        self.f61_tool_name = QLineEdit("start_transfer", tab)
        self.f61_params = QLineEdit("{}", tab)

        form.addRow("Name:", self.f61_name)
        form.addRow("Agent Scope:", self.f61_agent_scope)
        form.addRow("Byte Quota (bytes):", self.f61_byte_quota)
        form.addRow("Max Dispatch (ms):", self.f61_max_dispatch)
        form.addRow("RPC ID:", self.f61_rpc_id)
        form.addRow("Tool Name:", self.f61_tool_name)
        form.addRow("Params (JSON):", self.f61_params)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh", tab)
        btn_refresh.clicked.connect(lambda: self.refresh_feature(code))
        btn_create = QPushButton("Create", tab)
        btn_create.clicked.connect(self._create_f61)
        btn_invoke = QPushButton("Invoke RPC", tab)
        btn_invoke.clicked.connect(self._invoke_f61)
        btn_delete = QPushButton("Delete Selected", tab)
        btn_delete.clicked.connect(lambda: self.delete_feature_record(code))
        for btn in (btn_refresh, btn_create, btn_invoke, btn_delete):
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self._create_table_and_target_row(code, layout)
        return tab

    def _build_f62_tab(self) -> QWidget:
        code = "R13-F62"
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.f62_name = QLineEdit(tab)
        self.f62_trigger_event = QLineEdit("transfer.completed", tab)
        self.f62_target_url = QLineEdit("https://hooks.example.com/ingest", tab)
        self.f62_webhook_secret = QLineEdit(tab)
        self.f62_webhook_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.f62_outbox_retention = QLineEdit("72", tab)
        self.f62_event_payload = QLineEdit("{}", tab)

        form.addRow("Name:", self.f62_name)
        form.addRow("Trigger Event:", self.f62_trigger_event)
        form.addRow("Target URL:", self.f62_target_url)
        form.addRow("Webhook Secret:", self.f62_webhook_secret)
        form.addRow("Outbox Retention (hours):", self.f62_outbox_retention)
        form.addRow("Event Payload (JSON):", self.f62_event_payload)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh", tab)
        btn_refresh.clicked.connect(lambda: self.refresh_feature(code))
        btn_create = QPushButton("Create", tab)
        btn_create.clicked.connect(self._create_f62)
        btn_trigger = QPushButton("Trigger Hook", tab)
        btn_trigger.clicked.connect(self._trigger_f62)
        btn_delete = QPushButton("Delete Selected", tab)
        btn_delete.clicked.connect(lambda: self.delete_feature_record(code))
        for btn in (btn_refresh, btn_create, btn_trigger, btn_delete):
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self._create_table_and_target_row(code, layout)
        return tab

    def _build_f63_tab(self) -> QWidget:
        code = "R13-F63"
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.f63_name = QLineEdit(tab)
        self.f63_oidc_issuer = QLineEdit("https://idp.example.com/", tab)
        self.f63_timeout_ms = QLineEdit("250", tab)
        self.f63_compliance_profile = QLineEdit("soc2-strict", tab)
        self.f63_subject = QLineEdit("user:alice", tab)
        self.f63_relation = QLineEdit("viewer", tab)
        self.f63_object_ref = QLineEdit("transfer:tx-100", tab)

        form.addRow("Name:", self.f63_name)
        form.addRow("OIDC Issuer:", self.f63_oidc_issuer)
        form.addRow("Fail-Closed Timeout (ms):", self.f63_timeout_ms)
        form.addRow("Compliance Profile:", self.f63_compliance_profile)
        form.addRow("Subject:", self.f63_subject)
        form.addRow("Relation:", self.f63_relation)
        form.addRow("Object Ref:", self.f63_object_ref)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh", tab)
        btn_refresh.clicked.connect(lambda: self.refresh_feature(code))
        btn_create = QPushButton("Create", tab)
        btn_create.clicked.connect(self._create_f63)
        btn_tuple = QPushButton("Add Tuple", tab)
        btn_tuple.clicked.connect(lambda: self._rebac_action_f63("tuples"))
        btn_check = QPushButton("Check Access", tab)
        btn_check.clicked.connect(lambda: self._rebac_action_f63("check"))
        btn_delete = QPushButton("Delete Selected", tab)
        btn_delete.clicked.connect(lambda: self.delete_feature_record(code))
        for btn in (btn_refresh, btn_create, btn_tuple, btn_check, btn_delete):
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self._create_table_and_target_row(code, layout)
        return tab

    def _build_f64_tab(self) -> QWidget:
        code = "R13-F64"
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.f64_name = QLineEdit(tab)
        self.f64_retention_years = QLineEdit("7", tab)
        self.f64_tsa_authority = QLineEdit("https://tsa.example.com", tab)
        self.f64_max_clock_skew = QLineEdit("500", tab)
        self.f64_transfer_ref = QLineEdit("tx-2026-001", tab)
        self.f64_sha256_manifest = QLineEdit(tab)
        self.f64_bytes_transferred = QLineEdit("1048576", tab)
        self.f64_custody_actor = QLineEdit("svc-ingest", tab)

        form.addRow("Name:", self.f64_name)
        form.addRow("Retention (years):", self.f64_retention_years)
        form.addRow("TSA Authority:", self.f64_tsa_authority)
        form.addRow("Max Clock Skew (ms):", self.f64_max_clock_skew)
        form.addRow("Transfer Ref:", self.f64_transfer_ref)
        form.addRow("SHA-256 Manifest:", self.f64_sha256_manifest)
        form.addRow("Bytes Transferred:", self.f64_bytes_transferred)
        form.addRow("Custody Actor:", self.f64_custody_actor)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh", tab)
        btn_refresh.clicked.connect(lambda: self.refresh_feature(code))
        btn_create = QPushButton("Create", tab)
        btn_create.clicked.connect(self._create_f64)
        btn_entry = QPushButton("Append Entry", tab)
        btn_entry.clicked.connect(self._append_entry_f64)
        btn_verify = QPushButton("Verify Ledger", tab)
        btn_verify.clicked.connect(self._verify_f64)
        btn_delete = QPushButton("Delete Selected", tab)
        btn_delete.clicked.connect(lambda: self.delete_feature_record(code))
        for btn in (btn_refresh, btn_create, btn_entry, btn_verify, btn_delete):
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self._create_table_and_target_row(code, layout)
        return tab

    def _build_f65_tab(self) -> QWidget:
        code = "R13-F65"
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.f65_name = QLineEdit(tab)
        self.f65_browser_kind = QLineEdit("chrome", tab)
        self.f65_allowed_domains = QLineEdit("example.com,cdn.example.com", tab)
        self.f65_max_handoff_ms = QLineEdit("1500", tab)
        self.f65_source_url = QLineEdit("https://cdn.example.com/clip.mp4", tab)
        self.f65_mime_type = QLineEdit("video/mp4", tab)
        self.f65_filename = QLineEdit("clip.mp4", tab)
        self.f65_file_size = QLineEdit("4194304", tab)
        self.f65_extension_origin = QLineEdit(
            "chrome-extension://abcdefghijklmnop", tab
        )

        form.addRow("Name:", self.f65_name)
        form.addRow("Browser Kind:", self.f65_browser_kind)
        form.addRow("Allowed Domains:", self.f65_allowed_domains)
        form.addRow("Max Handoff (ms):", self.f65_max_handoff_ms)
        form.addRow("Source URL:", self.f65_source_url)
        form.addRow("MIME Type:", self.f65_mime_type)
        form.addRow("Filename:", self.f65_filename)
        form.addRow("File Size (bytes):", self.f65_file_size)
        form.addRow("Extension Origin:", self.f65_extension_origin)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh", tab)
        btn_refresh.clicked.connect(lambda: self.refresh_feature(code))
        btn_create = QPushButton("Create", tab)
        btn_create.clicked.connect(self._create_f65)
        btn_handoff = QPushButton("Handoff", tab)
        btn_handoff.clicked.connect(self._handoff_f65)
        btn_delete = QPushButton("Delete Selected", tab)
        btn_delete.clicked.connect(lambda: self.delete_feature_record(code))
        for btn in (btn_refresh, btn_create, btn_handoff, btn_delete):
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self._create_table_and_target_row(code, layout)
        return tab

    @property
    def ui_state(self) -> str:
        """Return the current UI state (loading, empty, error, degraded, success)."""
        return self._ui_state

    def set_ui_state(self, state: str, message: str = "") -> None:
        """Update the visible panel state badge and status feedback."""
        normalized = state.lower()
        if normalized not in VALID_UI_STATES:
            msg = f"Unsupported UI state: {state!r}"
            raise ValueError(msg)
        self._ui_state = normalized
        self.state_badge.setText(normalized.upper())
        if message:
            self.feedback_label.setText(message)

    def _display_output(self, data: Any) -> None:
        try:
            self.output_view.setPlainText(json.dumps(data, indent=2))
        except TypeError:
            self.output_view.setPlainText(str(data))

    def _handle_error(self, context: str, exc: BaseException) -> None:
        if isinstance(exc, HttpStatusError) and exc.is_degraded:
            self.set_ui_state("degraded", f"{context} degraded: {exc}")
        else:
            self.set_ui_state("error", f"{context} failed: {exc}")
        self.output_view.setPlainText(str(exc))

    def _populate_table(self, code: str, items: list[dict[str, Any]]) -> None:
        table = self._tables[code]
        table.setRowCount(len(items))
        for row_idx, item in enumerate(items):
            record_id = _extract_record_id(item)
            name = str(item.get("name") or "")
            version = str(item.get("version", 1))
            status = str(item.get("status") or item.get("state") or "active")
            table.setItem(row_idx, 0, QTableWidgetItem(record_id))
            table.setItem(row_idx, 1, QTableWidgetItem(name))
            table.setItem(row_idx, 2, QTableWidgetItem(version))
            table.setItem(row_idx, 3, QTableWidgetItem(status))

    def _selected_id(self, code: str) -> str:
        return self._record_id_inputs[code].text().strip()

    def _expected_version(self, code: str) -> int:
        raw = self._version_inputs[code].text().strip()
        try:
            val = int(raw)
            return max(val, 1)
        except ValueError:
            return 1

    def refresh_feature(self, code: str) -> None:
        """Fetch and display records for a Batch 5 feature tab."""
        self.set_ui_state("loading", f"Refreshing {code}…")
        try:
            items = self._build_client().list_items(code)
        except _CLIENT_ERRORS as exc:
            self._handle_error(f"{code} refresh", exc)
            return
        self._populate_table(code, items)
        self._display_output(items)
        if not items:
            self.set_ui_state("empty", f"{code} returned no records.")
        else:
            self.set_ui_state("success", f"{code} loaded {len(items)} record(s).")

    def delete_feature_record(self, code: str) -> None:
        """Delete the selected record with optimistic version locking."""
        record_id = self._selected_id(code)
        if not record_id:
            self.set_ui_state("error", f"Enter or select a Record ID for {code}.")
            return
        version = self._expected_version(code)
        self.set_ui_state("loading", f"Deleting {record_id} from {code}…")
        try:
            self._build_client().delete_item(code, record_id, expected_version=version)
        except _CLIENT_ERRORS as exc:
            self._handle_error(f"{code} delete", exc)
            return
        self._record_id_inputs[code].clear()
        self.set_ui_state("success", f"Deleted {record_id} from {code}.")
        self.refresh_feature(code)

    def _create_record(self, code: str, payload: dict[str, Any]) -> None:
        self.set_ui_state("loading", f"Creating record in {code}…")
        try:
            created = self._build_client().create_item(code, payload)
        except _CLIENT_ERRORS as exc:
            self._handle_error(f"{code} create", exc)
            return
        created_id = _extract_record_id(created)
        if created_id:
            self._record_id_inputs[code].setText(created_id)
        created_version = created.get("version")
        if isinstance(created_version, int) and not isinstance(created_version, bool):
            self._version_inputs[code].setText(str(created_version))
        self._display_output(created)
        self.set_ui_state("success", f"{code} record created.")
        self.refresh_feature(code)

    def _run_post_action(
        self, code: str, subpath: str, payload: dict[str, Any], label: str
    ) -> None:
        record_id = self._selected_id(code)
        if not record_id:
            self.set_ui_state("error", f"Enter or select a Record ID for {label}.")
            return
        self.set_ui_state("loading", f"Running {label} on {record_id}…")
        try:
            result = self._build_client().post_action(code, record_id, subpath, payload)
        except _CLIENT_ERRORS as exc:
            self._handle_error(label, exc)
            return
        self._display_output(result)
        self.set_ui_state("success", f"{label} succeeded for {record_id}.")

    def _create_f61(self) -> None:
        try:
            payload = {
                "name": self.f61_name.text().strip(),
                "agent_scope": self.f61_agent_scope.text().strip(),
                "byte_quota_bytes": int(self.f61_byte_quota.text().strip() or "0"),
                "max_dispatch_ms": int(self.f61_max_dispatch.text().strip() or "0"),
            }
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F61 invalid input: {exc}")
            return
        self._create_record("R13-F61", payload)

    def _invoke_f61(self) -> None:
        try:
            params = _parse_json_object(self.f61_params.text(), "params")
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F61 invalid params JSON: {exc}")
            return
        self._run_post_action(
            "R13-F61",
            "invoke",
            {
                "rpc_id": self.f61_rpc_id.text().strip(),
                "tool_name": self.f61_tool_name.text().strip(),
                "params": params,
            },
            "R13-F61 invoke",
        )

    def _create_f62(self) -> None:
        try:
            payload = {
                "name": self.f62_name.text().strip(),
                "trigger_event": self.f62_trigger_event.text().strip(),
                "target_url": self.f62_target_url.text().strip(),
                "webhook_secret": self.f62_webhook_secret.text(),
                "outbox_retention_hours": int(
                    self.f62_outbox_retention.text().strip() or "72"
                ),
            }
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F62 invalid input: {exc}")
            return
        self._create_record("R13-F62", payload)

    def _trigger_f62(self) -> None:
        try:
            event_payload = _parse_json_object(
                self.f62_event_payload.text(), "event_payload"
            )
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F62 invalid event_payload JSON: {exc}")
            return
        self._run_post_action(
            "R13-F62",
            "trigger",
            {"event_payload": event_payload},
            "R13-F62 trigger",
        )

    def _create_f63(self) -> None:
        try:
            payload = {
                "name": self.f63_name.text().strip(),
                "oidc_issuer": self.f63_oidc_issuer.text().strip(),
                "fail_closed_timeout_ms": int(
                    self.f63_timeout_ms.text().strip() or "250"
                ),
                "compliance_profile": self.f63_compliance_profile.text().strip(),
            }
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F63 invalid input: {exc}")
            return
        self._create_record("R13-F63", payload)

    def _rebac_action_f63(self, subpath: str) -> None:
        self._run_post_action(
            "R13-F63",
            subpath,
            {
                "subject": self.f63_subject.text().strip(),
                "relation": self.f63_relation.text().strip(),
                "object_ref": self.f63_object_ref.text().strip(),
            },
            f"R13-F63 {subpath}",
        )

    def _create_f64(self) -> None:
        try:
            payload = {
                "name": self.f64_name.text().strip(),
                "retention_years": int(self.f64_retention_years.text().strip() or "7"),
                "tsa_authority": self.f64_tsa_authority.text().strip(),
                "max_clock_skew_ms": int(
                    self.f64_max_clock_skew.text().strip() or "500"
                ),
            }
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F64 invalid input: {exc}")
            return
        self._create_record("R13-F64", payload)

    def _append_entry_f64(self) -> None:
        try:
            bytes_transferred = int(self.f64_bytes_transferred.text().strip() or "0")
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F64 invalid bytes_transferred: {exc}")
            return
        self._run_post_action(
            "R13-F64",
            "entries",
            {
                "transfer_ref": self.f64_transfer_ref.text().strip(),
                "sha256_manifest": self.f64_sha256_manifest.text().strip(),
                "bytes_transferred": bytes_transferred,
                "custody_actor": self.f64_custody_actor.text().strip(),
            },
            "R13-F64 append entry",
        )

    def _verify_f64(self) -> None:
        code = "R13-F64"
        record_id = self._selected_id(code)
        if not record_id:
            self.set_ui_state("error", "Enter or select a Record ID for R13-F64.")
            return
        self.set_ui_state("loading", f"Verifying ledger {record_id}…")
        try:
            result = self._build_client().get_action(code, record_id, "verify")
        except _CLIENT_ERRORS as exc:
            self._handle_error("R13-F64 verify", exc)
            return
        self._display_output(result)
        self.set_ui_state("success", f"R13-F64 verify completed for {record_id}.")

    def _create_f65(self) -> None:
        domains = [
            d.strip() for d in self.f65_allowed_domains.text().split(",") if d.strip()
        ]
        try:
            payload = {
                "name": self.f65_name.text().strip(),
                "browser_kind": self.f65_browser_kind.text().strip(),
                "allowed_domains": domains,
                "max_handoff_ms": int(self.f65_max_handoff_ms.text().strip() or "1500"),
            }
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F65 invalid input: {exc}")
            return
        self._create_record("R13-F65", payload)

    def _handoff_f65(self) -> None:
        try:
            file_size_bytes = int(self.f65_file_size.text().strip() or "0")
        except ValueError as exc:
            self.set_ui_state("error", f"R13-F65 invalid file_size_bytes: {exc}")
            return
        self._run_post_action(
            "R13-F65",
            "handoff",
            {
                "source_url": self.f65_source_url.text().strip(),
                "mime_type": self.f65_mime_type.text().strip(),
                "filename": self.f65_filename.text().strip(),
                "file_size_bytes": file_size_bytes,
                "extension_origin": self.f65_extension_origin.text().strip(),
            },
            "R13-F65 handoff",
        )


__all__ = [
    "BATCH5_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch5FeatureSpec",
    "HttpBatch5ServiceClient",
    "HttpStatusError",
    "ProdBatch5ControlPanel",
]
