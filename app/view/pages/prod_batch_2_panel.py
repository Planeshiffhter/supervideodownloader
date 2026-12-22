"""Layer 4 PySide6 Desktop Control Panel for Production Batch 2 (R13-F46–R13-F50).

Exposes all five Production Batch 2 modules with status badges, feature selector,
exact API contract form inputs, optimistic-locking version tracking, and
refresh/create/patch/delete callbacks designed to operate cleanly under
``QT_QPA_PLATFORM=offscreen`` as well as desktop displays.
"""

from __future__ import annotations

import http.client
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol
from urllib.parse import quote, urlparse

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


@dataclass(frozen=True, slots=True)
class Batch2FeatureSpec:
    """Metadata describing a Production Batch 2 module and its exact API schema."""

    code: str
    title: str
    endpoint: str
    id_key: str
    primary_label: str
    primary_key: str
    secondary_label: str
    secondary_key: str
    tertiary_label: str
    tertiary_key: str
    quaternary_label: str
    quaternary_key: str
    create_flag_label: str
    patch_primary_label: str
    patch_secondary_label: str
    patch_flag_label: str
    action_label: str


BATCH2_FEATURES: Final[tuple[Batch2FeatureSpec, ...]] = (
    Batch2FeatureSpec(
        code="R13-F46",
        title="BitTorrent/WebSeed Hybrid Swarm",
        endpoint="/api/v2/supervideodownloader/bt-webseed",
        id_key="swarm_id",
        primary_label="Info Hash SHA-256",
        primary_key="info_hash_sha256",
        secondary_label="WebSeed URL",
        secondary_key="webseed_url",
        tertiary_label="Tracker URL",
        tertiary_key="tracker_url",
        quaternary_label="Bytes Total",
        quaternary_key="bytes_total",
        create_flag_label="Private Tracker TLS",
        patch_primary_label="Bytes From Peers",
        patch_secondary_label="Bytes From WebSeed",
        patch_flag_label="ISP Throttled",
        action_label="Record Transfer",
    ),
    Batch2FeatureSpec(
        code="R13-F47",
        title="Creator OAuth Archive Importer",
        endpoint="/api/v2/supervideodownloader/oauth-archive",
        id_key="archive_id",
        primary_label="Channel ID",
        primary_key="channel_id",
        secondary_label="Platform",
        secondary_key="platform",
        tertiary_label="Consent Scope",
        tertiary_key="consent_scope",
        quaternary_label="Initial Title",
        quaternary_key="initial_title",
        create_flag_label="Consent Granted",
        patch_primary_label="Next Cursor",
        patch_secondary_label="Item Title",
        patch_flag_label="",
        action_label="Sync Archive",
    ),
    Batch2FeatureSpec(
        code="R13-F48",
        title="Growing-File Live Stream Ingest",
        endpoint="/api/v2/supervideodownloader/live-ingest",
        id_key="ingest_id",
        primary_label="Stream Name",
        primary_key="stream_name",
        secondary_label="Source URL",
        secondary_key="source_url",
        tertiary_label="Stream Token",
        tertiary_key="stream_token",
        quaternary_label="",
        quaternary_key="",
        create_flag_label="",
        patch_primary_label="Payload Text",
        patch_secondary_label="MOOF Sequence",
        patch_flag_label="Corrupt Tail",
        action_label="Append Checkpoint",
    ),
    Batch2FeatureSpec(
        code="R13-F49",
        title="R08 Client-Side E2EE Streaming",
        endpoint="/api/v2/supervideodownloader/e2ee-stream",
        id_key="stream_id",
        primary_label="KMS Key ID",
        primary_key="kms_key_id",
        secondary_label="Cipher Suite",
        secondary_key="cipher_suite",
        tertiary_label="",
        tertiary_key="",
        quaternary_label="",
        quaternary_key="",
        create_flag_label="",
        patch_primary_label="Payload Text",
        patch_secondary_label="",
        patch_flag_label="",
        action_label="Encrypt Chunk",
    ),
    Batch2FeatureSpec(
        code="R13-F50",
        title="Adaptive Multi-Mirror Failover",
        endpoint="/api/v2/supervideodownloader/mirror-failover",
        id_key="pool_id",
        primary_label="Asset Key",
        primary_key="asset_key",
        secondary_label="Expected ETag",
        secondary_key="expected_etag",
        tertiary_label="Mirrors (comma-separated)",
        tertiary_key="mirrors",
        quaternary_label="",
        quaternary_key="",
        create_flag_label="",
        patch_primary_label="Observed Latency (ms)",
        patch_secondary_label="Observed ETag",
        patch_flag_label="Upstream Failed",
        action_label="Record Probe",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch2FeatureSpec]] = {
    spec.code: spec for spec in BATCH2_FEATURES
}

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


class Batch2ServiceClient(Protocol):
    """Protocol for binding the desktop panel to a local service or HTTP client."""

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
        """Return current records for the specified Batch 2 feature."""

    def create_item(self, feature_code: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record for the specified Batch 2 feature."""

    def run_action(
        self, feature_code: str, record_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Invoke a feature-specific PATCH update with optimistic locking."""

    def delete_item(
        self,
        feature_code: str,
        record_id: str,
        *,
        expected_version: int = 1,
    ) -> bool:
        """Delete a record by identifier with ``expected_version`` optimistic lock."""


class HttpBatch2Client:
    """Minimal stdlib HTTP/HTTPS client for Batch 2 REST endpoints.

    Uses ``Authorization: Bearer <token>`` when configured, sends an
    ``Idempotency-Key`` on mutating requests, passes ``?expected_version=...`` on
    DELETE requests, and never emits spoofable identity headers.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        auth_token: str | None = None,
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
        self._auth_token = auth_token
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
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"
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
                msg = f"HTTP {resp.status}: {raw or resp.reason}"
                raise RuntimeError(msg)
            if not raw:
                return {}
            return json.loads(raw)
        finally:
            conn.close()

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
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
        spec = FEATURE_BY_CODE[feature_code]
        data = self._request("POST", spec.endpoint, payload)
        return data if isinstance(data, dict) else {"result": data}

    def run_action(
        self, feature_code: str, record_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        path = f"{spec.endpoint}/{encoded_id}"
        data = self._request("PATCH", path, payload)
        return data if isinstance(data, dict) else {"result": data}

    def delete_item(
        self,
        feature_code: str,
        record_id: str,
        *,
        expected_version: int = 1,
    ) -> bool:
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        path = f"{spec.endpoint}/{encoded_id}?expected_version={expected_version}"
        self._request("DELETE", path)
        return True


class ProdBatch2ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 2 (R13-F46–R13-F50)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        api_base_url: str = "http://127.0.0.1:8000",
        auth_token: str | None = None,
        service_client: Batch2ServiceClient | None = None,
        on_refresh: Callable[[str], list[dict[str, Any]]] | None = None,
        on_create: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        on_action: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        on_delete: Callable[[str, str], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("prodBatch2ControlPanel")
        self.setWindowTitle("Production Batch 2 Control Panel (R13-F46–R13-F50)")

        self._client: Batch2ServiceClient = service_client or HttpBatch2Client(
            base_url=api_base_url,
            auth_token=auth_token,
        )
        self._on_refresh = on_refresh
        self._on_create = on_create
        self._on_action = on_action
        self._on_delete = on_delete

        self._records: dict[str, list[dict[str, Any]]] = {
            spec.code: [] for spec in BATCH2_FEATURES
        }
        self._ui_state = "empty"

        self.status_badges: dict[str, QLabel] = {}
        self._build_ui()
        self._apply_feature_metadata(self.current_feature_code())

    def _build_ui(self) -> None:
        root_layout = QVBoxLayout(self)

        # Header & global UI state badge
        header_row = QHBoxLayout()
        self.title_label = QLabel(
            "Production Batch 2 Control Panel (R13-F46–R13-F50)", self
        )
        self.title_label.setObjectName("batch2TitleLabel")
        self.state_badge = QLabel("EMPTY", self)
        self.state_badge.setObjectName("batch2StateBadge")
        header_row.addWidget(self.title_label)
        header_row.addWidget(self.state_badge)
        root_layout.addLayout(header_row)

        # Per-feature status badges
        badges_row = QHBoxLayout()
        for spec in BATCH2_FEATURES:
            badge = QLabel(f"{spec.code}: READY", self)
            badge.setObjectName(f"statusBadge_{spec.code}")
            self.status_badges[spec.code] = badge
            badges_row.addWidget(badge)
        root_layout.addLayout(badges_row)

        # Feature selector
        selector_row = QHBoxLayout()
        self.feature_selector_label = QLabel("Active Module:", self)
        self.feature_selector = QComboBox(self)
        self.feature_selector.setObjectName("batch2FeatureSelector")
        for spec in BATCH2_FEATURES:
            self.feature_selector.addItem(f"{spec.code}: {spec.title}", spec.code)
        self.feature_selector.currentIndexChanged.connect(self._on_feature_changed)
        self.endpoint_label = QLabel("", self)
        self.endpoint_label.setObjectName("batch2EndpointLabel")
        selector_row.addWidget(self.feature_selector_label)
        selector_row.addWidget(self.feature_selector)
        selector_row.addWidget(self.endpoint_label)
        root_layout.addLayout(selector_row)

        # Create form inputs (exact API contract fields)
        create_row = QHBoxLayout()
        self.primary_label = QLabel("Primary:", self)
        self.primary_input = QLineEdit(self)
        self.primary_input.setObjectName("batch2PrimaryInput")

        self.secondary_label = QLabel("Secondary:", self)
        self.secondary_input = QLineEdit(self)
        self.secondary_input.setObjectName("batch2SecondaryInput")

        self.tertiary_label = QLabel("Tertiary:", self)
        self.tertiary_input = QLineEdit(self)
        self.tertiary_input.setObjectName("batch2TertiaryInput")

        self.quaternary_label = QLabel("Quaternary:", self)
        self.quaternary_input = QLineEdit(self)
        self.quaternary_input.setObjectName("batch2QuaternaryInput")

        self.create_flag_checkbox = QCheckBox("Flag", self)
        self.create_flag_checkbox.setObjectName("batch2CreateFlagCheckbox")
        self.create_flag_checkbox.setChecked(True)

        create_row.addWidget(self.primary_label)
        create_row.addWidget(self.primary_input)
        create_row.addWidget(self.secondary_label)
        create_row.addWidget(self.secondary_input)
        create_row.addWidget(self.tertiary_label)
        create_row.addWidget(self.tertiary_input)
        create_row.addWidget(self.quaternary_label)
        create_row.addWidget(self.quaternary_input)
        create_row.addWidget(self.create_flag_checkbox)
        root_layout.addLayout(create_row)

        # PATCH / DELETE form inputs (exact API contract + optimistic lock)
        patch_row = QHBoxLayout()
        self.record_id_label = QLabel("Record ID:", self)
        self.record_id_input = QLineEdit(self)
        self.record_id_input.setObjectName("batch2RecordIdInput")
        self.record_id_input.setPlaceholderText("Target record ID")

        self.expected_version_label = QLabel("Expected Version:", self)
        self.expected_version_input = QLineEdit(self)
        self.expected_version_input.setObjectName("batch2ExpectedVersionInput")
        self.expected_version_input.setText("1")

        self.patch_primary_label = QLabel("Patch Field 1:", self)
        self.patch_primary_input = QLineEdit(self)
        self.patch_primary_input.setObjectName("batch2PatchPrimaryInput")

        self.patch_secondary_label = QLabel("Patch Field 2:", self)
        self.patch_secondary_input = QLineEdit(self)
        self.patch_secondary_input.setObjectName("batch2PatchSecondaryInput")

        self.patch_flag_checkbox = QCheckBox("Patch Flag", self)
        self.patch_flag_checkbox.setObjectName("batch2PatchFlagCheckbox")
        self.patch_flag_checkbox.setChecked(False)

        patch_row.addWidget(self.record_id_label)
        patch_row.addWidget(self.record_id_input)
        patch_row.addWidget(self.expected_version_label)
        patch_row.addWidget(self.expected_version_input)
        patch_row.addWidget(self.patch_primary_label)
        patch_row.addWidget(self.patch_primary_input)
        patch_row.addWidget(self.patch_secondary_label)
        patch_row.addWidget(self.patch_secondary_input)
        patch_row.addWidget(self.patch_flag_checkbox)
        root_layout.addLayout(patch_row)

        # CRUD action buttons
        buttons_row = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh", self)
        self.refresh_button.setObjectName("batch2RefreshButton")
        self.refresh_button.clicked.connect(self.refresh_current_feature)

        self.create_button = QPushButton("Create", self)
        self.create_button.setObjectName("batch2CreateButton")
        self.create_button.clicked.connect(self.create_record)

        self.action_button = QPushButton("Update", self)
        self.action_button.setObjectName("batch2ActionButton")
        self.action_button.clicked.connect(self.run_feature_action)

        self.delete_button = QPushButton("Delete Selected", self)
        self.delete_button.setObjectName("batch2DeleteButton")
        self.delete_button.clicked.connect(self.delete_selected_record)

        buttons_row.addWidget(self.refresh_button)
        buttons_row.addWidget(self.create_button)
        buttons_row.addWidget(self.action_button)
        buttons_row.addWidget(self.delete_button)
        root_layout.addLayout(buttons_row)

        # Records table
        self.records_table = QTableWidget(0, 5, self)
        self.records_table.setObjectName("batch2RecordsTable")
        self.records_table.setHorizontalHeaderLabels(
            ["ID", "Target", "Version", "Status", "Details"]
        )
        self.records_table.cellClicked.connect(self._on_table_row_selected)
        root_layout.addWidget(self.records_table)

        # Status / feedback line
        self.feedback_label = QLabel(
            "Ready. Select a Batch 2 module to inspect or manage records.", self
        )
        self.feedback_label.setObjectName("batch2FeedbackLabel")
        root_layout.addWidget(self.feedback_label)

    def current_feature_code(self) -> str:
        """Return the currently selected Batch 2 feature code."""
        code = self.feature_selector.currentData()
        if isinstance(code, str) and code in FEATURE_BY_CODE:
            return code
        return BATCH2_FEATURES[0].code

    def select_feature(self, feature_code: str) -> None:
        """Programmatically select a Batch 2 feature tab/module."""
        if feature_code not in FEATURE_BY_CODE:
            msg = f"Unknown Batch 2 feature code: {feature_code!r}"
            raise ValueError(msg)
        for index in range(self.feature_selector.count()):
            if self.feature_selector.itemData(index) == feature_code:
                self.feature_selector.setCurrentIndex(index)
                return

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

    def set_feature_status(self, feature_code: str, status: str) -> None:
        """Update the status badge for a specific Batch 2 module."""
        badge = self.status_badges.get(feature_code)
        if badge is not None:
            badge.setText(f"{feature_code}: {status.upper()}")

    def records_for_current_feature(self) -> list[dict[str, Any]]:
        """Return cached records currently shown for the active feature."""
        return list(self._records[self.current_feature_code()])

    def _on_feature_changed(self, _index: int) -> None:
        code = self.current_feature_code()
        self._apply_feature_metadata(code)
        self._populate_table(self._records[code], code)

    def _on_table_row_selected(self, row: int, _column: int) -> None:
        id_item = self.records_table.item(row, 0)
        ver_item = self.records_table.item(row, 2)
        if id_item is not None:
            self.record_id_input.setText(id_item.text().strip())
        if ver_item is not None and ver_item.text().strip().isdigit():
            self.expected_version_input.setText(ver_item.text().strip())

    def _apply_feature_metadata(self, feature_code: str) -> None:
        spec = FEATURE_BY_CODE[feature_code]
        self.endpoint_label.setText(spec.endpoint)
        self.record_id_label.setText(f"{spec.id_key}:")
        self.record_id_input.setPlaceholderText(spec.id_key)

        self.primary_label.setText(f"{spec.primary_label}:")
        self.primary_input.setPlaceholderText(spec.primary_key)
        self.secondary_label.setText(f"{spec.secondary_label}:")
        self.secondary_input.setPlaceholderText(spec.secondary_key)

        has_tertiary = bool(spec.tertiary_label)
        self.tertiary_label.setVisible(has_tertiary)
        self.tertiary_input.setVisible(has_tertiary)
        if has_tertiary:
            self.tertiary_label.setText(f"{spec.tertiary_label}:")
            self.tertiary_input.setPlaceholderText(spec.tertiary_key)

        has_quaternary = bool(spec.quaternary_label)
        self.quaternary_label.setVisible(has_quaternary)
        self.quaternary_input.setVisible(has_quaternary)
        if has_quaternary:
            self.quaternary_label.setText(f"{spec.quaternary_label}:")
            self.quaternary_input.setPlaceholderText(spec.quaternary_key)

        has_create_flag = bool(spec.create_flag_label)
        self.create_flag_checkbox.setVisible(has_create_flag)
        if has_create_flag:
            self.create_flag_checkbox.setText(spec.create_flag_label)
            self.create_flag_checkbox.setChecked(True)

        self.patch_primary_label.setText(f"{spec.patch_primary_label}:")
        self.patch_primary_input.setPlaceholderText(spec.patch_primary_label)

        has_patch_secondary = bool(spec.patch_secondary_label)
        self.patch_secondary_label.setVisible(has_patch_secondary)
        self.patch_secondary_input.setVisible(has_patch_secondary)
        if has_patch_secondary:
            self.patch_secondary_label.setText(f"{spec.patch_secondary_label}:")
            self.patch_secondary_input.setPlaceholderText(spec.patch_secondary_label)

        has_patch_flag = bool(spec.patch_flag_label)
        self.patch_flag_checkbox.setVisible(has_patch_flag)
        if has_patch_flag:
            self.patch_flag_checkbox.setText(spec.patch_flag_label)
            self.patch_flag_checkbox.setChecked(False)

        self.action_button.setText(spec.action_label)

    @staticmethod
    def _extract_record_id(
        item: dict[str, Any], feature_code: str | None = None
    ) -> str:
        if feature_code is not None and feature_code in FEATURE_BY_CODE:
            id_key = FEATURE_BY_CODE[feature_code].id_key
            if item.get(id_key):
                return str(item[id_key])
        return str(
            item.get("swarm_id")
            or item.get("archive_id")
            or item.get("ingest_id")
            or item.get("stream_id")
            or item.get("pool_id")
            or item.get("id")
            or ""
        )

    def _populate_table(
        self, items: list[dict[str, Any]], feature_code: str | None = None
    ) -> None:
        code = feature_code or self.current_feature_code()
        self.records_table.setRowCount(len(items))
        for row_idx, item in enumerate(items):
            record_id = self._extract_record_id(item, code)
            target = str(
                item.get("info_hash_sha256")
                or item.get("channel_id")
                or item.get("stream_name")
                or item.get("kms_key_id")
                or item.get("asset_key")
                or ""
            )
            version = str(item.get("version", 1))
            status = str(item.get("status") or item.get("state") or "active")
            mirrors = item.get("mirrors")
            first_mirror = mirrors[0] if isinstance(mirrors, list) and mirrors else ""
            details = str(
                item.get("webseed_url")
                or item.get("platform")
                or item.get("source_url")
                or item.get("cipher_suite")
                or item.get("active_mirror")
                or first_mirror
            )
            self.records_table.setItem(row_idx, 0, QTableWidgetItem(record_id))
            self.records_table.setItem(row_idx, 1, QTableWidgetItem(target))
            self.records_table.setItem(row_idx, 2, QTableWidgetItem(version))
            self.records_table.setItem(row_idx, 3, QTableWidgetItem(status))
            self.records_table.setItem(row_idx, 4, QTableWidgetItem(details))

    def _selected_record_id(self) -> str:
        explicit = self.record_id_input.text().strip()
        if explicit:
            return explicit
        row = self.records_table.currentRow()
        if row >= 0:
            item = self.records_table.item(row, 0)
            if item is not None:
                return item.text().strip()
        return ""

    def _resolve_expected_version(self, feature_code: str, record_id: str) -> int:
        raw_text = self.expected_version_input.text().strip()
        if raw_text:
            try:
                parsed = int(raw_text)
                if parsed >= 1:
                    return parsed
            except ValueError:
                pass
        for item in self._records[feature_code]:
            if self._extract_record_id(item, feature_code) == record_id:
                version = item.get("version")
                if isinstance(version, int) and not isinstance(version, bool):
                    return version
        return 1

    def _build_create_payload(self, feature_code: str) -> dict[str, Any]:
        primary_val = self.primary_input.text().strip()
        secondary_val = self.secondary_input.text().strip()
        tertiary_val = self.tertiary_input.text().strip()
        quaternary_val = self.quaternary_input.text().strip()

        if feature_code == "R13-F46":
            return {
                "info_hash_sha256": primary_val,
                "tracker_url": tertiary_val or "https://tracker.example.org/announce",
                "webseed_url": secondary_val or "https://cdn.example.org/archive.mp4",
                "bytes_total": int(quaternary_val or "1048576"),
                "private_tracker_tls": bool(self.create_flag_checkbox.isChecked()),
                "isp_throttled": False,
            }
        if feature_code == "R13-F47":
            return {
                "platform": secondary_val or "youtube",
                "channel_id": primary_val,
                "consent_scope": tertiary_val or "youtube.readonly",
                "consent_granted": bool(self.create_flag_checkbox.isChecked()),
                "initial_title": quaternary_val or "creator archive",
                "quota_remaining": 10000,
            }
        if feature_code == "R13-F48":
            return {
                "stream_name": primary_val,
                "source_url": secondary_val or "https://live.example.org/feed.m3u8",
                "stream_token": tertiary_val or "live_ingest_token_0001",
            }
        if feature_code == "R13-F49":
            return {
                "kms_key_id": primary_val,
                "cipher_suite": secondary_val or "xchacha20_poly1305_envelope",
            }
        mirrors = [m.strip() for m in tertiary_val.split(",") if m.strip()]
        if len(mirrors) < 2:
            mirrors = [
                "https://mirror-a.example.org/asset.mp4",
                "https://mirror-b.example.org/asset.mp4",
            ]
        return {
            "asset_key": primary_val,
            "expected_etag": secondary_val or "etag-v1",
            "mirrors": mirrors,
        }

    def _build_patch_payload(
        self, feature_code: str, expected_version: int
    ) -> dict[str, Any]:
        patch_primary = self.patch_primary_input.text().strip()
        patch_secondary = self.patch_secondary_input.text().strip()

        if feature_code == "R13-F46":
            return {
                "bytes_from_peers": int(patch_primary or "65536"),
                "bytes_from_webseed": int(patch_secondary or "32768"),
                "expected_version": expected_version,
                "isp_throttled": bool(self.patch_flag_checkbox.isChecked()),
            }
        if feature_code == "R13-F47":
            return {
                "next_cursor": patch_primary or "page_2",
                "new_items_count": 3,
                "quota_cost": 10,
                "item_title": patch_secondary or "episode_02",
                "expected_version": expected_version,
            }
        if feature_code == "R13-F48":
            return {
                "payload_text": patch_primary or "moof-checkpoint-payload",
                "moof_sequence": int(patch_secondary or "1"),
                "expected_version": expected_version,
                "corrupt_tail": bool(self.patch_flag_checkbox.isChecked()),
            }
        if feature_code == "R13-F49":
            return {
                "payload_text": patch_primary or "encrypted-chunk-payload",
                "expected_version": expected_version,
            }
        return {
            "observed_latency_ms": float(patch_primary or "42.5"),
            "observed_etag": patch_secondary or "etag-v1",
            "expected_version": expected_version,
            "upstream_failed": bool(self.patch_flag_checkbox.isChecked()),
        }

    def refresh_current_feature(self) -> None:
        """Refresh records for the currently selected Batch 2 module."""
        code = self.current_feature_code()
        self.set_ui_state("loading", f"Refreshing {code}…")
        try:
            items = (
                self._on_refresh(code)
                if self._on_refresh is not None
                else self._client.list_items(code)
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} refresh failed: {exc}")
            return

        self._records[code] = list(items)
        self._populate_table(items, code)
        if any(
            item.get("degraded") or item.get("status") == "degraded" for item in items
        ):
            self.set_feature_status(code, "DEGRADED")
            self.set_ui_state(
                "degraded", f"{code} loaded {len(items)} record(s) in degraded mode."
            )
        elif not items:
            self.set_feature_status(code, "EMPTY")
            self.set_ui_state("empty", f"{code} has no active records.")
        else:
            self.set_feature_status(code, "ONLINE")
            self.set_ui_state("success", f"{code} loaded {len(items)} record(s).")

    def create_record(self) -> dict[str, Any] | None:
        """Create a new record for the active Batch 2 module using exact API fields."""
        code = self.current_feature_code()
        spec = FEATURE_BY_CODE[code]
        if not self.primary_input.text().strip():
            self.set_ui_state("error", f"{spec.primary_label} is required.")
            return None

        try:
            payload = self._build_create_payload(code)
        except ValueError as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} invalid input: {exc}")
            return None

        self.set_ui_state("loading", f"Creating {code} record…")
        try:
            created = (
                self._on_create(code, payload)
                if self._on_create is not None
                else self._client.create_item(code, payload)
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} create failed: {exc}")
            return None

        self._records[code].append(created)
        self._populate_table(self._records[code], code)
        created_id = self._extract_record_id(created, code)
        if created_id:
            self.record_id_input.setText(created_id)
        if isinstance(created.get("version"), int):
            self.expected_version_input.setText(str(created["version"]))
        self.primary_input.clear()
        self.secondary_input.clear()
        self.tertiary_input.clear()
        self.quaternary_input.clear()
        self.set_feature_status(code, "ONLINE")
        self.set_ui_state("success", f"{code} record created.")
        return created

    def run_feature_action(self) -> dict[str, Any] | None:
        """Run the feature-specific PATCH update with exact API fields."""
        code = self.current_feature_code()
        record_id = self._selected_record_id()
        if not record_id:
            self.set_ui_state(
                "error", f"Select a record or enter a Record ID for {code}."
            )
            return None

        expected_version = self._resolve_expected_version(code, record_id)
        try:
            payload = self._build_patch_payload(code, expected_version)
        except ValueError as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} invalid patch input: {exc}")
            return None

        self.set_ui_state("loading", f"Updating {record_id} in {code}…")
        try:
            result = (
                self._on_action(code, record_id, payload)
                if self._on_action is not None
                else self._client.run_action(code, record_id, payload)
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} update failed: {exc}")
            return None

        updated_version = result.get("version")
        if isinstance(updated_version, int) and not isinstance(updated_version, bool):
            self.expected_version_input.setText(str(updated_version))
        self._records[code] = [
            result if self._extract_record_id(item, code) == record_id else item
            for item in self._records[code]
        ]
        self._populate_table(self._records[code], code)
        self.set_feature_status(code, "ONLINE")
        self.set_ui_state("success", f"{code} update completed.")
        return result

    def delete_selected_record(self) -> bool:
        """Delete the currently selected record with ``expected_version`` locking."""
        code = self.current_feature_code()
        record_id = self._selected_record_id()
        if not record_id:
            self.set_ui_state(
                "error", f"Select a record or enter a Record ID to delete in {code}."
            )
            return False

        expected_version = self._resolve_expected_version(code, record_id)
        self.set_ui_state("loading", f"Deleting {record_id} from {code}…")
        try:
            deleted = (
                self._on_delete(code, record_id)
                if self._on_delete is not None
                else self._client.delete_item(
                    code, record_id, expected_version=expected_version
                )
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} delete failed: {exc}")
            return False

        if deleted:
            self._records[code] = [
                item
                for item in self._records[code]
                if self._extract_record_id(item, code) != record_id
            ]
            self._populate_table(self._records[code], code)
            self.record_id_input.clear()
            self.expected_version_input.setText("1")
            next_state = "empty" if not self._records[code] else "success"
            self.set_ui_state(next_state, f"Deleted {record_id} from {code}.")
        return bool(deleted)


__all__ = [
    "BATCH2_FEATURES",
    "FEATURE_BY_CODE",
    "Batch2FeatureSpec",
    "Batch2ServiceClient",
    "HttpBatch2Client",
    "ProdBatch2ControlPanel",
]
