"""Layer 4 PySide6 Desktop Control Panel for Production Batch 3 (R13-F51–R13-F55).

Exposes all five Production Batch 3 modules with status badges, feature selector,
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
class Batch3FeatureSpec:
    """Metadata describing a Production Batch 3 module and its exact API schema."""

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
    quinary_label: str
    quinary_key: str
    senary_label: str
    senary_key: str
    patch_primary_label: str
    patch_primary_key: str
    patch_secondary_label: str
    patch_secondary_key: str
    patch_tertiary_label: str
    patch_tertiary_key: str
    patch_quaternary_label: str
    patch_quaternary_key: str
    patch_flag_label: str
    patch_flag_key: str
    action_label: str


BATCH3_FEATURES: Final[tuple[Batch3FeatureSpec, ...]] = (
    Batch3FeatureSpec(
        code="R13-F51",
        title="Geo-Egress Routing Sidecar",
        endpoint="/api/v2/supervideodownloader/geo-egress",
        id_key="binding_id",
        primary_label="Sidecar URL",
        primary_key="sidecar_url",
        secondary_label="Target Region",
        secondary_key="target_region",
        tertiary_label="Allowed Regions (comma-separated)",
        tertiary_key="allowed_regions",
        quaternary_label="",
        quaternary_key="",
        quinary_label="",
        quinary_key="",
        senary_label="",
        senary_key="",
        patch_primary_label="Observed Latency (ms)",
        patch_primary_key="observed_latency_ms",
        patch_secondary_label="Observed Throughput (Mbps)",
        patch_secondary_key="observed_throughput_mbps",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        patch_flag_label="Sidecar Failed",
        patch_flag_key="sidecar_failed",
        action_label="Record Telemetry",
    ),
    Batch3FeatureSpec(
        code="R13-F52",
        title="Branded Client Upload Portal",
        endpoint="/api/v2/supervideodownloader/branded-portal",
        id_key="portal_id",
        primary_label="Portal Slug",
        primary_key="portal_slug",
        secondary_label="Brand Name",
        secondary_key="brand_name",
        tertiary_label="Watch Subdir",
        tertiary_key="watch_subdir",
        quaternary_label="Quota Bytes",
        quaternary_key="quota_bytes",
        quinary_label="",
        quinary_key="",
        senary_label="",
        senary_key="",
        patch_primary_label="Filename",
        patch_primary_key="filename",
        patch_secondary_label="Payload Text",
        patch_secondary_key="payload_text",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        patch_flag_label="",
        patch_flag_key="",
        action_label="Ingest Upload",
    ),
    Batch3FeatureSpec(
        code="R13-F53",
        title="Zero-Trust Malware Quarantine Gate",
        endpoint="/api/v2/supervideodownloader/malware-gate",
        id_key="policy_id",
        primary_label="Policy Name",
        primary_key="policy_name",
        secondary_label="Allowed Containers (comma-separated)",
        secondary_key="allowed_containers",
        tertiary_label="Max Scan Budget (ms)",
        tertiary_key="max_scan_budget_ms",
        quaternary_label="",
        quaternary_key="",
        quinary_label="",
        quinary_key="",
        senary_label="",
        senary_key="",
        patch_primary_label="Filename",
        patch_primary_key="filename",
        patch_secondary_label="Payload Text",
        patch_secondary_key="payload_text",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        patch_flag_label="",
        patch_flag_key="",
        action_label="Scan Payload",
    ),
    Batch3FeatureSpec(
        code="R13-F54",
        title="TUS Resumable Presigned Upload",
        endpoint="/api/v2/supervideodownloader/tus-presign",
        id_key="upload_id",
        primary_label="Object Key",
        primary_key="object_key",
        secondary_label="Upload Length",
        secondary_key="upload_length",
        tertiary_label="Presign TTL (s)",
        tertiary_key="presign_ttl_seconds",
        quaternary_label="",
        quaternary_key="",
        quinary_label="",
        quinary_key="",
        senary_label="",
        senary_key="",
        patch_primary_label="Upload Offset",
        patch_primary_key="upload_offset",
        patch_secondary_label="Payload Text",
        patch_secondary_key="payload_text",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        patch_flag_label="",
        patch_flag_key="",
        action_label="Append Chunk",
    ),
    Batch3FeatureSpec(
        code="R13-F55",
        title="Adaptive WAN Bandwidth Shaper",
        endpoint="/api/v2/supervideodownloader/bandwidth-shaper",
        id_key="shaper_id",
        primary_label="Policy Name",
        primary_key="policy_name",
        secondary_label="WAN Capacity (Mbps)",
        secondary_key="wan_capacity_mbps",
        tertiary_label="VoIP Reserve (Mbps)",
        tertiary_key="voip_reserve_mbps",
        quaternary_label="Peak Cap (Mbps)",
        quaternary_key="peak_cap_mbps",
        quinary_label="Off-Peak Start Hour",
        quinary_key="off_peak_start_hour",
        senary_label="Off-Peak End Hour",
        senary_key="off_peak_end_hour",
        patch_primary_label="Job Name",
        patch_primary_key="job_name",
        patch_secondary_label="Bytes Remaining",
        patch_secondary_key="bytes_remaining",
        patch_tertiary_label="Priority Class",
        patch_tertiary_key="priority_class",
        patch_quaternary_label="SLA Deadline Epoch",
        patch_quaternary_key="sla_deadline_epoch",
        patch_flag_label="",
        patch_flag_key="",
        action_label="Schedule Job",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch3FeatureSpec]] = {
    spec.code: spec for spec in BATCH3_FEATURES
}

VALID_UI_STATES: Final[frozenset[str]] = frozenset(
    {"loading", "empty", "error", "degraded", "success"}
)

VALID_PRIORITY_CLASSES: Final[frozenset[str]] = frozenset(
    {"critical", "standard", "bulk"}
)

_CLIENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    OSError,
    http.client.HTTPException,
    ValueError,
    RuntimeError,
    KeyError,
    TypeError,
)


class Batch3ServiceClient(Protocol):
    """Protocol for binding the desktop panel to a local service or HTTP client."""

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
        """Return current records for the specified Batch 3 feature."""

    def create_item(self, feature_code: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record for the specified Batch 3 feature."""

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


class HttpBatch3ServiceClient:
    """Minimal stdlib HTTP/HTTPS client for Batch 3 REST endpoints.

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


class ProdBatch3ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 3 (R13-F51–R13-F55)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        api_base_url: str = "http://127.0.0.1:8000",
        auth_token: str | None = None,
        service_client: Batch3ServiceClient | None = None,
        on_refresh: Callable[[str], list[dict[str, Any]]] | None = None,
        on_create: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        on_action: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        on_delete: Callable[[str, str], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("prodBatch3ControlPanel")
        self.setWindowTitle("Production Batch 3 Control Panel (R13-F51–R13-F55)")

        self._client: Batch3ServiceClient = service_client or HttpBatch3ServiceClient(
            base_url=api_base_url,
            auth_token=auth_token,
        )
        self._on_refresh = on_refresh
        self._on_create = on_create
        self._on_action = on_action
        self._on_delete = on_delete

        self._records: dict[str, list[dict[str, Any]]] = {
            spec.code: [] for spec in BATCH3_FEATURES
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
            "Production Batch 3 Control Panel (R13-F51–R13-F55)", self
        )
        self.title_label.setObjectName("batch3TitleLabel")
        self.state_badge = QLabel("EMPTY", self)
        self.state_badge.setObjectName("batch3StateBadge")
        header_row.addWidget(self.title_label)
        header_row.addWidget(self.state_badge)
        root_layout.addLayout(header_row)

        # Per-feature status badges
        badges_row = QHBoxLayout()
        for spec in BATCH3_FEATURES:
            badge = QLabel(f"{spec.code}: READY", self)
            badge.setObjectName(f"statusBadge_{spec.code}")
            self.status_badges[spec.code] = badge
            badges_row.addWidget(badge)
        root_layout.addLayout(badges_row)

        # Feature selector
        selector_row = QHBoxLayout()
        self.feature_selector_label = QLabel("Active Module:", self)
        self.feature_selector = QComboBox(self)
        self.feature_selector.setObjectName("batch3FeatureSelector")
        for spec in BATCH3_FEATURES:
            self.feature_selector.addItem(f"{spec.code}: {spec.title}", spec.code)
        self.feature_selector.currentIndexChanged.connect(self._on_feature_changed)
        self.endpoint_label = QLabel("", self)
        self.endpoint_label.setObjectName("batch3EndpointLabel")
        selector_row.addWidget(self.feature_selector_label)
        selector_row.addWidget(self.feature_selector)
        selector_row.addWidget(self.endpoint_label)
        root_layout.addLayout(selector_row)

        # Create form inputs (exact API contract fields)
        create_row = QHBoxLayout()
        self.primary_label = QLabel("Primary:", self)
        self.primary_input = QLineEdit(self)
        self.primary_input.setObjectName("batch3PrimaryInput")

        self.secondary_label = QLabel("Secondary:", self)
        self.secondary_input = QLineEdit(self)
        self.secondary_input.setObjectName("batch3SecondaryInput")

        self.tertiary_label = QLabel("Tertiary:", self)
        self.tertiary_input = QLineEdit(self)
        self.tertiary_input.setObjectName("batch3TertiaryInput")

        self.quaternary_label = QLabel("Quaternary:", self)
        self.quaternary_input = QLineEdit(self)
        self.quaternary_input.setObjectName("batch3QuaternaryInput")

        self.quinary_label = QLabel("Quinary:", self)
        self.quinary_input = QLineEdit(self)
        self.quinary_input.setObjectName("batch3QuinaryInput")

        self.senary_label = QLabel("Senary:", self)
        self.senary_input = QLineEdit(self)
        self.senary_input.setObjectName("batch3SenaryInput")

        create_row.addWidget(self.primary_label)
        create_row.addWidget(self.primary_input)
        create_row.addWidget(self.secondary_label)
        create_row.addWidget(self.secondary_input)
        create_row.addWidget(self.tertiary_label)
        create_row.addWidget(self.tertiary_input)
        create_row.addWidget(self.quaternary_label)
        create_row.addWidget(self.quaternary_input)
        create_row.addWidget(self.quinary_label)
        create_row.addWidget(self.quinary_input)
        create_row.addWidget(self.senary_label)
        create_row.addWidget(self.senary_input)
        root_layout.addLayout(create_row)

        # PATCH / DELETE form inputs (exact API contract + optimistic lock)
        patch_row = QHBoxLayout()
        self.record_id_label = QLabel("Record ID:", self)
        self.record_id_input = QLineEdit(self)
        self.record_id_input.setObjectName("batch3RecordIdInput")
        self.record_id_input.setPlaceholderText("Target record ID")

        self.expected_version_label = QLabel("Expected Version:", self)
        self.expected_version_input = QLineEdit(self)
        self.expected_version_input.setObjectName("batch3ExpectedVersionInput")
        self.expected_version_input.setText("1")

        self.patch_primary_label = QLabel("Patch Field 1:", self)
        self.patch_primary_input = QLineEdit(self)
        self.patch_primary_input.setObjectName("batch3PatchPrimaryInput")

        self.patch_secondary_label = QLabel("Patch Field 2:", self)
        self.patch_secondary_input = QLineEdit(self)
        self.patch_secondary_input.setObjectName("batch3PatchSecondaryInput")

        self.patch_tertiary_label = QLabel("Patch Field 3:", self)
        self.patch_tertiary_input = QLineEdit(self)
        self.patch_tertiary_input.setObjectName("batch3PatchTertiaryInput")

        self.patch_quaternary_label = QLabel("Patch Field 4:", self)
        self.patch_quaternary_input = QLineEdit(self)
        self.patch_quaternary_input.setObjectName("batch3PatchQuaternaryInput")

        self.patch_flag_checkbox = QCheckBox("Patch Flag", self)
        self.patch_flag_checkbox.setObjectName("batch3PatchFlagCheckbox")
        self.patch_flag_checkbox.setChecked(False)

        patch_row.addWidget(self.record_id_label)
        patch_row.addWidget(self.record_id_input)
        patch_row.addWidget(self.expected_version_label)
        patch_row.addWidget(self.expected_version_input)
        patch_row.addWidget(self.patch_primary_label)
        patch_row.addWidget(self.patch_primary_input)
        patch_row.addWidget(self.patch_secondary_label)
        patch_row.addWidget(self.patch_secondary_input)
        patch_row.addWidget(self.patch_tertiary_label)
        patch_row.addWidget(self.patch_tertiary_input)
        patch_row.addWidget(self.patch_quaternary_label)
        patch_row.addWidget(self.patch_quaternary_input)
        patch_row.addWidget(self.patch_flag_checkbox)
        root_layout.addLayout(patch_row)

        # CRUD action buttons
        buttons_row = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh", self)
        self.refresh_button.setObjectName("batch3RefreshButton")
        self.refresh_button.clicked.connect(self.refresh_current_feature)

        self.create_button = QPushButton("Create", self)
        self.create_button.setObjectName("batch3CreateButton")
        self.create_button.clicked.connect(self.create_record)

        self.action_button = QPushButton("Update", self)
        self.action_button.setObjectName("batch3ActionButton")
        self.action_button.clicked.connect(self.run_feature_action)

        self.delete_button = QPushButton("Delete Selected", self)
        self.delete_button.setObjectName("batch3DeleteButton")
        self.delete_button.clicked.connect(self.delete_selected_record)

        buttons_row.addWidget(self.refresh_button)
        buttons_row.addWidget(self.create_button)
        buttons_row.addWidget(self.action_button)
        buttons_row.addWidget(self.delete_button)
        root_layout.addLayout(buttons_row)

        # Records table
        self.records_table = QTableWidget(0, 5, self)
        self.records_table.setObjectName("batch3RecordsTable")
        self.records_table.setHorizontalHeaderLabels(
            ["ID", "Target", "Version", "Status", "Details"]
        )
        self.records_table.cellClicked.connect(self._on_table_row_selected)
        root_layout.addWidget(self.records_table)

        # Status / feedback line
        self.feedback_label = QLabel(
            "Ready. Select a Batch 3 module to inspect or manage records.", self
        )
        self.feedback_label.setObjectName("batch3FeedbackLabel")
        root_layout.addWidget(self.feedback_label)

    def current_feature_code(self) -> str:
        """Return the currently selected Batch 3 feature code."""
        code = self.feature_selector.currentData()
        if isinstance(code, str) and code in FEATURE_BY_CODE:
            return code
        return BATCH3_FEATURES[0].code

    def select_feature(self, feature_code: str) -> None:
        """Programmatically select a Batch 3 feature tab/module."""
        if feature_code not in FEATURE_BY_CODE:
            msg = f"Unknown Batch 3 feature code: {feature_code!r}"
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
        """Update the status badge for a specific Batch 3 module."""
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

    def _configure_optional_field(
        self, label: QLabel, field: QLineEdit, title: str, placeholder: str
    ) -> None:
        visible = bool(title)
        label.setVisible(visible)
        field.setVisible(visible)
        if visible:
            label.setText(f"{title}:")
            field.setPlaceholderText(placeholder)

    def _apply_feature_metadata(self, feature_code: str) -> None:
        spec = FEATURE_BY_CODE[feature_code]
        self.endpoint_label.setText(spec.endpoint)
        self.record_id_label.setText(f"{spec.id_key}:")
        self.record_id_input.setPlaceholderText(spec.id_key)

        self.primary_label.setText(f"{spec.primary_label}:")
        self.primary_input.setPlaceholderText(spec.primary_key)
        self.secondary_label.setText(f"{spec.secondary_label}:")
        self.secondary_input.setPlaceholderText(spec.secondary_key)

        self._configure_optional_field(
            self.tertiary_label,
            self.tertiary_input,
            spec.tertiary_label,
            spec.tertiary_key,
        )
        self._configure_optional_field(
            self.quaternary_label,
            self.quaternary_input,
            spec.quaternary_label,
            spec.quaternary_key,
        )
        self._configure_optional_field(
            self.quinary_label,
            self.quinary_input,
            spec.quinary_label,
            spec.quinary_key,
        )
        self._configure_optional_field(
            self.senary_label,
            self.senary_input,
            spec.senary_label,
            spec.senary_key,
        )

        self.patch_primary_label.setText(f"{spec.patch_primary_label}:")
        self.patch_primary_input.setPlaceholderText(spec.patch_primary_key)
        self._configure_optional_field(
            self.patch_secondary_label,
            self.patch_secondary_input,
            spec.patch_secondary_label,
            spec.patch_secondary_key,
        )
        self._configure_optional_field(
            self.patch_tertiary_label,
            self.patch_tertiary_input,
            spec.patch_tertiary_label,
            spec.patch_tertiary_key,
        )
        self._configure_optional_field(
            self.patch_quaternary_label,
            self.patch_quaternary_input,
            spec.patch_quaternary_label,
            spec.patch_quaternary_key,
        )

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
            item.get("binding_id")
            or item.get("portal_id")
            or item.get("policy_id")
            or item.get("upload_id")
            or item.get("shaper_id")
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
                item.get("target_region")
                or item.get("portal_slug")
                or item.get("policy_name")
                or item.get("object_key")
                or ""
            )
            version = str(item.get("version", 1))
            status = str(item.get("status") or item.get("state") or "active")
            containers = item.get("allowed_containers")
            containers_text = (
                ", ".join(str(c) for c in containers)
                if isinstance(containers, list) and containers
                else ""
            )
            upload_len = item.get("upload_length")
            wan_cap = item.get("wan_capacity_mbps")
            details = str(
                item.get("sidecar_url")
                or item.get("brand_name")
                or containers_text
                or (f"{upload_len} bytes" if upload_len is not None else "")
                or (f"{wan_cap} Mbps" if wan_cap is not None else "")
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
        quinary_val = self.quinary_input.text().strip()
        senary_val = self.senary_input.text().strip()

        if feature_code == "R13-F51":
            target_region = secondary_val or "eu-west-1"
            allowed_regions = [
                region.strip() for region in tertiary_val.split(",") if region.strip()
            ]
            if not allowed_regions:
                allowed_regions = [target_region]
            return {
                "sidecar_url": primary_val,
                "target_region": target_region,
                "allowed_regions": allowed_regions,
            }
        if feature_code == "R13-F52":
            return {
                "portal_slug": primary_val,
                "brand_name": secondary_val or "Studio Portal",
                "watch_subdir": tertiary_val or "incoming/default",
                "quota_bytes": int(quaternary_val or "104857600"),
            }
        if feature_code == "R13-F53":
            allowed_containers = [
                ext.strip() for ext in secondary_val.split(",") if ext.strip()
            ]
            if not allowed_containers:
                allowed_containers = ["mp4", "mkv", "mov"]
            return {
                "policy_name": primary_val,
                "allowed_containers": allowed_containers,
                "max_scan_budget_ms": int(tertiary_val or "2500"),
            }
        if feature_code == "R13-F54":
            return {
                "object_key": primary_val,
                "upload_length": int(secondary_val or "1048576"),
                "presign_ttl_seconds": int(tertiary_val or "900"),
            }
        return {
            "policy_name": primary_val,
            "wan_capacity_mbps": float(secondary_val or "500.0"),
            "voip_reserve_mbps": float(tertiary_val or "50.0"),
            "peak_cap_mbps": float(quaternary_val or "300.0"),
            "off_peak_start_hour": int(quinary_val or "22"),
            "off_peak_end_hour": int(senary_val or "6"),
        }

    def _build_patch_payload(
        self, feature_code: str, expected_version: int
    ) -> dict[str, Any]:
        patch_primary = self.patch_primary_input.text().strip()
        patch_secondary = self.patch_secondary_input.text().strip()
        patch_tertiary = self.patch_tertiary_input.text().strip()
        patch_quaternary = self.patch_quaternary_input.text().strip()

        if feature_code == "R13-F51":
            return {
                "observed_latency_ms": float(patch_primary or "38.5"),
                "observed_throughput_mbps": float(patch_secondary or "125.0"),
                "sidecar_failed": bool(self.patch_flag_checkbox.isChecked()),
                "expected_version": expected_version,
            }
        if feature_code == "R13-F52":
            return {
                "filename": patch_primary or "client-clip.mp4",
                "payload_text": patch_secondary or "portal-upload-payload",
                "expected_version": expected_version,
            }
        if feature_code == "R13-F53":
            return {
                "filename": patch_primary or "sample.mp4",
                "payload_text": patch_secondary or "clean-media-payload",
                "expected_version": expected_version,
            }
        if feature_code == "R13-F54":
            return {
                "upload_offset": int(patch_primary or "0"),
                "payload_text": patch_secondary or "tus-chunk-payload",
                "expected_version": expected_version,
            }
        priority_class = (patch_tertiary or "standard").lower()
        if priority_class not in VALID_PRIORITY_CLASSES:
            msg = (
                f"Invalid priority_class {priority_class!r}; "
                "expected one of critical, standard, bulk"
            )
            raise ValueError(msg)
        return {
            "job_name": patch_primary or "nightly-archive-sync",
            "bytes_remaining": int(patch_secondary or "10485760"),
            "priority_class": priority_class,
            "sla_deadline_epoch": int(patch_quaternary or "1893456000"),
            "expected_version": expected_version,
        }

    def refresh_current_feature(self) -> None:
        """Refresh records for the currently selected Batch 3 module."""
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
        """Create a new record for the active Batch 3 module using exact API fields."""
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
        created_version = created.get("version")
        if isinstance(created_version, int) and not isinstance(created_version, bool):
            self.expected_version_input.setText(str(created_version))
        self.primary_input.clear()
        self.secondary_input.clear()
        self.tertiary_input.clear()
        self.quaternary_input.clear()
        self.quinary_input.clear()
        self.senary_input.clear()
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
    "BATCH3_FEATURES",
    "FEATURE_BY_CODE",
    "VALID_PRIORITY_CLASSES",
    "VALID_UI_STATES",
    "Batch3FeatureSpec",
    "Batch3ServiceClient",
    "HttpBatch3ServiceClient",
    "ProdBatch3ControlPanel",
]
