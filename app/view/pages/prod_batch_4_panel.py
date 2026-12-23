"""Layer 4 PySide6 Desktop Control Panel for Production Batch 4 (R13-F56–R13-F60).

Exposes all five Production Batch 4 modules with status badges, feature selector,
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
class Batch4FeatureSpec:
    """Metadata describing a Production Batch 4 module and its exact API schema."""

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
    patch_primary_label: str
    patch_primary_key: str
    patch_secondary_label: str
    patch_secondary_key: str
    patch_tertiary_label: str
    patch_tertiary_key: str
    patch_quaternary_label: str
    patch_quaternary_key: str
    action_label: str


BATCH4_FEATURES: Final[tuple[Batch4FeatureSpec, ...]] = (
    Batch4FeatureSpec(
        code="R13-F56",
        title="Cloud-to-Cloud Zero-Disk Relay",
        endpoint="/api/v2/supervideodownloader/c2c-relay",
        id_key="relay_id",
        primary_label="Source Provider",
        primary_key="source_provider",
        secondary_label="Source URL",
        secondary_key="source_url",
        tertiary_label="Destination Provider",
        tertiary_key="dest_provider",
        quaternary_label="Destination URL",
        quaternary_key="dest_url",
        quinary_label="Region",
        quinary_key="region",
        patch_primary_label="Payload Text",
        patch_primary_key="payload_text",
        patch_secondary_label="",
        patch_secondary_key="",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        action_label="Stream Chunk",
    ),
    Batch4FeatureSpec(
        code="R13-F57",
        title="Virtualized Queue HUD",
        endpoint="/api/v2/supervideodownloader/queue-hud",
        id_key="hud_id",
        primary_label="Workspace Name",
        primary_key="workspace_name",
        secondary_label="Max Virtual Rows",
        secondary_key="max_virtual_rows",
        tertiary_label="Frame Budget (ms)",
        tertiary_key="frame_budget_ms",
        quaternary_label="",
        quaternary_key="",
        quinary_label="",
        quinary_key="",
        patch_primary_label="Title",
        patch_primary_key="title",
        patch_secondary_label="Protocol",
        patch_secondary_key="protocol",
        patch_tertiary_label="Bytes Total",
        patch_tertiary_key="bytes_total",
        patch_quaternary_label="Bytes Done",
        patch_quaternary_key="bytes_done",
        action_label="Update HUD Row",
    ),
    Batch4FeatureSpec(
        code="R13-F58",
        title="NVMe Direct-I/O Writer",
        endpoint="/api/v2/supervideodownloader/nvme-writer",
        id_key="writer_id",
        primary_label="Target Filename",
        primary_key="target_filename",
        secondary_label="Prealloc Bytes",
        secondary_key="prealloc_bytes",
        tertiary_label="Sector Size (bytes)",
        tertiary_key="sector_size_bytes",
        quaternary_label="",
        quaternary_key="",
        quinary_label="",
        quinary_key="",
        patch_primary_label="Offset Bytes",
        patch_primary_key="offset_bytes",
        patch_secondary_label="Payload Text",
        patch_secondary_key="payload_text",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        action_label="Write Block",
    ),
    Batch4FeatureSpec(
        code="R13-F59",
        title="Sharded Dataset Puller",
        endpoint="/api/v2/supervideodownloader/dataset-pull",
        id_key="pull_id",
        primary_label="Dataset Name",
        primary_key="dataset_name",
        secondary_label="Dataset Format",
        secondary_key="dataset_format",
        tertiary_label="License SPDX",
        tertiary_key="license_spdx",
        quaternary_label="Total Shards",
        quaternary_key="total_shards",
        quinary_label="",
        quinary_key="",
        patch_primary_label="Shard Index",
        patch_primary_key="shard_index",
        patch_secondary_label="Payload Text",
        patch_secondary_key="payload_text",
        patch_tertiary_label="",
        patch_tertiary_key="",
        patch_quaternary_label="",
        patch_quaternary_key="",
        action_label="Commit Shard",
    ),
    Batch4FeatureSpec(
        code="R13-F60",
        title="Telemetry & Egress BI Stream",
        endpoint="/api/v2/supervideodownloader/telemetry-bi",
        id_key="stream_bi_id",
        primary_label="Project Key",
        primary_key="project_key",
        secondary_label="Rate per GB (USD)",
        secondary_key="rate_per_gb_usd",
        tertiary_label="Max Label Cardinality",
        tertiary_key="max_label_cardinality",
        quaternary_label="Anomaly Threshold (GB)",
        quaternary_key="anomaly_threshold_gb",
        quinary_label="",
        quinary_key="",
        patch_primary_label="Region Rollup",
        patch_primary_key="region_rollup",
        patch_secondary_label="Bytes Egress",
        patch_secondary_key="bytes_egress",
        patch_tertiary_label="Latency (ms)",
        patch_tertiary_key="latency_ms",
        patch_quaternary_label="",
        patch_quaternary_key="",
        action_label="Record Sample",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch4FeatureSpec]] = {
    spec.code: spec for spec in BATCH4_FEATURES
}

VALID_UI_STATES: Final[frozenset[str]] = frozenset(
    {"loading", "empty", "error", "degraded", "success"}
)

VALID_CLOUD_PROVIDERS: Final[frozenset[str]] = frozenset({"s3", "r2", "gcs"})

VALID_PROTOCOLS: Final[frozenset[str]] = frozenset({"http3", "s3", "bt", "tus", "hf"})

VALID_DATASET_FORMATS: Final[frozenset[str]] = frozenset({"parquet", "webdataset_tar"})

_CLIENT_ERRORS: Final[tuple[type[BaseException], ...]] = (
    OSError,
    http.client.HTTPException,
    ValueError,
    RuntimeError,
    KeyError,
    TypeError,
)


class Batch4ServiceClient(Protocol):
    """Protocol for binding the desktop panel to a local service or HTTP client."""

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
        """Return current records for the specified Batch 4 feature."""

    def create_item(self, feature_code: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record for the specified Batch 4 feature."""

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


class HttpBatch4ServiceClient:
    """Minimal stdlib HTTP/HTTPS client for Batch 4 REST endpoints.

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


class ProdBatch4ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 4 (R13-F56–R13-F60)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        api_base_url: str = "http://127.0.0.1:8000",
        auth_token: str | None = None,
        service_client: Batch4ServiceClient | None = None,
        on_refresh: Callable[[str], list[dict[str, Any]]] | None = None,
        on_create: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        on_action: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        on_delete: Callable[[str, str], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("prodBatch4ControlPanel")
        self.setWindowTitle("Production Batch 4 Control Panel (R13-F56–R13-F60)")

        self._client: Batch4ServiceClient = service_client or HttpBatch4ServiceClient(
            base_url=api_base_url,
            auth_token=auth_token,
        )
        self._on_refresh = on_refresh
        self._on_create = on_create
        self._on_action = on_action
        self._on_delete = on_delete

        self._records: dict[str, list[dict[str, Any]]] = {
            spec.code: [] for spec in BATCH4_FEATURES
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
            "Production Batch 4 Control Panel (R13-F56–R13-F60)", self
        )
        self.title_label.setObjectName("batch4TitleLabel")
        self.state_badge = QLabel("EMPTY", self)
        self.state_badge.setObjectName("batch4StateBadge")
        header_row.addWidget(self.title_label)
        header_row.addWidget(self.state_badge)
        root_layout.addLayout(header_row)

        # Per-feature status badges
        badges_row = QHBoxLayout()
        for spec in BATCH4_FEATURES:
            badge = QLabel(f"{spec.code}: READY", self)
            badge.setObjectName(f"statusBadge_{spec.code}")
            self.status_badges[spec.code] = badge
            badges_row.addWidget(badge)
        root_layout.addLayout(badges_row)

        # Feature selector
        selector_row = QHBoxLayout()
        self.feature_selector_label = QLabel("Active Module:", self)
        self.feature_selector = QComboBox(self)
        self.feature_selector.setObjectName("batch4FeatureSelector")
        for spec in BATCH4_FEATURES:
            self.feature_selector.addItem(f"{spec.code}: {spec.title}", spec.code)
        self.feature_selector.currentIndexChanged.connect(self._on_feature_changed)
        self.endpoint_label = QLabel("", self)
        self.endpoint_label.setObjectName("batch4EndpointLabel")
        selector_row.addWidget(self.feature_selector_label)
        selector_row.addWidget(self.feature_selector)
        selector_row.addWidget(self.endpoint_label)
        root_layout.addLayout(selector_row)

        # Create form inputs (exact API contract fields)
        create_row = QHBoxLayout()
        self.primary_label = QLabel("Primary:", self)
        self.primary_input = QLineEdit(self)
        self.primary_input.setObjectName("batch4PrimaryInput")

        self.secondary_label = QLabel("Secondary:", self)
        self.secondary_input = QLineEdit(self)
        self.secondary_input.setObjectName("batch4SecondaryInput")

        self.tertiary_label = QLabel("Tertiary:", self)
        self.tertiary_input = QLineEdit(self)
        self.tertiary_input.setObjectName("batch4TertiaryInput")

        self.quaternary_label = QLabel("Quaternary:", self)
        self.quaternary_input = QLineEdit(self)
        self.quaternary_input.setObjectName("batch4QuaternaryInput")

        self.quinary_label = QLabel("Quinary:", self)
        self.quinary_input = QLineEdit(self)
        self.quinary_input.setObjectName("batch4QuinaryInput")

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
        root_layout.addLayout(create_row)

        # PATCH / DELETE form inputs (exact API contract + optimistic lock)
        patch_row = QHBoxLayout()
        self.record_id_label = QLabel("Record ID:", self)
        self.record_id_input = QLineEdit(self)
        self.record_id_input.setObjectName("batch4RecordIdInput")
        self.record_id_input.setPlaceholderText("Target record ID")

        self.expected_version_label = QLabel("Expected Version:", self)
        self.expected_version_input = QLineEdit(self)
        self.expected_version_input.setObjectName("batch4ExpectedVersionInput")
        self.expected_version_input.setText("1")

        self.patch_primary_label = QLabel("Patch Field 1:", self)
        self.patch_primary_input = QLineEdit(self)
        self.patch_primary_input.setObjectName("batch4PatchPrimaryInput")

        self.patch_secondary_label = QLabel("Patch Field 2:", self)
        self.patch_secondary_input = QLineEdit(self)
        self.patch_secondary_input.setObjectName("batch4PatchSecondaryInput")

        self.patch_tertiary_label = QLabel("Patch Field 3:", self)
        self.patch_tertiary_input = QLineEdit(self)
        self.patch_tertiary_input.setObjectName("batch4PatchTertiaryInput")

        self.patch_quaternary_label = QLabel("Patch Field 4:", self)
        self.patch_quaternary_input = QLineEdit(self)
        self.patch_quaternary_input.setObjectName("batch4PatchQuaternaryInput")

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
        root_layout.addLayout(patch_row)

        # CRUD action buttons
        buttons_row = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh", self)
        self.refresh_button.setObjectName("batch4RefreshButton")
        self.refresh_button.clicked.connect(self.refresh_current_feature)

        self.create_button = QPushButton("Create", self)
        self.create_button.setObjectName("batch4CreateButton")
        self.create_button.clicked.connect(self.create_record)

        self.action_button = QPushButton("Update", self)
        self.action_button.setObjectName("batch4ActionButton")
        self.action_button.clicked.connect(self.run_feature_action)

        self.delete_button = QPushButton("Delete Selected", self)
        self.delete_button.setObjectName("batch4DeleteButton")
        self.delete_button.clicked.connect(self.delete_selected_record)

        buttons_row.addWidget(self.refresh_button)
        buttons_row.addWidget(self.create_button)
        buttons_row.addWidget(self.action_button)
        buttons_row.addWidget(self.delete_button)
        root_layout.addLayout(buttons_row)

        # Records table
        self.records_table = QTableWidget(0, 5, self)
        self.records_table.setObjectName("batch4RecordsTable")
        self.records_table.setHorizontalHeaderLabels(
            ["ID", "Target", "Version", "Status", "Details"]
        )
        self.records_table.cellClicked.connect(self._on_table_row_selected)
        root_layout.addWidget(self.records_table)

        # Status / feedback line
        self.feedback_label = QLabel(
            "Ready. Select a Batch 4 module to inspect or manage records.", self
        )
        self.feedback_label.setObjectName("batch4FeedbackLabel")
        root_layout.addWidget(self.feedback_label)

    def current_feature_code(self) -> str:
        """Return the currently selected Batch 4 feature code."""
        code = self.feature_selector.currentData()
        if isinstance(code, str) and code in FEATURE_BY_CODE:
            return code
        return BATCH4_FEATURES[0].code

    def select_feature(self, feature_code: str) -> None:
        """Programmatically select a Batch 4 feature tab/module."""
        if feature_code not in FEATURE_BY_CODE:
            msg = f"Unknown Batch 4 feature code: {feature_code!r}"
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
        """Update the status badge for a specific Batch 4 module."""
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
            item.get("relay_id")
            or item.get("hud_id")
            or item.get("writer_id")
            or item.get("pull_id")
            or item.get("stream_bi_id")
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
            src_provider = item.get("source_provider")
            dst_provider = item.get("dest_provider")
            route_text = (
                f"{src_provider} -> {dst_provider}"
                if src_provider and dst_provider
                else ""
            )
            target = str(
                route_text
                or item.get("workspace_name")
                or item.get("target_filename")
                or item.get("dataset_name")
                or item.get("project_key")
                or ""
            )
            version = str(item.get("version", 1))
            status = str(item.get("status") or item.get("state") or "active")
            max_rows = item.get("max_virtual_rows")
            prealloc = item.get("prealloc_bytes")
            dataset_fmt = item.get("dataset_format")
            rate_gb = item.get("rate_per_gb_usd")
            details = str(
                item.get("region")
                or (f"{max_rows} rows" if max_rows is not None else "")
                or (f"{prealloc} bytes" if prealloc is not None else "")
                or (
                    f"{dataset_fmt} ({item.get('total_shards', 0)} shards)"
                    if dataset_fmt
                    else ""
                )
                or (f"${rate_gb}/GB" if rate_gb is not None else "")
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

        if feature_code == "R13-F56":
            source_provider = primary_val.lower()
            if source_provider not in VALID_CLOUD_PROVIDERS:
                msg = (
                    f"Invalid source_provider {source_provider!r}; "
                    "expected one of s3, r2, gcs"
                )
                raise ValueError(msg)
            dest_provider = (tertiary_val or "r2").lower()
            if dest_provider not in VALID_CLOUD_PROVIDERS:
                msg = (
                    f"Invalid dest_provider {dest_provider!r}; "
                    "expected one of s3, r2, gcs"
                )
                raise ValueError(msg)
            return {
                "source_provider": source_provider,
                "source_url": secondary_val
                or "https://src-bucket.s3.amazonaws.com/video.mp4",
                "dest_provider": dest_provider,
                "dest_url": quaternary_val
                or "https://dest-bucket.r2.cloudflarestorage.com/video.mp4",
                "region": quinary_val or "us-east-1",
            }
        if feature_code == "R13-F57":
            return {
                "workspace_name": primary_val,
                "max_virtual_rows": int(secondary_val or "10000"),
                "frame_budget_ms": float(tertiary_val or "16.6"),
            }
        if feature_code == "R13-F58":
            return {
                "target_filename": primary_val,
                "prealloc_bytes": int(secondary_val or "104857600"),
                "sector_size_bytes": int(tertiary_val or "4096"),
            }
        if feature_code == "R13-F59":
            dataset_format = (secondary_val or "parquet").lower()
            if dataset_format not in VALID_DATASET_FORMATS:
                msg = (
                    f"Invalid dataset_format {dataset_format!r}; "
                    "expected one of parquet, webdataset_tar"
                )
                raise ValueError(msg)
            return {
                "dataset_name": primary_val,
                "dataset_format": dataset_format,
                "license_spdx": tertiary_val or "Apache-2.0",
                "total_shards": int(quaternary_val or "16"),
            }
        return {
            "project_key": primary_val,
            "rate_per_gb_usd": float(secondary_val or "0.09"),
            "max_label_cardinality": int(tertiary_val or "500"),
            "anomaly_threshold_gb": float(quaternary_val or "250.0"),
        }

    def _build_patch_payload(
        self, feature_code: str, expected_version: int
    ) -> dict[str, Any]:
        patch_primary = self.patch_primary_input.text().strip()
        patch_secondary = self.patch_secondary_input.text().strip()
        patch_tertiary = self.patch_tertiary_input.text().strip()
        patch_quaternary = self.patch_quaternary_input.text().strip()

        if feature_code == "R13-F56":
            return {
                "payload_text": patch_primary or "c2c-relay-chunk-payload",
                "expected_version": expected_version,
            }
        if feature_code == "R13-F57":
            protocol = (patch_secondary or "http3").lower()
            if protocol not in VALID_PROTOCOLS:
                msg = (
                    f"Invalid protocol {protocol!r}; "
                    "expected one of http3, s3, bt, tus, hf"
                )
                raise ValueError(msg)
            return {
                "title": patch_primary or "4k-master-transfer.mkv",
                "protocol": protocol,
                "bytes_total": int(patch_tertiary or "10485760"),
                "bytes_done": int(patch_quaternary or "5242880"),
                "expected_version": expected_version,
            }
        if feature_code == "R13-F58":
            return {
                "offset_bytes": int(patch_primary or "0"),
                "payload_text": patch_secondary or "nvme-sector-payload",
                "expected_version": expected_version,
            }
        if feature_code == "R13-F59":
            return {
                "shard_index": int(patch_primary or "0"),
                "payload_text": patch_secondary or "dataset-shard-payload",
                "expected_version": expected_version,
            }
        return {
            "region_rollup": patch_primary or "us-east-1",
            "bytes_egress": int(patch_secondary or "1073741824"),
            "latency_ms": float(patch_tertiary or "24.5"),
            "expected_version": expected_version,
        }

    def refresh_current_feature(self) -> None:
        """Refresh records for the currently selected Batch 4 module."""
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
        """Create a new record for the active Batch 4 module using exact API fields."""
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
    "BATCH4_FEATURES",
    "FEATURE_BY_CODE",
    "VALID_CLOUD_PROVIDERS",
    "VALID_DATASET_FORMATS",
    "VALID_PROTOCOLS",
    "VALID_UI_STATES",
    "Batch4FeatureSpec",
    "Batch4ServiceClient",
    "HttpBatch4ServiceClient",
    "ProdBatch4ControlPanel",
]
