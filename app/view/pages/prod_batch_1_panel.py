"""Layer 4 PySide6 Desktop Control Panel for Production Batch 1 (R13-F41–R13-F45).

Exposes all five Production Batch 1 modules with status badges, feature selector,
action form inputs, and refresh/create/action/delete callbacks designed to operate
cleanly under ``QT_QPA_PLATFORM=offscreen`` as well as desktop displays.
"""

from __future__ import annotations

import http.client
import json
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
class Batch1FeatureSpec:
    """Metadata describing a Production Batch 1 module."""

    code: str
    title: str
    endpoint: str
    primary_label: str
    primary_key: str
    secondary_label: str
    secondary_key: str
    action_label: str


BATCH1_FEATURES: Final[tuple[Batch1FeatureSpec, ...]] = (
    Batch1FeatureSpec(
        code="R13-F41",
        title="QUIC Transfer",
        endpoint="/api/v2/supervideodownloader/quic-transfer",
        primary_label="Source URL",
        primary_key="source_url",
        secondary_label="Destination Path",
        secondary_key="destination_path",
        action_label="Update Transfer",
    ),
    Batch1FeatureSpec(
        code="R13-F42",
        title="NVMe Prefetch",
        endpoint="/api/v2/supervideodownloader/nvme-prefetch",
        primary_label="Asset ID",
        primary_key="asset_id",
        secondary_label="Byte Length",
        secondary_key="length_bytes",
        action_label="Reprioritize Range",
    ),
    Batch1FeatureSpec(
        code="R13-F43",
        title="S3 Multipart",
        endpoint="/api/v2/supervideodownloader/s3-multipart",
        primary_label="Bucket",
        primary_key="bucket",
        secondary_label="Object Key",
        secondary_key="object_key",
        action_label="Complete Part",
    ),
    Batch1FeatureSpec(
        code="R13-F44",
        title="HF Sharder",
        endpoint="/api/v2/supervideodownloader/hf-sharder",
        primary_label="Repository ID",
        primary_key="repo_id",
        secondary_label="Mirror URL",
        secondary_key="mirror_url",
        action_label="Failover Mirror",
    ),
    Batch1FeatureSpec(
        code="R13-F45",
        title="BLAKE3 Dedup",
        endpoint="/api/v2/supervideodownloader/blake3-dedup",
        primary_label="Chunk Key",
        primary_key="chunk_key",
        secondary_label="BLAKE3 Digest",
        secondary_key="blake3_hash",
        action_label="View Savings",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch1FeatureSpec]] = {
    spec.code: spec for spec in BATCH1_FEATURES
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


class Batch1ServiceClient(Protocol):
    """Protocol for binding the desktop panel to a local service or HTTP client."""

    def list_items(self, feature_code: str) -> list[dict[str, Any]]:
        """Return current records for the specified Batch 1 feature."""

    def create_item(self, feature_code: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record for the specified Batch 1 feature."""

    def run_action(
        self, feature_code: str, record_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Invoke a feature-specific update or workflow action."""

    def delete_item(self, feature_code: str, record_id: str) -> bool:
        """Delete a record by identifier."""


class HttpBatch1Client:
    """Minimal stdlib HTTP/HTTPS client for Batch 1 REST endpoints.

    Uses ``Authorization: Bearer <token>`` when configured and never emits
    spoofable identity headers.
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
    ) -> Any:
        headers: dict[str, str] = {"Accept": "application/json"}
        body: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"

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
        if feature_code == "R13-F45":
            data = self._request("GET", f"{spec.endpoint}/savings")
            return data if isinstance(data, dict) else {"result": data}
        encoded_id = quote(record_id, safe="")
        if feature_code == "R13-F43":
            path = f"{spec.endpoint}/{encoded_id}/parts"
            data = self._request("POST", path, payload)
        elif feature_code == "R13-F44":
            path = f"{spec.endpoint}/{encoded_id}/failover"
            data = self._request("POST", path, payload)
        else:
            path = f"{spec.endpoint}/{encoded_id}"
            data = self._request("PATCH", path, payload)
        return data if isinstance(data, dict) else {"result": data}

    def delete_item(self, feature_code: str, record_id: str) -> bool:
        spec = FEATURE_BY_CODE[feature_code]
        encoded_id = quote(record_id, safe="")
        self._request("DELETE", f"{spec.endpoint}/{encoded_id}")
        return True


class ProdBatch1ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 1 (R13-F41–R13-F45)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        api_base_url: str = "http://127.0.0.1:8000",
        auth_token: str | None = None,
        service_client: Batch1ServiceClient | None = None,
        on_refresh: Callable[[str], list[dict[str, Any]]] | None = None,
        on_create: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        on_action: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        on_delete: Callable[[str, str], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("prodBatch1ControlPanel")
        self.setWindowTitle("Production Batch 1 Control Panel (R13-F41–R13-F45)")

        self._client: Batch1ServiceClient = service_client or HttpBatch1Client(
            base_url=api_base_url,
            auth_token=auth_token,
        )
        self._on_refresh = on_refresh
        self._on_create = on_create
        self._on_action = on_action
        self._on_delete = on_delete

        self._records: dict[str, list[dict[str, Any]]] = {
            spec.code: [] for spec in BATCH1_FEATURES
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
            "Production Batch 1 Control Panel (R13-F41–R13-F45)", self
        )
        self.title_label.setObjectName("batch1TitleLabel")
        self.state_badge = QLabel("EMPTY", self)
        self.state_badge.setObjectName("batch1StateBadge")
        header_row.addWidget(self.title_label)
        header_row.addWidget(self.state_badge)
        root_layout.addLayout(header_row)

        # Per-feature status badges
        badges_row = QHBoxLayout()
        for spec in BATCH1_FEATURES:
            badge = QLabel(f"{spec.code}: READY", self)
            badge.setObjectName(f"statusBadge_{spec.code}")
            self.status_badges[spec.code] = badge
            badges_row.addWidget(badge)
        root_layout.addLayout(badges_row)

        # Feature selector
        selector_row = QHBoxLayout()
        self.feature_selector_label = QLabel("Active Module:", self)
        self.feature_selector = QComboBox(self)
        self.feature_selector.setObjectName("batch1FeatureSelector")
        for spec in BATCH1_FEATURES:
            self.feature_selector.addItem(f"{spec.code}: {spec.title}", spec.code)
        self.feature_selector.currentIndexChanged.connect(self._on_feature_changed)
        self.endpoint_label = QLabel("", self)
        self.endpoint_label.setObjectName("batch1EndpointLabel")
        selector_row.addWidget(self.feature_selector_label)
        selector_row.addWidget(self.feature_selector)
        selector_row.addWidget(self.endpoint_label)
        root_layout.addLayout(selector_row)

        # Action form inputs
        form_row = QHBoxLayout()
        self.primary_label = QLabel("Primary:", self)
        self.primary_input = QLineEdit(self)
        self.primary_input.setObjectName("batch1PrimaryInput")
        self.secondary_label = QLabel("Secondary:", self)
        self.secondary_input = QLineEdit(self)
        self.secondary_input.setObjectName("batch1SecondaryInput")
        self.record_id_label = QLabel("Record ID:", self)
        self.record_id_input = QLineEdit(self)
        self.record_id_input.setObjectName("batch1RecordIdInput")
        self.record_id_input.setPlaceholderText("Optional target record ID")

        form_row.addWidget(self.primary_label)
        form_row.addWidget(self.primary_input)
        form_row.addWidget(self.secondary_label)
        form_row.addWidget(self.secondary_input)
        form_row.addWidget(self.record_id_label)
        form_row.addWidget(self.record_id_input)
        root_layout.addLayout(form_row)

        # CRUD action buttons
        buttons_row = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh", self)
        self.refresh_button.setObjectName("batch1RefreshButton")
        self.refresh_button.clicked.connect(self.refresh_current_feature)

        self.create_button = QPushButton("Create", self)
        self.create_button.setObjectName("batch1CreateButton")
        self.create_button.clicked.connect(self.create_record)

        self.action_button = QPushButton("Run Action", self)
        self.action_button.setObjectName("batch1ActionButton")
        self.action_button.clicked.connect(self.run_feature_action)

        self.delete_button = QPushButton("Delete Selected", self)
        self.delete_button.setObjectName("batch1DeleteButton")
        self.delete_button.clicked.connect(self.delete_selected_record)

        buttons_row.addWidget(self.refresh_button)
        buttons_row.addWidget(self.create_button)
        buttons_row.addWidget(self.action_button)
        buttons_row.addWidget(self.delete_button)
        root_layout.addLayout(buttons_row)

        # Records table
        self.records_table = QTableWidget(0, 4, self)
        self.records_table.setObjectName("batch1RecordsTable")
        self.records_table.setHorizontalHeaderLabels(
            ["ID", "Target", "Status", "Details"]
        )
        root_layout.addWidget(self.records_table)

        # Status / feedback line
        self.feedback_label = QLabel(
            "Ready. Select a Batch 1 module to inspect or manage records.", self
        )
        self.feedback_label.setObjectName("batch1FeedbackLabel")
        root_layout.addWidget(self.feedback_label)

    def current_feature_code(self) -> str:
        """Return the currently selected Batch 1 feature code."""
        code = self.feature_selector.currentData()
        if isinstance(code, str) and code in FEATURE_BY_CODE:
            return code
        return BATCH1_FEATURES[0].code

    def select_feature(self, feature_code: str) -> None:
        """Programmatically select a Batch 1 feature tab/module."""
        if feature_code not in FEATURE_BY_CODE:
            msg = f"Unknown Batch 1 feature code: {feature_code!r}"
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
        """Update the status badge for a specific Batch 1 module."""
        badge = self.status_badges.get(feature_code)
        if badge is not None:
            badge.setText(f"{feature_code}: {status.upper()}")

    def records_for_current_feature(self) -> list[dict[str, Any]]:
        """Return cached records currently shown for the active feature."""
        return list(self._records[self.current_feature_code()])

    def _on_feature_changed(self, _index: int) -> None:
        code = self.current_feature_code()
        self._apply_feature_metadata(code)
        self._populate_table(self._records[code])

    def _apply_feature_metadata(self, feature_code: str) -> None:
        spec = FEATURE_BY_CODE[feature_code]
        self.endpoint_label.setText(spec.endpoint)
        self.primary_label.setText(f"{spec.primary_label}:")
        self.primary_input.setPlaceholderText(spec.primary_label)
        self.secondary_label.setText(f"{spec.secondary_label}:")
        self.secondary_input.setPlaceholderText(spec.secondary_label)
        self.action_button.setText(spec.action_label)

    def _populate_table(self, items: list[dict[str, Any]]) -> None:
        self.records_table.setRowCount(len(items))
        for row_idx, item in enumerate(items):
            record_id = str(
                item.get("id")
                or item.get("upload_id")
                or item.get("job_id")
                or item.get("chunk_id")
                or item.get("transfer_id")
                or ""
            )
            target = str(
                item.get("source_url")
                or item.get("asset_id")
                or item.get("object_key")
                or item.get("repo_id")
                or item.get("chunk_key")
                or ""
            )
            status = str(item.get("status") or item.get("state") or "active")
            details = str(
                item.get("destination_path")
                or item.get("mirror_url")
                or item.get("blake3_hash")
                or item.get("bucket")
                or ""
            )
            self.records_table.setItem(row_idx, 0, QTableWidgetItem(record_id))
            self.records_table.setItem(row_idx, 1, QTableWidgetItem(target))
            self.records_table.setItem(row_idx, 2, QTableWidgetItem(status))
            self.records_table.setItem(row_idx, 3, QTableWidgetItem(details))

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

    def refresh_current_feature(self) -> list[dict[str, Any]]:
        """Refresh records for the currently selected Batch 1 module."""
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
            return []

        self._records[code] = list(items)
        self._populate_table(items)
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
        return list(items)

    def create_record(self) -> dict[str, Any] | None:
        """Create a new record for the active Batch 1 module."""
        code = self.current_feature_code()
        spec = FEATURE_BY_CODE[code]
        primary_val = self.primary_input.text().strip()
        secondary_val = self.secondary_input.text().strip()
        if not primary_val:
            self.set_ui_state("error", f"{spec.primary_label} is required.")
            return None

        payload: dict[str, Any] = {spec.primary_key: primary_val}
        if secondary_val:
            if spec.secondary_key == "length_bytes":
                try:
                    payload[spec.secondary_key] = int(secondary_val)
                except ValueError:
                    self.set_ui_state("error", "Byte Length must be an integer.")
                    return None
            else:
                payload[spec.secondary_key] = secondary_val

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
        self._populate_table(self._records[code])
        self.primary_input.clear()
        self.secondary_input.clear()
        self.set_feature_status(code, "ONLINE")
        self.set_ui_state("success", f"{code} record created.")
        return created

    def run_feature_action(self) -> dict[str, Any] | None:
        """Run the feature-specific update, failover, completion, or savings action."""
        code = self.current_feature_code()
        record_id = self._selected_record_id()
        if code != "R13-F45" and not record_id:
            self.set_ui_state(
                "error", f"Select a record or enter a Record ID for {code}."
            )
            return None

        payload: dict[str, Any] = {}
        secondary_val = self.secondary_input.text().strip()
        if code == "R13-F43":
            payload = {"part_number": 1, "etag": secondary_val or "etag-part-1"}
        elif code == "R13-F44":
            payload = {
                "target_mirror": secondary_val or "https://hf-mirror.example.org"
            }
        elif secondary_val:
            payload = {"value": secondary_val}

        self.set_ui_state("loading", f"Running action for {code}…")
        try:
            result = (
                self._on_action(code, record_id, payload)
                if self._on_action is not None
                else self._client.run_action(code, record_id, payload)
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} action failed: {exc}")
            return None

        self.set_feature_status(code, "ONLINE")
        self.set_ui_state("success", f"{code} action completed.")
        return result

    def delete_selected_record(self) -> bool:
        """Delete the currently selected record for the active Batch 1 module."""
        code = self.current_feature_code()
        record_id = self._selected_record_id()
        if not record_id:
            self.set_ui_state(
                "error", f"Select a record or enter a Record ID to delete in {code}."
            )
            return False

        self.set_ui_state("loading", f"Deleting {record_id} from {code}…")
        try:
            deleted = (
                self._on_delete(code, record_id)
                if self._on_delete is not None
                else self._client.delete_item(code, record_id)
            )
        except _CLIENT_ERRORS as exc:
            self.set_feature_status(code, "ERROR")
            self.set_ui_state("error", f"{code} delete failed: {exc}")
            return False

        if deleted:
            self._records[code] = [
                item
                for item in self._records[code]
                if str(
                    item.get("id")
                    or item.get("upload_id")
                    or item.get("job_id")
                    or item.get("chunk_id")
                    or item.get("transfer_id")
                    or ""
                )
                != record_id
            ]
            self._populate_table(self._records[code])
            self.record_id_input.clear()
            next_state = "empty" if not self._records[code] else "success"
            self.set_ui_state(next_state, f"Deleted {record_id} from {code}.")
        return bool(deleted)


__all__ = [
    "BATCH1_FEATURES",
    "FEATURE_BY_CODE",
    "Batch1FeatureSpec",
    "Batch1ServiceClient",
    "HttpBatch1Client",
    "ProdBatch1ControlPanel",
]
