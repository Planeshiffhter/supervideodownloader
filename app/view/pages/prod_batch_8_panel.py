"""Layer 4 PySide6 Desktop Control Panel for Production Batch 8 (R13-F76-R13-F80).

Exposes all five Production Batch 8 modules in dedicated tabs with authenticated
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8088"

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
    """Raised when the Batch 8 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        if not isinstance(status, int):
            raise TypeError(f"status must be int, got {type(status).__name__}")
        if not isinstance(message, str):
            raise TypeError(f"message must be str, got {type(message).__name__}")
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch8FeatureSpec:
    """Metadata describing a Production Batch 8 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH8_FEATURES: Final[tuple[Batch8FeatureSpec, ...]] = (
    Batch8FeatureSpec(
        code="R13-F76",
        slug="render-farm-prestager",
        title="Render-Farm Pre-Stager",
        endpoint="/api/v2/supervideodownloader/render-farm-prestager/jobs",
    ),
    Batch8FeatureSpec(
        code="R13-F77",
        slug="satellite-edge",
        title="Satellite/Edge Mode",
        endpoint="/api/v2/supervideodownloader/satellite-edge/links",
    ),
    Batch8FeatureSpec(
        code="R13-F78",
        slug="multicloud-migration",
        title="Multi-Cloud Migration",
        endpoint="/api/v2/supervideodownloader/multicloud-migration/migrations",
    ),
    Batch8FeatureSpec(
        code="R13-F79",
        slug="open-weight-router",
        title="Open-Weight AI Router",
        endpoint="/api/v2/supervideodownloader/open-weight-router/models",
    ),
    Batch8FeatureSpec(
        code="R13-F80",
        slug="nl-ai-execution",
        title="NL AI Execution Engine",
        endpoint="/api/v2/supervideodownloader/nl-ai-execution/plans",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch8FeatureSpec]] = {
    spec.code: spec for spec in BATCH8_FEATURES
}


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of record dicts from common API collection envelopes."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in (
            "items",
            "records",
            "jobs",
            "links",
            "migrations",
            "models",
            "plans",
            "data",
        ):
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


class ProdBatch8ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 8 (R13-F76-R13-F80)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch8ControlPanel")
        self._ui_state: str = "empty"

        root = QVBoxLayout(self)

        auth_form = QFormLayout()
        self.base_url_input = QLineEdit(base_url)
        self.base_url_input.setObjectName("batch8BaseUrlInput")
        self.api_key_input = QLineEdit()
        self.api_key_input.setObjectName("batch8ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("Optional X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setObjectName("batch8BearerTokenInput")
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
        self.state_badge.setObjectName("batch8StateBadge")
        self.status_label = QLabel("Ready. Select a tab and click Refresh.")
        self.status_label.setObjectName("batch8StatusLabel")
        status_row.addWidget(self.state_badge)
        status_row.addWidget(self.status_label, stretch=1)
        root.addLayout(status_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("batch8Tabs")
        self._tables: dict[str, QTableWidget] = {}
        self._id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}

        for spec in BATCH8_FEATURES:
            tab = self._build_feature_tab(spec)
            self.tabs.addTab(tab, f"{spec.code} {spec.title}")

        root.addWidget(self.tabs, stretch=1)

        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("batch8OutputView")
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

    def _require_record_id(self, spec: Batch8FeatureSpec, action: str) -> str | None:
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

    def _refresh_feature(self, spec: Batch8FeatureSpec) -> None:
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

    def _delete_feature(self, spec: Batch8FeatureSpec) -> None:
        rid = self._require_record_id(spec, "delete")
        if rid is None:
            return
        version = self._version_inputs[spec.code].text().strip()
        query = f"?expected_version={quote(version, safe='')}" if version else ""
        path = f"{spec.endpoint}/{rid}{query}"
        ok, _ = self._run_call(f"{spec.code} delete", "DELETE", path)
        if ok:
            self._refresh_feature(spec)

    def _build_feature_tab(self, spec: Batch8FeatureSpec) -> QWidget:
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

        if spec.code == "R13-F76":
            name_in = QLineEdit()
            farm_in = QLineEdit("deadline-pool-a")
            mount_in = QLineEdit("/mnt/render/assets")
            manifest_in = QLineEdit()
            manifest_in.setPlaceholderText("s3://bucket/assets/scene-manifest.json")
            priority_in = QLineEdit("50")
            form.addRow("name:", name_in)
            form.addRow("farm_pool:", farm_in)
            form.addRow("target_mount:", mount_in)
            form.addRow("manifest_uri:", manifest_in)
            form.addRow("priority:", priority_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f76() -> None:
                try:
                    priority = _parse_int(priority_in.text(), 50)
                except ValueError as exc:
                    self._set_state("error", f"R13-F76 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "farm_pool": farm_in.text().strip(),
                    "target_mount": mount_in.text().strip(),
                    "manifest_uri": manifest_in.text().strip(),
                    "priority": priority,
                }
                ok, _ = self._run_call("R13-F76 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _stage_f76() -> None:
                rid = self._require_record_id(spec, "stage")
                if rid is None:
                    return
                self._run_call(
                    "R13-F76 stage", "POST", f"{spec.endpoint}/{rid}/stage", {}
                )

            def _verify_f76() -> None:
                rid = self._require_record_id(spec, "verify")
                if rid is None:
                    return
                self._run_call(
                    "R13-F76 verify", "POST", f"{spec.endpoint}/{rid}/verify", {}
                )

            create_btn.clicked.connect(_create_f76)
            stage_btn = QPushButton("Pre-Stage")
            stage_btn.clicked.connect(_stage_f76)
            verify_btn = QPushButton("Verify Cache")
            verify_btn.clicked.connect(_verify_f76)
            btn_row.addWidget(stage_btn)
            btn_row.addWidget(verify_btn)

        elif spec.code == "R13-F77":
            name_in = QLineEdit()
            region_in = QLineEdit("leo-edge-1")
            rtt_in = QLineEdit("650")
            bw_in = QLineEdit("2.5")
            bundle_cb = QCheckBox("enable_delta_bundling")
            bundle_cb.setChecked(True)
            chunk_in = QLineEdit("262144")
            form.addRow("name:", name_in)
            form.addRow("edge_region:", region_in)
            form.addRow("rtt_ms:", rtt_in)
            form.addRow("bandwidth_mbps:", bw_in)
            form.addRow("chunk_size_bytes:", chunk_in)
            form.addRow("Delta Bundling:", bundle_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f77() -> None:
                try:
                    rtt_ms = _parse_int(rtt_in.text(), 650)
                    bw_mbps = _parse_float(bw_in.text(), 2.5)
                    chunk_bytes = _parse_int(chunk_in.text(), 262144)
                except ValueError as exc:
                    self._set_state("error", f"R13-F77 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "edge_region": region_in.text().strip(),
                    "rtt_ms": rtt_ms,
                    "bandwidth_mbps": bw_mbps,
                    "chunk_size_bytes": chunk_bytes,
                    "enable_delta_bundling": bundle_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F77 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _probe_f77() -> None:
                rid = self._require_record_id(spec, "probe")
                if rid is None:
                    return
                self._run_call(
                    "R13-F77 probe", "POST", f"{spec.endpoint}/{rid}/probe", {}
                )

            def _sync_f77() -> None:
                rid = self._require_record_id(spec, "sync")
                if rid is None:
                    return
                self._run_call(
                    "R13-F77 sync", "POST", f"{spec.endpoint}/{rid}/sync", {}
                )

            create_btn.clicked.connect(_create_f77)
            probe_btn = QPushButton("Probe Link")
            probe_btn.clicked.connect(_probe_f77)
            sync_btn = QPushButton("Sync Queue")
            sync_btn.clicked.connect(_sync_f77)
            btn_row.addWidget(probe_btn)
            btn_row.addWidget(sync_btn)

        elif spec.code == "R13-F78":
            name_in = QLineEdit()
            src_in = QLineEdit("aws-s3")
            dst_in = QLineEdit("gcp-gcs")
            bucket_in = QLineEdit()
            bucket_in.setPlaceholderText("source-bucket/prefix")
            dry_run_cb = QCheckBox("dry_run")
            dry_run_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("source_provider:", src_in)
            form.addRow("target_provider:", dst_in)
            form.addRow("source_prefix:", bucket_in)
            form.addRow("Dry Run:", dry_run_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f78() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "source_provider": src_in.text().strip(),
                    "target_provider": dst_in.text().strip(),
                    "source_prefix": bucket_in.text().strip(),
                    "dry_run": dry_run_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F78 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _execute_f78() -> None:
                rid = self._require_record_id(spec, "execute")
                if rid is None:
                    return
                self._run_call(
                    "R13-F78 execute",
                    "POST",
                    f"{spec.endpoint}/{rid}/execute",
                    {"dry_run": dry_run_cb.isChecked()},
                )

            def _cutover_f78() -> None:
                rid = self._require_record_id(spec, "cutover")
                if rid is None:
                    return
                self._run_call(
                    "R13-F78 cutover", "POST", f"{spec.endpoint}/{rid}/cutover", {}
                )

            create_btn.clicked.connect(_create_f78)
            exec_btn = QPushButton("Run Migration")
            exec_btn.clicked.connect(_execute_f78)
            cutover_btn = QPushButton("Cutover")
            cutover_btn.clicked.connect(_cutover_f78)
            btn_row.addWidget(exec_btn)
            btn_row.addWidget(cutover_btn)

        elif spec.code == "R13-F79":
            name_in = QLineEdit()
            family_in = QLineEdit("qwen2.5")
            cost_in = QLineEdit("0.0004")
            latency_in = QLineEdit("180")
            task_in = QLineEdit("metadata-tagging")
            form.addRow("name:", name_in)
            form.addRow("model_family:", family_in)
            form.addRow("cost_per_1k_tokens_usd:", cost_in)
            form.addRow("p95_latency_ms:", latency_in)
            form.addRow("routing_task:", task_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f79() -> None:
                try:
                    cost_usd = _parse_float(cost_in.text(), 0.0004)
                    latency_ms = _parse_int(latency_in.text(), 180)
                except ValueError as exc:
                    self._set_state("error", f"R13-F79 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "model_family": family_in.text().strip(),
                    "cost_per_1k_tokens_usd": cost_usd,
                    "p95_latency_ms": latency_ms,
                }
                ok, _ = self._run_call("R13-F79 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _route_f79() -> None:
                rid = self._require_record_id(spec, "route")
                if rid is None:
                    return
                try:
                    max_latency = _parse_int(latency_in.text(), 180)
                except ValueError as exc:
                    self._set_state("error", f"R13-F79 invalid input ({exc})")
                    return
                self._run_call(
                    "R13-F79 route",
                    "POST",
                    f"{spec.endpoint}/{rid}/route",
                    {
                        "task": task_in.text().strip(),
                        "max_latency_ms": max_latency,
                    },
                )

            def _eval_f79() -> None:
                rid = self._require_record_id(spec, "unit-economics")
                if rid is None:
                    return
                self._run_call(
                    "R13-F79 unit-economics",
                    "GET",
                    f"{spec.endpoint}/{rid}/unit-economics",
                )

            create_btn.clicked.connect(_create_f79)
            route_btn = QPushButton("Simulate Route")
            route_btn.clicked.connect(_route_f79)
            econ_btn = QPushButton("Unit Economics")
            econ_btn.clicked.connect(_eval_f79)
            btn_row.addWidget(route_btn)
            btn_row.addWidget(econ_btn)

        else:
            name_in = QLineEdit()
            prompt_in = QLineEdit()
            prompt_in.setPlaceholderText("Natural-language execution goal")
            budget_in = QLineEdit("5.0")
            confirm_cb = QCheckBox("require_human_approval")
            confirm_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("goal_prompt:", prompt_in)
            form.addRow("max_budget_usd:", budget_in)
            form.addRow("Approval Gate:", confirm_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f80() -> None:
                try:
                    max_budget = _parse_float(budget_in.text(), 5.0)
                except ValueError as exc:
                    self._set_state("error", f"R13-F80 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "goal_prompt": prompt_in.text().strip(),
                    "max_budget_usd": max_budget,
                    "require_human_approval": confirm_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F80 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _approve_f80() -> None:
                rid = self._require_record_id(spec, "approve")
                if rid is None:
                    return
                self._run_call(
                    "R13-F80 approve", "POST", f"{spec.endpoint}/{rid}/approve", {}
                )

            def _execute_f80() -> None:
                rid = self._require_record_id(spec, "execute")
                if rid is None:
                    return
                self._run_call(
                    "R13-F80 execute", "POST", f"{spec.endpoint}/{rid}/execute", {}
                )

            create_btn.clicked.connect(_create_f80)
            approve_btn = QPushButton("Approve Plan")
            approve_btn.clicked.connect(_approve_f80)
            exec_btn = QPushButton("Execute Plan")
            exec_btn.clicked.connect(_execute_f80)
            btn_row.addWidget(approve_btn)
            btn_row.addWidget(exec_btn)

        layout.addLayout(form)
        layout.addLayout(btn_row)

        table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Details"])
        table.horizontalHeader().setStretchLastSection(True)
        self._tables[spec.code] = table
        layout.addWidget(table, stretch=1)
        return widget


__all__ = [
    "BATCH8_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch8FeatureSpec",
    "HttpStatusError",
    "ProdBatch8ControlPanel",
]
