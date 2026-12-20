"""Layer 4 PySide6 Desktop Control Panel for Production Batch 10 (R13-F06-R13-F10).

Exposes all five Production Batch 10 modules in dedicated tabs with authenticated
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8090"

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
    """Raised when the Batch 10 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        if not isinstance(status, int):
            raise TypeError(f"status must be int, got {type(status).__name__}")
        if not isinstance(message, str):
            raise TypeError(f"message must be str, got {type(message).__name__}")
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch10FeatureSpec:
    """Metadata describing a Production Batch 10 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH10_FEATURES: Final[tuple[Batch10FeatureSpec, ...]] = (
    Batch10FeatureSpec(
        code="R13-F06",
        slug="bandwidth-shaping-proxy-mesh-r28",
        title="Bandwidth Shaping & Proxy Mesh",
        endpoint=(
            "/api/v2/supervideodownloader/bandwidth-shaping-proxy-mesh-r28/policies"
        ),
    ),
    Batch10FeatureSpec(
        code="R13-F07",
        slug="automated-post-download-media-hooks",
        title="Automated Post-Download Media Hooks",
        endpoint=(
            "/api/v2/supervideodownloader/automated-post-download-media-hooks/hooks"
        ),
    ),
    Batch10FeatureSpec(
        code="R13-F08",
        slug="malware-hash-quarantine-scanner",
        title="Malware Hash & Quarantine Scanner",
        endpoint=(
            "/api/v2/supervideodownloader/malware-hash-quarantine-scanner/scanners"
        ),
    ),
    Batch10FeatureSpec(
        code="R13-F09",
        slug="r22-authzed-rebac-tenant-isolation",
        title="R22 Authzed ReBAC & Tenant Isolation",
        endpoint=(
            "/api/v2/supervideodownloader/r22-authzed-rebac-tenant-isolation/policies"
        ),
    ),
    Batch10FeatureSpec(
        code="R13-F10",
        slug="r38-unified-ai-router-dlp-guardrails",
        title="R38 Unified AI Router & DLP Guardrails",
        endpoint=(
            "/api/v2/supervideodownloader/r38-unified-ai-router-dlp-guardrails/routers"
        ),
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch10FeatureSpec]] = {
    spec.code: spec for spec in BATCH10_FEATURES
}


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of record dicts from common API collection envelopes."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in (
            "items",
            "records",
            "policies",
            "hooks",
            "scanners",
            "routers",
            "data",
        ):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


def _parse_int(raw: str, default: int) -> int:
    text = raw.strip()
    return int(text) if text else default


class ProdBatch10ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 10 (R13-F06-R13-F10)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch10ControlPanel")
        self._ui_state: str = "empty"

        root = QVBoxLayout(self)

        auth_form = QFormLayout()
        self.base_url_input = QLineEdit(base_url)
        self.base_url_input.setObjectName("batch10BaseUrlInput")
        self.api_key_input = QLineEdit()
        self.api_key_input.setObjectName("batch10ApiKeyInput")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("Optional X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setObjectName("batch10BearerTokenInput")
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
        self.state_badge.setObjectName("batch10StateBadge")
        self.status_label = QLabel("Ready. Select a tab and click Refresh.")
        self.status_label.setObjectName("batch10StatusLabel")
        status_row.addWidget(self.state_badge)
        status_row.addWidget(self.status_label, stretch=1)
        root.addLayout(status_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("batch10Tabs")
        self._tables: dict[str, QTableWidget] = {}
        self._id_inputs: dict[str, QLineEdit] = {}
        self._version_inputs: dict[str, QLineEdit] = {}

        for spec in BATCH10_FEATURES:
            tab = self._build_feature_tab(spec)
            self.tabs.addTab(tab, f"{spec.code} {spec.title}")

        root.addWidget(self.tabs, stretch=1)

        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("batch10OutputView")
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

    def _require_record_id(self, spec: Batch10FeatureSpec, action: str) -> str | None:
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

    def _refresh_feature(self, spec: Batch10FeatureSpec) -> None:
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

    def _delete_feature(self, spec: Batch10FeatureSpec) -> None:
        rid = self._require_record_id(spec, "delete")
        if rid is None:
            return
        version = self._version_inputs[spec.code].text().strip()
        query = f"?expected_version={quote(version, safe='')}" if version else ""
        path = f"{spec.endpoint}/{rid}{query}"
        ok, _ = self._run_call(f"{spec.code} delete", "DELETE", path)
        if ok:
            self._refresh_feature(spec)

    def _build_feature_tab(self, spec: Batch10FeatureSpec) -> QWidget:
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

        if spec.code == "R13-F06":
            name_in = QLineEdit()
            rate_limit_in = QLineEdit("100")
            proxy_pool_in = QLineEdit("default-mesh")
            egress_mode_in = QLineEdit("balanced")
            form.addRow("name:", name_in)
            form.addRow("max_mbps:", rate_limit_in)
            form.addRow("proxy_pool:", proxy_pool_in)
            form.addRow("egress_mode:", egress_mode_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f06() -> None:
                try:
                    max_mbps = _parse_int(rate_limit_in.text(), 100)
                except ValueError as exc:
                    self._set_state("error", f"R13-F06 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "max_mbps": max_mbps,
                    "proxy_pool": proxy_pool_in.text().strip(),
                    "egress_mode": egress_mode_in.text().strip(),
                }
                ok, _ = self._run_call("R13-F06 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _apply_f06() -> None:
                rid = self._require_record_id(spec, "apply")
                if rid is None:
                    return
                self._run_call(
                    "R13-F06 apply", "POST", f"{spec.endpoint}/{rid}/apply", {}
                )

            def _rotate_f06() -> None:
                rid = self._require_record_id(spec, "rotate")
                if rid is None:
                    return
                self._run_call(
                    "R13-F06 rotate", "POST", f"{spec.endpoint}/{rid}/rotate", {}
                )

            create_btn.clicked.connect(_create_f06)
            apply_btn = QPushButton("Apply Policy")
            apply_btn.clicked.connect(_apply_f06)
            rotate_btn = QPushButton("Rotate Mesh")
            rotate_btn.clicked.connect(_rotate_f06)
            btn_row.addWidget(apply_btn)
            btn_row.addWidget(rotate_btn)

        elif spec.code == "R13-F07":
            name_in = QLineEdit()
            event_in = QLineEdit("download.completed")
            action_in = QLineEdit("remux_mp4")
            timeout_in = QLineEdit("120")
            enabled_cb = QCheckBox("enabled")
            enabled_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("trigger_event:", event_in)
            form.addRow("hook_action:", action_in)
            form.addRow("timeout_seconds:", timeout_in)
            form.addRow("Enabled:", enabled_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f07() -> None:
                try:
                    timeout_seconds = _parse_int(timeout_in.text(), 120)
                except ValueError as exc:
                    self._set_state("error", f"R13-F07 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "trigger_event": event_in.text().strip(),
                    "hook_action": action_in.text().strip(),
                    "timeout_seconds": timeout_seconds,
                    "enabled": enabled_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F07 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _trigger_f07() -> None:
                rid = self._require_record_id(spec, "trigger")
                if rid is None:
                    return
                self._run_call(
                    "R13-F07 trigger", "POST", f"{spec.endpoint}/{rid}/trigger", {}
                )

            def _history_f07() -> None:
                rid = self._require_record_id(spec, "history")
                if rid is None:
                    return
                self._run_call(
                    "R13-F07 history", "GET", f"{spec.endpoint}/{rid}/history"
                )

            create_btn.clicked.connect(_create_f07)
            trigger_btn = QPushButton("Trigger Hook")
            trigger_btn.clicked.connect(_trigger_f07)
            history_btn = QPushButton("View History")
            history_btn.clicked.connect(_history_f07)
            btn_row.addWidget(trigger_btn)
            btn_row.addWidget(history_btn)

        elif spec.code == "R13-F08":
            name_in = QLineEdit()
            engine_in = QLineEdit("sha256-clamav")
            quarantine_dir_in = QLineEdit("/var/lib/supervideodownloader/quarantine")
            block_cb = QCheckBox("auto_quarantine")
            block_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("hash_engine:", engine_in)
            form.addRow("quarantine_dir:", quarantine_dir_in)
            form.addRow("Auto-Quarantine:", block_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f08() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "hash_engine": engine_in.text().strip(),
                    "quarantine_dir": quarantine_dir_in.text().strip(),
                    "auto_quarantine": block_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F08 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _scan_f08() -> None:
                rid = self._require_record_id(spec, "scan")
                if rid is None:
                    return
                self._run_call(
                    "R13-F08 scan", "POST", f"{spec.endpoint}/{rid}/scan", {}
                )

            def _quarantine_f08() -> None:
                rid = self._require_record_id(spec, "quarantine")
                if rid is None:
                    return
                self._run_call(
                    "R13-F08 quarantine",
                    "GET",
                    f"{spec.endpoint}/{rid}/quarantine",
                )

            create_btn.clicked.connect(_create_f08)
            scan_btn = QPushButton("Run Scan")
            scan_btn.clicked.connect(_scan_f08)
            quarantine_btn = QPushButton("List Quarantine")
            quarantine_btn.clicked.connect(_quarantine_f08)
            btn_row.addWidget(scan_btn)
            btn_row.addWidget(quarantine_btn)

        elif spec.code == "R13-F09":
            name_in = QLineEdit()
            relation_in = QLineEdit("viewer")
            resource_in = QLineEdit("download_job")
            strict_cb = QCheckBox("strict_tenant_isolation")
            strict_cb.setChecked(True)
            form.addRow("name:", name_in)
            form.addRow("relation:", relation_in)
            form.addRow("resource_type:", resource_in)
            form.addRow("Tenant Isolation:", strict_cb)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f09() -> None:
                body = {
                    "name": name_in.text().strip(),
                    "relation": relation_in.text().strip(),
                    "resource_type": resource_in.text().strip(),
                    "strict_tenant_isolation": strict_cb.isChecked(),
                }
                ok, _ = self._run_call("R13-F09 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _check_f09() -> None:
                rid = self._require_record_id(spec, "check")
                if rid is None:
                    return
                self._run_call(
                    "R13-F09 check", "POST", f"{spec.endpoint}/{rid}/check", {}
                )

            def _audit_f09() -> None:
                rid = self._require_record_id(spec, "audit")
                if rid is None:
                    return
                self._run_call("R13-F09 audit", "GET", f"{spec.endpoint}/{rid}/audit")

            create_btn.clicked.connect(_create_f09)
            check_btn = QPushButton("Evaluate Check")
            check_btn.clicked.connect(_check_f09)
            audit_btn = QPushButton("Audit Log")
            audit_btn.clicked.connect(_audit_f09)
            btn_row.addWidget(check_btn)
            btn_row.addWidget(audit_btn)

        else:
            name_in = QLineEdit()
            provider_in = QLineEdit("auto")
            dlp_mode_in = QLineEdit("redact")
            max_tokens_in = QLineEdit("4096")
            form.addRow("name:", name_in)
            form.addRow("default_provider:", provider_in)
            form.addRow("dlp_mode:", dlp_mode_in)
            form.addRow("max_tokens:", max_tokens_in)
            form.addRow("Record ID:", id_input)
            form.addRow("expected_version:", version_input)

            def _create_f10() -> None:
                try:
                    max_tokens = _parse_int(max_tokens_in.text(), 4096)
                except ValueError as exc:
                    self._set_state("error", f"R13-F10 invalid input ({exc})")
                    return
                body = {
                    "name": name_in.text().strip(),
                    "default_provider": provider_in.text().strip(),
                    "dlp_mode": dlp_mode_in.text().strip(),
                    "max_tokens": max_tokens,
                }
                ok, _ = self._run_call("R13-F10 create", "POST", spec.endpoint, body)
                if ok:
                    self._refresh_feature(spec)

            def _route_f10() -> None:
                rid = self._require_record_id(spec, "route")
                if rid is None:
                    return
                self._run_call(
                    "R13-F10 route", "POST", f"{spec.endpoint}/{rid}/route", {}
                )

            def _health_f10() -> None:
                rid = self._require_record_id(spec, "health")
                if rid is None:
                    return
                self._run_call("R13-F10 health", "GET", f"{spec.endpoint}/{rid}/health")

            create_btn.clicked.connect(_create_f10)
            route_btn = QPushButton("Test Route")
            route_btn.clicked.connect(_route_f10)
            health_btn = QPushButton("Check Health")
            health_btn.clicked.connect(_health_f10)
            btn_row.addWidget(route_btn)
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
    "BATCH10_FEATURES",
    "DEFAULT_BASE_URL",
    "FEATURE_BY_CODE",
    "VALID_UI_STATES",
    "Batch10FeatureSpec",
    "HttpStatusError",
    "ProdBatch10ControlPanel",
]
