"""Layer 4 PySide6 Desktop Control Panel for Production Batch 6 (R13-F66–R13-F70).

Exposes all five Production Batch 6 modules in dedicated tabs with authenticated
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

DEFAULT_BASE_URL: Final[str] = "http://127.0.0.1:8086"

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
    """Raised when the Batch 6 HTTP API responds with a non-2xx status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.is_degraded = status in {429, 503}


@dataclass(frozen=True, slots=True)
class Batch6FeatureSpec:
    """Metadata describing a Production Batch 6 module and its API endpoint."""

    code: str
    slug: str
    title: str
    endpoint: str


BATCH6_FEATURES: Final[tuple[Batch6FeatureSpec, ...]] = (
    Batch6FeatureSpec(
        code="R13-F66",
        slug="multi-wan-bonding",
        title="Multi-WAN Bonding",
        endpoint="/api/v2/supervideodownloader/multi-wan-bonding",
    ),
    Batch6FeatureSpec(
        code="R13-F67",
        slug="delta-sync",
        title="Delta-Sync FastCDC",
        endpoint="/api/v2/supervideodownloader/delta-sync",
    ),
    Batch6FeatureSpec(
        code="R13-F68",
        slug="air-gapped-node",
        title="Air-Gapped Node",
        endpoint="/api/v2/supervideodownloader/air-gapped-node",
    ),
    Batch6FeatureSpec(
        code="R13-F69",
        slug="lan-peer-cache",
        title="LAN Peer Cache",
        endpoint="/api/v2/supervideodownloader/lan-peer-cache",
    ),
    Batch6FeatureSpec(
        code="R13-F70",
        slug="bit-rot-guard",
        title="Bit-Rot Guard",
        endpoint="/api/v2/supervideodownloader/bit-rot-guard",
    ),
)

FEATURE_BY_CODE: Final[dict[str, Batch6FeatureSpec]] = {
    spec.code: spec for spec in BATCH6_FEATURES
}


class HttpBatch6ServiceClient:
    """Minimal stdlib HTTP/HTTPS client for Batch 6 REST endpoints.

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
        if not isinstance(base_url, str):
            raise TypeError("base_url must be a str")
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid HTTP(S) base URL: {base_url!r}")
        if not isinstance(timeout_seconds, (int, float)):
            raise TypeError("timeout_seconds must be numeric")
        self._scheme = parsed.scheme
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._bearer_token = (bearer_token or "").strip()
        self._api_key = (api_key or "").strip()
        self._timeout = float(timeout_seconds)

    def _headers(self, *, mutating: bool) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if mutating:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = str(uuid.uuid4())
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        return headers

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        """Execute an authenticated HTTP request and return decoded JSON."""
        if not isinstance(method, str) or not isinstance(path, str):
            raise TypeError("method and path must be str")
        full_path = f"{self._base_path}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        mutating = method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
        conn_cls = (
            http.client.HTTPSConnection
            if self._scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(self._host, self._port, timeout=self._timeout)
        try:
            conn.request(
                method.upper(),
                full_path,
                body=body,
                headers=self._headers(mutating=mutating),
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
        finally:
            conn.close()

        if resp.status < 200 or resp.status >= 300:
            raise HttpStatusError(resp.status, raw or resp.reason)
        if not raw:
            return {}
        return json.loads(raw)

    def list_records(self, endpoint: str) -> list[dict[str, Any]]:
        """Fetch records for a Batch 6 feature endpoint."""
        data = self.request("GET", endpoint)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            return [item for item in data["items"] if isinstance(item, dict)]
        return []

    def create_record(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new record on a Batch 6 endpoint."""
        data = self.request("POST", endpoint, payload)
        return data if isinstance(data, dict) else {"result": data}

    def delete_record(
        self, endpoint: str, record_id: str, expected_version: int
    ) -> dict[str, Any]:
        """Delete a record with optimistic concurrency control."""
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            raise TypeError("expected_version must be an int")
        encoded_id = quote(record_id, safe="")
        path = f"{endpoint}/{encoded_id}?expected_version={expected_version}"
        data = self.request("DELETE", path)
        return data if isinstance(data, dict) else {"result": data}

    def post_action(
        self,
        endpoint: str,
        record_id: str,
        action: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Invoke a feature action sub-route via POST."""
        encoded_id = quote(record_id, safe="")
        clean_action = action.lstrip("/")
        data = self.request("POST", f"{endpoint}/{encoded_id}/{clean_action}", payload)
        return data if isinstance(data, dict) else {"result": data}


def _parse_int(text: str, field_name: str) -> int:
    try:
        return int(text.strip())
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an integer") from exc


def _parse_float(text: str, field_name: str) -> float:
    try:
        return float(text.strip())
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a number") from exc


class ProdBatch6ControlPanel(QWidget):
    """PySide6 desktop control panel for Production Batch 6 (R13-F66–R13-F70)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ProdBatch6ControlPanel")
        self.setWindowTitle("Production Batch 6 Control Panel (R13-F66–R13-F70)")

        self._tables: dict[str, QTableWidget] = {}
        self._build_ui()
        self._set_state("empty", "Ready. Configure auth and click Refresh.")

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)

        # Auth & connection header
        auth_layout = QFormLayout()
        self.base_url_input = QLineEdit(DEFAULT_BASE_URL)
        self.api_key_input = QLineEdit()
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("X-API-Key (in-memory only)")
        self.bearer_token_input = QLineEdit()
        self.bearer_token_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.bearer_token_input.setPlaceholderText("Bearer token (in-memory only)")
        auth_layout.addRow("Base URL:", self.base_url_input)
        auth_layout.addRow("API Key:", self.api_key_input)
        auth_layout.addRow("Bearer Token:", self.bearer_token_input)
        root.addLayout(auth_layout)

        # Status banner
        self.status_label = QLabel()
        self.status_label.setObjectName("Batch6StatusLabel")
        root.addWidget(self.status_label)

        # Feature tabs
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_f66_tab(), "R13-F66")
        self.tabs.addTab(self._build_f67_tab(), "R13-F67")
        self.tabs.addTab(self._build_f68_tab(), "R13-F68")
        self.tabs.addTab(self._build_f69_tab(), "R13-F69")
        self.tabs.addTab(self._build_f70_tab(), "R13-F70")
        root.addWidget(self.tabs)

        # Response output
        self.output_display = QPlainTextEdit()
        self.output_display.setReadOnly(True)
        self.output_display.setPlaceholderText("API response JSON will appear here...")
        root.addWidget(self.output_display)

    def _client(self) -> HttpBatch6ServiceClient:
        return HttpBatch6ServiceClient(
            base_url=self.base_url_input.text().strip() or DEFAULT_BASE_URL,
            bearer_token=self.bearer_token_input.text().strip() or None,
            api_key=self.api_key_input.text().strip() or None,
        )

    def _set_state(self, state: str, message: str) -> None:
        normalized = state if state in VALID_UI_STATES else "error"
        self.status_label.setText(f"[{normalized.upper()}] {message}")

    def _make_table(self, code: str) -> QTableWidget:
        table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels(["ID", "Name", "Version", "Raw JSON"])
        self._tables[code] = table
        return table

    def _populate_table(self, code: str, items: list[dict[str, Any]]) -> None:
        table = self._tables[code]
        table.setRowCount(len(items))
        for row, item in enumerate(items):
            table.setItem(row, 0, QTableWidgetItem(str(item.get("id", ""))))
            table.setItem(row, 1, QTableWidgetItem(str(item.get("name", ""))))
            table.setItem(row, 2, QTableWidgetItem(str(item.get("version", ""))))
            table.setItem(row, 3, QTableWidgetItem(json.dumps(item)))

    def _run_call(self, fn: Any, *, refresh_code: str | None = None) -> None:
        self._set_state("loading", "Sending authenticated request...")
        try:
            result = fn()
        except HttpStatusError as exc:
            self.output_display.setPlainText(str(exc))
            state = "degraded" if exc.is_degraded else "error"
            self._set_state(state, str(exc))
            return
        except _CLIENT_ERRORS as exc:
            self.output_display.setPlainText(str(exc))
            self._set_state("error", str(exc))
            return

        self.output_display.setPlainText(json.dumps(result, indent=2))
        if refresh_code and isinstance(result, list):
            self._populate_table(refresh_code, result)
            if not result:
                self._set_state("empty", f"{refresh_code}: 0 records.")
            else:
                self._set_state("success", f"{refresh_code}: {len(result)} record(s).")
        else:
            self._set_state("success", "Request completed.")

    def _refresh_feature(self, code: str) -> None:
        spec = FEATURE_BY_CODE[code]
        self._run_call(
            lambda: self._client().list_records(spec.endpoint),
            refresh_code=code,
        )

    def _delete_feature(
        self, code: str, id_input: QLineEdit, version_input: QLineEdit
    ) -> None:
        spec = FEATURE_BY_CODE[code]
        self._run_call(
            lambda: self._client().delete_record(
                spec.endpoint,
                id_input.text().strip(),
                _parse_int(version_input.text(), "expected_version"),
            )
        )

    def _build_f66_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        form = QFormLayout()
        name = QLineEdit("primary-bond")
        protocol = QLineEdit("mptcp")
        buffer_kb = QLineEdit("256")
        target_id = QLineEdit()
        version = QLineEdit("1")
        iface = QLineEdit("eth0")
        link_type = QLineEdit("fiber")
        bw_mbps = QLineEdit("500")
        rtt_ms = QLineEdit("12")
        loss_pct = QLineEdit("0.1")
        payload_mb = QLineEdit("100")
        form.addRow("name:", name)
        form.addRow("protocol:", protocol)
        form.addRow("reorder_buffer_kb:", buffer_kb)
        form.addRow("target_id:", target_id)
        form.addRow("expected_version:", version)
        form.addRow("interface_name:", iface)
        form.addRow("link_type:", link_type)
        form.addRow("bandwidth_mbps:", bw_mbps)
        form.addRow("rtt_ms:", rtt_ms)
        form.addRow("loss_pct:", loss_pct)
        form.addRow("payload_mb:", payload_mb)
        layout.addLayout(form)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        create_btn = QPushButton("Create")
        subflows_btn = QPushButton("Add Subflow")
        schedule_btn = QPushButton("Schedule")
        delete_btn = QPushButton("Delete")
        spec = FEATURE_BY_CODE["R13-F66"]
        refresh_btn.clicked.connect(lambda: self._refresh_feature("R13-F66"))
        create_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().create_record(
                    spec.endpoint,
                    {
                        "name": name.text().strip(),
                        "protocol": protocol.text().strip(),
                        "reorder_buffer_kb": _parse_int(
                            buffer_kb.text(), "reorder_buffer_kb"
                        ),
                    },
                )
            )
        )
        subflows_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "subflows",
                    {
                        "interface_name": iface.text().strip(),
                        "link_type": link_type.text().strip(),
                        "bandwidth_mbps": _parse_int(bw_mbps.text(), "bandwidth_mbps"),
                        "rtt_ms": _parse_int(rtt_ms.text(), "rtt_ms"),
                        "loss_pct": _parse_float(loss_pct.text(), "loss_pct"),
                    },
                )
            )
        )
        schedule_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "schedule",
                    {"payload_mb": _parse_float(payload_mb.text(), "payload_mb")},
                )
            )
        )
        delete_btn.clicked.connect(
            lambda: self._delete_feature("R13-F66", target_id, version)
        )
        for btn in (refresh_btn, create_btn, subflows_btn, schedule_btn, delete_btn):
            row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(self._make_table("R13-F66"))
        return widget

    def _build_f67_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        form = QFormLayout()
        name = QLineEdit("cdc-profile")
        min_bytes = QLineEdit("16384")
        avg_bytes = QLineEdit("65536")
        max_bytes = QLineEdit("262144")
        target_id = QLineEdit()
        version = QLineEdit("1")
        payload_text = QLineEdit()
        form.addRow("name:", name)
        form.addRow("min_chunk_bytes:", min_bytes)
        form.addRow("avg_chunk_bytes:", avg_bytes)
        form.addRow("max_chunk_bytes:", max_bytes)
        form.addRow("target_id:", target_id)
        form.addRow("expected_version:", version)
        form.addRow("payload_text:", payload_text)
        layout.addLayout(form)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        create_btn = QPushButton("Create")
        index_btn = QPushButton("Index")
        diff_btn = QPushButton("Diff")
        delete_btn = QPushButton("Delete")
        spec = FEATURE_BY_CODE["R13-F67"]
        refresh_btn.clicked.connect(lambda: self._refresh_feature("R13-F67"))
        create_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().create_record(
                    spec.endpoint,
                    {
                        "name": name.text().strip(),
                        "min_chunk_bytes": _parse_int(
                            min_bytes.text(), "min_chunk_bytes"
                        ),
                        "avg_chunk_bytes": _parse_int(
                            avg_bytes.text(), "avg_chunk_bytes"
                        ),
                        "max_chunk_bytes": _parse_int(
                            max_bytes.text(), "max_chunk_bytes"
                        ),
                    },
                )
            )
        )
        index_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "index",
                    {"payload_text": payload_text.text()},
                )
            )
        )
        diff_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "diff",
                    {"payload_text": payload_text.text()},
                )
            )
        )
        delete_btn.clicked.connect(
            lambda: self._delete_feature("R13-F67", target_id, version)
        )
        for btn in (refresh_btn, create_btn, index_btn, diff_btn, delete_btn):
            row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(self._make_table("R13-F67"))
        return widget

    def _build_f68_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        form = QFormLayout()
        name = QLineEdit("vault-node-1")
        regime = QLineEdit("fedramp-high")
        namespace = QLineEdit("svd-airgap")
        target_id = QLineEdit()
        version = QLineEdit("1")
        image_ref = QLineEdit("registry.local/svd:1.0.0")
        image_sha = QLineEdit()
        helm_ver = QLineEdit("1.0.0")
        observed = QLineEdit("{}")
        form.addRow("name:", name)
        form.addRow("compliance_regime:", regime)
        form.addRow("k8s_namespace:", namespace)
        form.addRow("target_id:", target_id)
        form.addRow("expected_version:", version)
        form.addRow("image_ref:", image_ref)
        form.addRow("image_sha256:", image_sha)
        form.addRow("helm_chart_version:", helm_ver)
        form.addRow("observed_digests:", observed)
        layout.addLayout(form)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        create_btn = QPushButton("Create")
        bundles_btn = QPushButton("Add Bundle")
        verify_btn = QPushButton("Verify Drift")
        delete_btn = QPushButton("Delete")
        spec = FEATURE_BY_CODE["R13-F68"]
        refresh_btn.clicked.connect(lambda: self._refresh_feature("R13-F68"))
        create_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().create_record(
                    spec.endpoint,
                    {
                        "name": name.text().strip(),
                        "compliance_regime": regime.text().strip(),
                        "k8s_namespace": namespace.text().strip(),
                    },
                )
            )
        )
        bundles_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "bundles",
                    {
                        "image_ref": image_ref.text().strip(),
                        "image_sha256": image_sha.text().strip(),
                        "helm_chart_version": helm_ver.text().strip(),
                    },
                )
            )
        )
        verify_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "verify-drift",
                    {"observed_digests": json.loads(observed.text().strip() or "{}")},
                )
            )
        )
        delete_btn.clicked.connect(
            lambda: self._delete_feature("R13-F68", target_id, version)
        )
        for btn in (refresh_btn, create_btn, bundles_btn, verify_btn, delete_btn):
            row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(self._make_table("R13-F68"))
        return widget

    def _build_f69_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        form = QFormLayout()
        name = QLineEdit("studio-lan")
        mdns = QLineEdit("_svdcache._udp.local")
        cidr = QLineEdit("192.168.10.0/24")
        target_id = QLineEdit()
        version = QLineEdit("1")
        peer_host = QLineEdit("peer-01.local")
        lan_ip = QLineEdit("192.168.10.20")
        quic_port = QLineEdit("4433")
        discovery_mode = QLineEdit("mdns")
        pubkey = QLineEdit()
        cached_hashes = QLineEdit()
        link_speed = QLineEdit("10.0")
        asset_sha = QLineEdit()
        asset_size = QLineEdit("1048576")
        form.addRow("name:", name)
        form.addRow("mdns_service_name:", mdns)
        form.addRow("subnet_cidr:", cidr)
        form.addRow("target_id:", target_id)
        form.addRow("expected_version:", version)
        form.addRow("peer_hostname:", peer_host)
        form.addRow("lan_ip:", lan_ip)
        form.addRow("quic_port:", quic_port)
        form.addRow("discovery_mode:", discovery_mode)
        form.addRow("peer_pubkey_sha256:", pubkey)
        form.addRow("cached_hashes:", cached_hashes)
        form.addRow("link_speed_gbps:", link_speed)
        form.addRow("asset_sha256:", asset_sha)
        form.addRow("asset_size_bytes:", asset_size)
        layout.addLayout(form)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        create_btn = QPushButton("Create")
        peers_btn = QPushButton("Add Peer")
        resolve_btn = QPushButton("Resolve")
        delete_btn = QPushButton("Delete")
        spec = FEATURE_BY_CODE["R13-F69"]
        refresh_btn.clicked.connect(lambda: self._refresh_feature("R13-F69"))
        create_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().create_record(
                    spec.endpoint,
                    {
                        "name": name.text().strip(),
                        "mdns_service_name": mdns.text().strip(),
                        "subnet_cidr": cidr.text().strip(),
                    },
                )
            )
        )
        peers_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "peers",
                    {
                        "peer_hostname": peer_host.text().strip(),
                        "lan_ip": lan_ip.text().strip(),
                        "quic_port": _parse_int(quic_port.text(), "quic_port"),
                        "discovery_mode": discovery_mode.text().strip(),
                        "peer_pubkey_sha256": pubkey.text().strip(),
                        "cached_hashes": [
                            h.strip()
                            for h in cached_hashes.text().split(",")
                            if h.strip()
                        ],
                        "link_speed_gbps": _parse_float(
                            link_speed.text(), "link_speed_gbps"
                        ),
                    },
                )
            )
        )
        resolve_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "resolve",
                    {
                        "asset_sha256": asset_sha.text().strip(),
                        "asset_size_bytes": _parse_int(
                            asset_size.text(), "asset_size_bytes"
                        ),
                    },
                )
            )
        )
        delete_btn.clicked.connect(
            lambda: self._delete_feature("R13-F69", target_id, version)
        )
        for btn in (refresh_btn, create_btn, peers_btn, resolve_btn, delete_btn):
            row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(self._make_table("R13-F69"))
        return widget

    def _build_f70_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        form = QFormLayout()
        name = QLineEdit("archive-guard")
        lock_mode = QLineEdit("compliance")
        scrub_hours = QLineEdit("24")
        target_id = QLineEdit()
        version = QLineEdit("1")
        object_key = QLineEdit("masters/clip-01.mp4")
        payload_text = QLineEdit()
        retention_days = QLineEdit("365")
        form.addRow("name:", name)
        form.addRow("object_lock_mode:", lock_mode)
        form.addRow("scrub_interval_hours:", scrub_hours)
        form.addRow("target_id:", target_id)
        form.addRow("expected_version:", version)
        form.addRow("object_key:", object_key)
        form.addRow("payload_text:", payload_text)
        form.addRow("retention_days:", retention_days)
        layout.addLayout(form)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        create_btn = QPushButton("Create")
        manifest_btn = QPushButton("Add Manifest")
        scrub_btn = QPushButton("Scrub")
        delete_btn = QPushButton("Delete")
        spec = FEATURE_BY_CODE["R13-F70"]
        refresh_btn.clicked.connect(lambda: self._refresh_feature("R13-F70"))
        create_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().create_record(
                    spec.endpoint,
                    {
                        "name": name.text().strip(),
                        "object_lock_mode": lock_mode.text().strip(),
                        "scrub_interval_hours": _parse_int(
                            scrub_hours.text(), "scrub_interval_hours"
                        ),
                    },
                )
            )
        )
        manifest_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "manifests",
                    {
                        "object_key": object_key.text().strip(),
                        "payload_text": payload_text.text(),
                        "retention_days": _parse_int(
                            retention_days.text(), "retention_days"
                        ),
                    },
                )
            )
        )
        scrub_btn.clicked.connect(
            lambda: self._run_call(
                lambda: self._client().post_action(
                    spec.endpoint,
                    target_id.text().strip(),
                    "scrub",
                    {
                        "object_key": object_key.text().strip(),
                        "payload_text": payload_text.text(),
                    },
                )
            )
        )
        delete_btn.clicked.connect(
            lambda: self._delete_feature("R13-F70", target_id, version)
        )
        for btn in (refresh_btn, create_btn, manifest_btn, scrub_btn, delete_btn):
            row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(self._make_table("R13-F70"))
        return widget
