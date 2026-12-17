"""Telemetry package for supervideodownloader (R13-F11 / OWN-14)."""

from __future__ import annotations

from telemetry.otel import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWN_CONTRACT,
    OWNER_ID,
    PROVIDER_UNAVAILABLE_CODE,
    SQLITE_TABLE,
    R07TelemetryHookService,
    create_telemetry_hook_app,
)

__all__ = [
    "CLOUDEVENT_TYPE",
    "CONTRACT_ID",
    "ENDPOINT_PATH",
    "FEATURE_ID",
    "OWNER_ID",
    "OWN_CONTRACT",
    "PROVIDER_UNAVAILABLE_CODE",
    "R07TelemetryHookService",
    "SQLITE_TABLE",
    "create_telemetry_hook_app",
]
