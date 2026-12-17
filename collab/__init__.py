"""Collaboration package for supervideodownloader (Feature R13-F22)."""

from __future__ import annotations

from collab.crdt import (
    ADAPTER_APP_KEY,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_NAME,
    ENDPOINT_BASE,
    ERROR_CODE_PROVIDER_UNAVAILABLE,
    FEATURE_ID,
    OWNER_ID,
    SQLITE_TABLE,
    R11CRDTAdapterService,
    create_r11_crdt_app,
)

__all__ = [
    "ADAPTER_APP_KEY",
    "CLOUDEVENT_TYPE",
    "CONTRACT_ID",
    "CONTRACT_NAME",
    "ENDPOINT_BASE",
    "ERROR_CODE_PROVIDER_UNAVAILABLE",
    "FEATURE_ID",
    "OWNER_ID",
    "R11CRDTAdapterService",
    "SQLITE_TABLE",
    "create_r11_crdt_app",
]
