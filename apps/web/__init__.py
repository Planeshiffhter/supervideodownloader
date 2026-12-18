"""Standalone Web Application package for Ghost Downloader 3 (R13-F38)."""

from __future__ import annotations

from apps.web.src.routes.web_app_routes import CONTRACT_VERSION, create_web_app

APP_VERSION = "1.0.0"
FEATURE_ID = "R13-F38"
OWNERSHIP = "THIN-ADAPTER"

__all__ = [
    "APP_VERSION",
    "CONTRACT_VERSION",
    "FEATURE_ID",
    "OWNERSHIP",
    "create_web_app",
]
