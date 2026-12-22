"""OpenAPI 3.1.0 specification generator for aiohttp applications."""

from __future__ import annotations

import re
from typing import Any

from aiohttp import web

_ALLOWED_METHODS: tuple[str, ...] = ("get", "post", "patch", "put", "delete")
_PATH_PARAM_RE = re.compile(r"\{([^{}:]+)(?::[^{}]+)?\}")
_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")

__all__ = ["build_openapi_spec"]


def _extract_path_parameters(canonical_path: str) -> list[dict[str, Any]]:
    """Build OpenAPI path parameter objects from an aiohttp canonical path."""
    parameters: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in _PATH_PARAM_RE.finditer(canonical_path):
        name = match.group(1).strip()
        if not name or name in seen:
            continue
        seen.add(name)
        parameters.append(
            {
                "name": name,
                "in": "path",
                "required": True,
                "schema": {"type": "string"},
            }
        )
    return parameters


def _build_operation_id(method: str, canonical_path: str) -> str:
    """Create a deterministic OpenAPI operationId from method and path."""
    slug = _NON_ALNUM_RE.sub("_", canonical_path).strip("_").lower()
    return f"{method}_{slug}" if slug else f"{method}_root"


def _extract_tag(canonical_path: str) -> str:
    """Derive a primary tag from the first non-empty path segment."""
    for segment in canonical_path.split("/"):
        if segment and not segment.startswith("{"):
            return segment
    return "default"


def _extract_summary(method: str, canonical_path: str, handler: Any) -> str:
    """Return a concise summary from handler docstring or fallback label."""
    doc = getattr(handler, "__doc__", None)
    if isinstance(doc, str):
        first_line = doc.strip().splitlines()[0].strip() if doc.strip() else ""
        if first_line:
            return first_line
    return f"{method.upper()} {canonical_path}"


def build_openapi_spec(
    app: web.Application,
    *,
    title: str = "SuperVideoDownloader Production Platform API",
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Introspect an aiohttp application and return an OpenAPI 3.1.0 spec dict."""
    paths: dict[str, dict[str, dict[str, Any]]] = {}

    for resource in app.router.resources():
        canonical = resource.canonical
        if not canonical:
            continue

        path_item = paths.get(canonical, {})
        for route in resource:
            method = route.method.lower()
            if method in ("head", "options") or method not in _ALLOWED_METHODS:
                continue
            if method in path_item:
                continue

            operation: dict[str, Any] = {
                "operationId": _build_operation_id(method, canonical),
                "summary": _extract_summary(method, canonical, route.handler),
                "tags": [_extract_tag(canonical)],
                "responses": {
                    "200": {
                        "description": "Successful response",
                    }
                },
            }
            parameters = _extract_path_parameters(canonical)
            if parameters:
                operation["parameters"] = parameters

            path_item[method] = operation

        if path_item:
            paths[canonical] = path_item

    ordered_paths: dict[str, dict[str, dict[str, Any]]] = {
        path: {
            method: paths[path][method]
            for method in _ALLOWED_METHODS
            if method in paths[path]
        }
        for path in sorted(paths)
    }
    total_operations = sum(len(methods) for methods in ordered_paths.values())

    return {
        "openapi": "3.1.0",
        "info": {
            "title": title,
            "version": version,
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                },
                "ApiKeyAuth": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key",
                },
            }
        },
        "paths": ordered_paths,
        "x-total-operations": total_operations,
    }
