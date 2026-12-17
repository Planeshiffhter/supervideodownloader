from __future__ import annotations

from core import multi_stream
from core.multi_stream import load_submodule

__all__ = [
    "multi_stream",
    "load_submodule",
    "multi_stream_http_3_quic_accelerator_schema",
    "multi_stream_http_3_quic_accelerator_service",
    "multi_stream_http_3_quic_accelerator_adapter",
]


def __getattr__(name: str) -> object:
    if name in {
        "multi_stream_http_3_quic_accelerator_schema",
        "multi_stream_http_3_quic_accelerator_service",
        "multi_stream_http_3_quic_accelerator_adapter",
    }:
        return getattr(multi_stream, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
