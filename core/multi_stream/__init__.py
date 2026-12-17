from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_HYPHENATED_DIR = Path(__file__).resolve().parent.parent / "multi-stream"
_SUBMODULE_NAMES = (
    "multi_stream_http_3_quic_accelerator_schema",
    "multi_stream_http_3_quic_accelerator_service",
    "multi_stream_http_3_quic_accelerator_adapter",
)


def load_submodule(module_short_name: str) -> ModuleType:
    if module_short_name not in _SUBMODULE_NAMES:
        raise ModuleNotFoundError(
            f"Unknown multi_stream submodule: {module_short_name!r}"
        )

    full_name = f"{__name__}.{module_short_name}"
    existing = sys.modules.get(full_name)
    if existing is not None:
        setattr(sys.modules[__name__], module_short_name, existing)
        return existing

    file_path = _HYPHENATED_DIR / f"{module_short_name}.py"
    if not file_path.is_file():
        raise ModuleNotFoundError(
            f"Submodule source file not found: {file_path}"
        )

    spec = importlib.util.spec_from_file_location(full_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create module spec for {file_path}")

    module = importlib.util.module_from_spec(spec)
    module.__package__ = __name__
    sys.modules[full_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(full_name, None)
        raise

    setattr(sys.modules[__name__], module_short_name, module)
    return module


for _name in _SUBMODULE_NAMES:
    if (_HYPHENATED_DIR / f"{_name}.py").is_file():
        load_submodule(_name)


def __getattr__(name: str) -> ModuleType:
    if name in _SUBMODULE_NAMES:
        return load_submodule(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "load_submodule",
    "multi_stream_http_3_quic_accelerator_schema",
    "multi_stream_http_3_quic_accelerator_service",
    "multi_stream_http_3_quic_accelerator_adapter",
]
