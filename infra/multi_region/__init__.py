"""Import shim for infra/multi-region/active_active_multi_region_geo_replication_adapter.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_MODULE_NAME = "infra.multi_region.active_active_multi_region_geo_replication_adapter"
_ADAPTER_PATH = (
    Path(__file__).resolve().parent.parent
    / "multi-region"
    / "active_active_multi_region_geo_replication_adapter.py"
)


def _load_adapter_module() -> ModuleType:
    existing = sys.modules.get(_MODULE_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, _ADAPTER_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load R13-F36 adapter module from {_ADAPTER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


active_active_multi_region_geo_replication_adapter = _load_adapter_module()

__all__: list[str] = [
    "active_active_multi_region_geo_replication_adapter",
    *list(getattr(active_active_multi_region_geo_replication_adapter, "__all__", ())),
]

for _symbol in getattr(active_active_multi_region_geo_replication_adapter, "__all__", ()):
    globals()[_symbol] = getattr(active_active_multi_region_geo_replication_adapter, _symbol)
