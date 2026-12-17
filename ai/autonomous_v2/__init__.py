"""Import shim for ai/autonomous-v2/self_optimizing_autonomous_domain_agent_v2_adapter.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

_MODULE_NAME = "ai.autonomous_v2.self_optimizing_autonomous_domain_agent_v2_adapter"
_ADAPTER_PATH = (
    Path(__file__).resolve().parent.parent
    / "autonomous-v2"
    / "self_optimizing_autonomous_domain_agent_v2_adapter.py"
)

if _MODULE_NAME in sys.modules:
    _adapter_module = sys.modules[_MODULE_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_MODULE_NAME, _ADAPTER_PATH)
    if _spec is None or _spec.loader is None:
        raise ImportError(f"Unable to load adapter module from {_ADAPTER_PATH}")
    _adapter_module = importlib.util.module_from_spec(_spec)
    sys.modules[_MODULE_NAME] = _adapter_module
    _spec.loader.exec_module(_adapter_module)

__all__: list[str] = list(getattr(_adapter_module, "__all__", ()))
for _symbol in __all__:
    globals()[_symbol] = getattr(_adapter_module, _symbol)
