"""Import shim for ``packages/platform-adapter/src/`` (``@aether/r13-download-sdk``).

Loads ``fallback_guard.py``, ``cloudevents_emitter.py``, and ``p8_bridge.py``
via ``importlib.util.spec_from_file_location``, registers them cleanly in
``sys.modules``, and re-exports all public symbols including ``PlatformAdapter``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_SRC_DIR = Path(__file__).resolve().parent.parent / "platform-adapter" / "src"


def _load_src_module(module_name: str, filename: str) -> ModuleType:
    fullname = f"{__name__}.{module_name}"
    existing = sys.modules.get(fullname)
    if existing is not None:
        return existing

    module_path = _SRC_DIR / filename
    spec = importlib.util.spec_from_file_location(fullname, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load platform adapter module from {module_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[fullname] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(fullname, None)
        raise
    return module


fallback_guard = _load_src_module("fallback_guard", "fallback_guard.py")
cloudevents_emitter = _load_src_module("cloudevents_emitter", "cloudevents_emitter.py")
p8_bridge = _load_src_module("p8_bridge", "p8_bridge.py")

from packages.platform_adapter.cloudevents_emitter import (  # noqa: E402
    CLOUDEVENTS_SPEC_VERSION,
    DEFAULT_EVENT_SOURCE,
    EVENT_TYPE_PREFIX,
    MAX_EVENT_HOP_OVERHEAD_MS,
    PRIMARY_EVENT_TYPE,
    CloudEvent,
    CloudEventsEmitter,
    W3CTraceContext,
    compute_payload_sha256,
)
from packages.platform_adapter.fallback_guard import (  # noqa: E402
    SIBLING_SERVICES,
    CircuitBreakerConfig,
    CircuitState,
    FallbackEnvelope,
    GuardResult,
    ServiceCircuitBreaker,
    StandaloneFallbackGuard,
    resolve_error_code,
    resolve_service_metadata,
)
from packages.platform_adapter.p8_bridge import (  # noqa: E402
    ADAPTER_KEY,
    BILLING_TIERS,
    BINDINGS_TABLE,
    CONTRACT_ID,
    DEFAULT_OIDC_AUDIENCES,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_SIGNING_SECRET,
    P8_WORKFLOW_STAGES,
    PLATFORM_ID,
    PLATFORM_NAME,
    SDK_PACKAGE_NAME,
    BindingsStore,
    BootstrapResult,
    IntegrationBinding,
    OIDCAuthError,
    OIDCClaims,
    OIDCReBACValidator,
    PeerHandler,
    PlatformAdapter,
    WorkflowResult,
    WorkflowStageResult,
    compute_billing_rollover,
    create_p8_app,
    mint_oidc_token,
)

__all__ = [
    "ADAPTER_KEY",
    "BILLING_TIERS",
    "BINDINGS_TABLE",
    "BindingsStore",
    "BootstrapResult",
    "CLOUDEVENTS_SPEC_VERSION",
    "CONTRACT_ID",
    "CircuitBreakerConfig",
    "CircuitState",
    "CloudEvent",
    "CloudEventsEmitter",
    "DEFAULT_EVENT_SOURCE",
    "DEFAULT_OIDC_AUDIENCES",
    "DEFAULT_OIDC_ISSUER",
    "DEFAULT_SIGNING_SECRET",
    "EVENT_TYPE_PREFIX",
    "FallbackEnvelope",
    "GuardResult",
    "IntegrationBinding",
    "MAX_EVENT_HOP_OVERHEAD_MS",
    "OIDCAuthError",
    "OIDCClaims",
    "OIDCReBACValidator",
    "P8_WORKFLOW_STAGES",
    "PLATFORM_ID",
    "PLATFORM_NAME",
    "PRIMARY_EVENT_TYPE",
    "PeerHandler",
    "PlatformAdapter",
    "SDK_PACKAGE_NAME",
    "SIBLING_SERVICES",
    "ServiceCircuitBreaker",
    "StandaloneFallbackGuard",
    "W3CTraceContext",
    "WorkflowResult",
    "WorkflowStageResult",
    "cloudevents_emitter",
    "compute_billing_rollover",
    "compute_payload_sha256",
    "create_p8_app",
    "fallback_guard",
    "mint_oidc_token",
    "p8_bridge",
    "resolve_error_code",
    "resolve_service_metadata",
]
