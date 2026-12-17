"""Import shim exposing tests/ci-suite/automated_contract_load_regression_ci_suite_adapter.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_ADAPTER_MODULE_NAME = "tests.ci_suite._automated_contract_load_regression_ci_suite_adapter"
_ADAPTER_PATH = (
    Path(__file__).resolve().parent.parent
    / "ci-suite"
    / "automated_contract_load_regression_ci_suite_adapter.py"
)


def _load_adapter() -> ModuleType:
    existing = sys.modules.get(_ADAPTER_MODULE_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(_ADAPTER_MODULE_NAME, _ADAPTER_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load CI suite adapter from {_ADAPTER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_ADAPTER_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


_adapter = _load_adapter()

API_BASE_PATH = _adapter.API_BASE_PATH
CIRCUIT_BREAKER_FAILURE_THRESHOLD = _adapter.CIRCUIT_BREAKER_FAILURE_THRESHOLD
CIRCUIT_BREAKER_RECOVERY_SECONDS = _adapter.CIRCUIT_BREAKER_RECOVERY_SECONDS
CLOUDEVENT_TYPE = _adapter.CLOUDEVENT_TYPE
CONTRACT_OWNER = _adapter.CONTRACT_OWNER
CONTRACT_SCHEMA_VERSION = _adapter.CONTRACT_SCHEMA_VERSION
CONTRACT_TIER = _adapter.CONTRACT_TIER
FALLBACK_SLA_MS = _adapter.FALLBACK_SLA_MS
FEATURE_ID = _adapter.FEATURE_ID
MAX_RETRY_ATTEMPTS = _adapter.MAX_RETRY_ATTEMPTS
OTEL_RING_BUFFER_CAPACITY = _adapter.OTEL_RING_BUFFER_CAPACITY
OWNERSHIP_MODEL = _adapter.OWNERSHIP_MODEL
PIPELINE_SLA_SECONDS = _adapter.PIPELINE_SLA_SECONDS
SERVICE_APP_KEY = _adapter.SERVICE_APP_KEY
SQLITE_TABLE_NAME = _adapter.SQLITE_TABLE_NAME
ZEDTOKEN_CACHE_TTL_SECONDS = _adapter.ZEDTOKEN_CACHE_TTL_SECONDS

AuthorizationError = _adapter.AuthorizationError
AutomatedCISuiteService = _adapter.AutomatedCISuiteService
CIQualitySnapshot = _adapter.CIQualitySnapshot
CIQualitySnapshotStore = _adapter.CIQualitySnapshotStore
CISuiteError = _adapter.CISuiteError
CISuiteRunOutcome = _adapter.CISuiteRunOutcome
CISuiteRunRequest = _adapter.CISuiteRunRequest
CircuitBreaker = _adapter.CircuitBreaker
DriftFinding = _adapter.DriftFinding
ErrorEnvelope = _adapter.ErrorEnvelope
FeatureFlags = _adapter.FeatureFlags
HermeticFixtureReport = _adapter.HermeticFixtureReport
HermeticFixtureRunner = _adapter.HermeticFixtureRunner
HermeticFixtureSandbox = _adapter.HermeticFixtureSandbox
IDORFailure = _adapter.IDORFailure
IDORFuzzReport = _adapter.IDORFuzzReport
IDORProbe = _adapter.IDORProbe
IDORProbeResponse = _adapter.IDORProbeResponse
IdempotencyConflictError = _adapter.IdempotencyConflictError
LoadGateReport = _adapter.LoadGateReport
LoadGateThresholds = _adapter.LoadGateThresholds
LoadRegressionGateEvaluator = _adapter.LoadRegressionGateEvaluator
OTelRingBufferEmitter = _adapter.OTelRingBufferEmitter
OTelSpan = _adapter.OTelSpan
Principal = _adapter.Principal
PropertyBasedIDORFuzzer = _adapter.PropertyBasedIDORFuzzer
ProviderUnavailableError = _adapter.ProviderUnavailableError
RBACDecision = _adapter.RBACDecision
RemoteCIDispatcher = _adapter.RemoteCIDispatcher
RemoteDispatchResult = _adapter.RemoteDispatchResult
SSRFValidationError = _adapter.SSRFValidationError
SchemaDriftDetector = _adapter.SchemaDriftDetector
SchemaDriftReport = _adapter.SchemaDriftReport
SnapshotNotFoundError = _adapter.SnapshotNotFoundError
StandaloneRBACEvaluator = _adapter.StandaloneRBACEvaluator
build_cloudevent = _adapter.build_cloudevent
compute_audit_checksum = _adapter.compute_audit_checksum
create_ci_suite_app = _adapter.create_ci_suite_app
validate_remote_url = _adapter.validate_remote_url

__all__ = [
    "API_BASE_PATH",
    "AuthorizationError",
    "AutomatedCISuiteService",
    "CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "CIRCUIT_BREAKER_RECOVERY_SECONDS",
    "CIQualitySnapshot",
    "CIQualitySnapshotStore",
    "CISuiteError",
    "CISuiteRunOutcome",
    "CISuiteRunRequest",
    "CLOUDEVENT_TYPE",
    "CONTRACT_OWNER",
    "CONTRACT_SCHEMA_VERSION",
    "CONTRACT_TIER",
    "CircuitBreaker",
    "DriftFinding",
    "ErrorEnvelope",
    "FALLBACK_SLA_MS",
    "FEATURE_ID",
    "FeatureFlags",
    "HermeticFixtureReport",
    "HermeticFixtureRunner",
    "HermeticFixtureSandbox",
    "IDORFailure",
    "IDORFuzzReport",
    "IDORProbe",
    "IDORProbeResponse",
    "IdempotencyConflictError",
    "LoadGateReport",
    "LoadGateThresholds",
    "LoadRegressionGateEvaluator",
    "MAX_RETRY_ATTEMPTS",
    "OTEL_RING_BUFFER_CAPACITY",
    "OTelRingBufferEmitter",
    "OTelSpan",
    "OWNERSHIP_MODEL",
    "PIPELINE_SLA_SECONDS",
    "Principal",
    "PropertyBasedIDORFuzzer",
    "ProviderUnavailableError",
    "RBACDecision",
    "RemoteCIDispatcher",
    "RemoteDispatchResult",
    "SERVICE_APP_KEY",
    "SQLITE_TABLE_NAME",
    "SSRFValidationError",
    "SchemaDriftDetector",
    "SchemaDriftReport",
    "SnapshotNotFoundError",
    "StandaloneRBACEvaluator",
    "ZEDTOKEN_CACHE_TTL_SECONDS",
    "build_cloudevent",
    "compute_audit_checksum",
    "create_ci_suite_app",
    "validate_remote_url",
]
