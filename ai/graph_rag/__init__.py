"""Import shim exposing ``ai/graph-rag`` modules under ``ai.graph_rag``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_ADAPTER_MODULE_NAME = "ai.graph_rag.r42_lightrag_multi_hop_context_enrichment_adapter"
_ADAPTER_FILE = (
    Path(__file__).resolve().parent.parent
    / "graph-rag"
    / "r42_lightrag_multi_hop_context_enrichment_adapter.py"
)


def _load_adapter_module() -> ModuleType:
    existing = sys.modules.get(_ADAPTER_MODULE_NAME)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(_ADAPTER_MODULE_NAME, _ADAPTER_FILE)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load adapter module from {_ADAPTER_FILE}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_ADAPTER_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


r42_lightrag_multi_hop_context_enrichment_adapter = _load_adapter_module()

ADAPTER_APP_KEY = r42_lightrag_multi_hop_context_enrichment_adapter.ADAPTER_APP_KEY
AiohttpR42Transport = r42_lightrag_multi_hop_context_enrichment_adapter.AiohttpR42Transport
AdapterError = r42_lightrag_multi_hop_context_enrichment_adapter.AdapterError
AuthContext = r42_lightrag_multi_hop_context_enrichment_adapter.AuthContext
AuthorizationError = r42_lightrag_multi_hop_context_enrichment_adapter.AuthorizationError
CLOUDEVENT_SOURCE = r42_lightrag_multi_hop_context_enrichment_adapter.CLOUDEVENT_SOURCE
CLOUDEVENT_TYPE = r42_lightrag_multi_hop_context_enrichment_adapter.CLOUDEVENT_TYPE
CONTRACT_ID = r42_lightrag_multi_hop_context_enrichment_adapter.CONTRACT_ID
CircuitBreaker = r42_lightrag_multi_hop_context_enrichment_adapter.CircuitBreaker
CircuitBreakerOpenError = (
    r42_lightrag_multi_hop_context_enrichment_adapter.CircuitBreakerOpenError
)
CircuitBreakerState = r42_lightrag_multi_hop_context_enrichment_adapter.CircuitBreakerState
ENDPOINT_PATH = r42_lightrag_multi_hop_context_enrichment_adapter.ENDPOINT_PATH
ExtractionResult = r42_lightrag_multi_hop_context_enrichment_adapter.ExtractionResult
FALLBACK_SLA_MS = r42_lightrag_multi_hop_context_enrichment_adapter.FALLBACK_SLA_MS
FEATURE_ID = r42_lightrag_multi_hop_context_enrichment_adapter.FEATURE_ID
GraphEdge = r42_lightrag_multi_hop_context_enrichment_adapter.GraphEdge
GraphEntity = r42_lightrag_multi_hop_context_enrichment_adapter.GraphEntity
GraphSearchHit = r42_lightrag_multi_hop_context_enrichment_adapter.GraphSearchHit
GraphSyncRecord = r42_lightrag_multi_hop_context_enrichment_adapter.GraphSyncRecord
IdempotencyConflictError = (
    r42_lightrag_multi_hop_context_enrichment_adapter.IdempotencyConflictError
)
LightRAGEntityEdgeExtractor = (
    r42_lightrag_multi_hop_context_enrichment_adapter.LightRAGEntityEdgeExtractor
)
OWNER_DOMAIN = r42_lightrag_multi_hop_context_enrichment_adapter.OWNER_DOMAIN
OWNER_ID = r42_lightrag_multi_hop_context_enrichment_adapter.OWNER_ID
OtelRingBufferEmitter = r42_lightrag_multi_hop_context_enrichment_adapter.OtelRingBufferEmitter
OtelSpan = r42_lightrag_multi_hop_context_enrichment_adapter.OtelSpan
PROVIDER_UNAVAILABLE_CODE = (
    r42_lightrag_multi_hop_context_enrichment_adapter.PROVIDER_UNAVAILABLE_CODE
)
ProviderUnavailableError = (
    r42_lightrag_multi_hop_context_enrichment_adapter.ProviderUnavailableError
)
QUERY_P95_SLA_MS = r42_lightrag_multi_hop_context_enrichment_adapter.QUERY_P95_SLA_MS
R42HttpTransport = r42_lightrag_multi_hop_context_enrichment_adapter.R42HttpTransport
R42LightRAGMultiHopContextEnrichmentAdapter = (
    r42_lightrag_multi_hop_context_enrichment_adapter.R42LightRAGMultiHopContextEnrichmentAdapter
)
RbacDecision = r42_lightrag_multi_hop_context_enrichment_adapter.RbacDecision
RetryConfig = r42_lightrag_multi_hop_context_enrichment_adapter.RetryConfig
SQLITE_TABLE_NAME = r42_lightrag_multi_hop_context_enrichment_adapter.SQLITE_TABLE_NAME
SQLiteGraphSyncStore = r42_lightrag_multi_hop_context_enrichment_adapter.SQLiteGraphSyncStore
SSRFValidationError = r42_lightrag_multi_hop_context_enrichment_adapter.SSRFValidationError
StandaloneRbacAuthorizer = (
    r42_lightrag_multi_hop_context_enrichment_adapter.StandaloneRbacAuthorizer
)
StaticFeatureFlags = r42_lightrag_multi_hop_context_enrichment_adapter.StaticFeatureFlags
StructuredErrorEnvelope = (
    r42_lightrag_multi_hop_context_enrichment_adapter.StructuredErrorEnvelope
)
TenantKnowledgeGraph = r42_lightrag_multi_hop_context_enrichment_adapter.TenantKnowledgeGraph
TenantNotFoundError = r42_lightrag_multi_hop_context_enrichment_adapter.TenantNotFoundError
compute_audit_checksum = r42_lightrag_multi_hop_context_enrichment_adapter.compute_audit_checksum
create_app = r42_lightrag_multi_hop_context_enrichment_adapter.create_app
validate_upstream_url = r42_lightrag_multi_hop_context_enrichment_adapter.validate_upstream_url

__all__ = [
    "r42_lightrag_multi_hop_context_enrichment_adapter",
    *r42_lightrag_multi_hop_context_enrichment_adapter.__all__,
]
