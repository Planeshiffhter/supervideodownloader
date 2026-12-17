"""Import shim for `core.hls_dash` loading modules from `core/hls-dash/`.

Ensures both `import core.hls_dash` and direct file loading via `importlib.util`
share a single canonical module instance in `sys.modules`.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_HYPHEN_DIR = Path(__file__).resolve().parent.parent / "hls-dash"


def _load_canonical(module_basename: str) -> ModuleType:
    qualified = f"core.hls_dash.{module_basename}"
    if qualified in sys.modules:
        return sys.modules[qualified]
    if module_basename in sys.modules:
        mod = sys.modules[module_basename]
        sys.modules[qualified] = mod
        return mod

    file_path = _HYPHEN_DIR / f"{module_basename}.py"
    spec = importlib.util.spec_from_file_location(qualified, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {module_basename} from {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[qualified] = module
    sys.modules[module_basename] = module
    spec.loader.exec_module(module)
    return module


hls_dash_encrypted_stream_assembler_schema = _load_canonical(
    "hls_dash_encrypted_stream_assembler_schema"
)
hls_dash_encrypted_stream_assembler_service = _load_canonical(
    "hls_dash_encrypted_stream_assembler_service"
)
hls_dash_encrypted_stream_assembler_adapter = _load_canonical(
    "hls_dash_encrypted_stream_assembler_adapter"
)

# Re-export public schema symbols
CLOUDEVENT_SOURCE = hls_dash_encrypted_stream_assembler_schema.CLOUDEVENT_SOURCE
CLOUDEVENT_SPECVERSION = hls_dash_encrypted_stream_assembler_schema.CLOUDEVENT_SPECVERSION
CLOUDEVENT_TYPE = hls_dash_encrypted_stream_assembler_schema.CLOUDEVENT_TYPE
CONTRACT_FROZEN_RELEASE = hls_dash_encrypted_stream_assembler_schema.CONTRACT_FROZEN_RELEASE
CONTRACT_OWNER = hls_dash_encrypted_stream_assembler_schema.CONTRACT_OWNER
CONTRACT_REFS = hls_dash_encrypted_stream_assembler_schema.CONTRACT_REFS
LEGAL_ENTITY_ISOLATION = hls_dash_encrypted_stream_assembler_schema.LEGAL_ENTITY_ISOLATION
OWN_ID = hls_dash_encrypted_stream_assembler_schema.OWN_ID
REST_ENDPOINT = hls_dash_encrypted_stream_assembler_schema.REST_ENDPOINT
SCHEMA_VERSION = hls_dash_encrypted_stream_assembler_schema.SCHEMA_VERSION
SQLITE_TABLE = hls_dash_encrypted_stream_assembler_schema.SQLITE_TABLE
WS_ENDPOINT_TEMPLATE = hls_dash_encrypted_stream_assembler_schema.WS_ENDPOINT_TEMPLATE

AssembleStreamRequest = hls_dash_encrypted_stream_assembler_schema.AssembleStreamRequest
AssemblerError = hls_dash_encrypted_stream_assembler_schema.AssemblerError
AuditTamperError = hls_dash_encrypted_stream_assembler_schema.AuditTamperError
BinaryFrame = hls_dash_encrypted_stream_assembler_schema.BinaryFrame
BinaryFrameType = hls_dash_encrypted_stream_assembler_schema.BinaryFrameType
CloudEventEnvelope = hls_dash_encrypted_stream_assembler_schema.CloudEventEnvelope
CompactedSnapshot = hls_dash_encrypted_stream_assembler_schema.CompactedSnapshot
EncryptionKeyMetadata = hls_dash_encrypted_stream_assembler_schema.EncryptionKeyMetadata
EncryptionMethod = hls_dash_encrypted_stream_assembler_schema.EncryptionMethod
ErrorCode = hls_dash_encrypted_stream_assembler_schema.ErrorCode
ForbiddenError = hls_dash_encrypted_stream_assembler_schema.ForbiddenError
IdempotencyConflictError = hls_dash_encrypted_stream_assembler_schema.IdempotencyConflictError
JobStatus = hls_dash_encrypted_stream_assembler_schema.JobStatus
LamportClock = hls_dash_encrypted_stream_assembler_schema.LamportClock
ManifestFormat = hls_dash_encrypted_stream_assembler_schema.ManifestFormat
NotFoundError = hls_dash_encrypted_stream_assembler_schema.NotFoundError
ParsedManifest = hls_dash_encrypted_stream_assembler_schema.ParsedManifest
ProviderUnavailableError = hls_dash_encrypted_stream_assembler_schema.ProviderUnavailableError
SSRFBlockedError = hls_dash_encrypted_stream_assembler_schema.SSRFBlockedError
StreamDelta = hls_dash_encrypted_stream_assembler_schema.StreamDelta
StreamSegment = hls_dash_encrypted_stream_assembler_schema.StreamSegment
StructuredErrorEnvelope = hls_dash_encrypted_stream_assembler_schema.StructuredErrorEnvelope
UnauthorizedError = hls_dash_encrypted_stream_assembler_schema.UnauthorizedError
ValidationError = hls_dash_encrypted_stream_assembler_schema.ValidationError
VectorClock = hls_dash_encrypted_stream_assembler_schema.VectorClock
validate_safe_url = hls_dash_encrypted_stream_assembler_schema.validate_safe_url

# Re-export public service symbols
AssemblyResult = hls_dash_encrypted_stream_assembler_service.AssemblyResult
CircuitBreaker = hls_dash_encrypted_stream_assembler_service.CircuitBreaker
DeltaReconciler = hls_dash_encrypted_stream_assembler_service.DeltaReconciler
DeterministicGhostPool = hls_dash_encrypted_stream_assembler_service.DeterministicGhostPool
GhostPoolClient = hls_dash_encrypted_stream_assembler_service.GhostPoolClient
HlsDashEncryptedStreamAssemblerService = (
    hls_dash_encrypted_stream_assembler_service.HlsDashEncryptedStreamAssemblerService
)
LocalFeatureFlagStore = hls_dash_encrypted_stream_assembler_service.LocalFeatureFlagStore
LocalRbacEvaluator = hls_dash_encrypted_stream_assembler_service.LocalRbacEvaluator
OTelRingBufferEmitter = hls_dash_encrypted_stream_assembler_service.OTelRingBufferEmitter
OTelSpan = hls_dash_encrypted_stream_assembler_service.OTelSpan
SQLiteStreamStateStore = hls_dash_encrypted_stream_assembler_service.SQLiteStreamStateStore
SessionFanoutHub = hls_dash_encrypted_stream_assembler_service.SessionFanoutHub
StoredJobRecord = hls_dash_encrypted_stream_assembler_service.StoredJobRecord
compute_audit_checksum = hls_dash_encrypted_stream_assembler_service.compute_audit_checksum
decrypt_segment_envelope = hls_dash_encrypted_stream_assembler_service.decrypt_segment_envelope
derive_keystream = hls_dash_encrypted_stream_assembler_service.derive_keystream
encrypt_segment_envelope = hls_dash_encrypted_stream_assembler_service.encrypt_segment_envelope
parse_dash_manifest = hls_dash_encrypted_stream_assembler_service.parse_dash_manifest
parse_hls_manifest = hls_dash_encrypted_stream_assembler_service.parse_hls_manifest
parse_manifest = hls_dash_encrypted_stream_assembler_service.parse_manifest

# Re-export public adapter symbols
HlsDashStreamAssemblerAdapter = (
    hls_dash_encrypted_stream_assembler_adapter.HlsDashStreamAssemblerAdapter
)
create_hls_dash_app = hls_dash_encrypted_stream_assembler_adapter.create_hls_dash_app

__all__ = [
    "CLOUDEVENT_SOURCE",
    "CLOUDEVENT_SPECVERSION",
    "CLOUDEVENT_TYPE",
    "CONTRACT_FROZEN_RELEASE",
    "CONTRACT_OWNER",
    "CONTRACT_REFS",
    "LEGAL_ENTITY_ISOLATION",
    "OWN_ID",
    "REST_ENDPOINT",
    "SCHEMA_VERSION",
    "SQLITE_TABLE",
    "WS_ENDPOINT_TEMPLATE",
    "AssembleStreamRequest",
    "AssemblerError",
    "AssemblyResult",
    "AuditTamperError",
    "BinaryFrame",
    "BinaryFrameType",
    "CircuitBreaker",
    "CloudEventEnvelope",
    "CompactedSnapshot",
    "DeltaReconciler",
    "DeterministicGhostPool",
    "EncryptionKeyMetadata",
    "EncryptionMethod",
    "ErrorCode",
    "ForbiddenError",
    "GhostPoolClient",
    "HlsDashEncryptedStreamAssemblerService",
    "HlsDashStreamAssemblerAdapter",
    "IdempotencyConflictError",
    "JobStatus",
    "LamportClock",
    "LocalFeatureFlagStore",
    "LocalRbacEvaluator",
    "ManifestFormat",
    "NotFoundError",
    "OTelRingBufferEmitter",
    "OTelSpan",
    "ParsedManifest",
    "ProviderUnavailableError",
    "SQLiteStreamStateStore",
    "SSRFBlockedError",
    "SessionFanoutHub",
    "StoredJobRecord",
    "StreamDelta",
    "StreamSegment",
    "StructuredErrorEnvelope",
    "UnauthorizedError",
    "ValidationError",
    "VectorClock",
    "compute_audit_checksum",
    "create_hls_dash_app",
    "decrypt_segment_envelope",
    "derive_keystream",
    "encrypt_segment_envelope",
    "hls_dash_encrypted_stream_assembler_adapter",
    "hls_dash_encrypted_stream_assembler_schema",
    "hls_dash_encrypted_stream_assembler_service",
    "parse_dash_manifest",
    "parse_hls_manifest",
    "parse_manifest",
    "validate_safe_url",
]
