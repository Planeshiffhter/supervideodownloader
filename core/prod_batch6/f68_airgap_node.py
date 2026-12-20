"""R13-F68: Air-Gapped On-Prem Transfer Node service for Batch 6."""

from __future__ import annotations

import hmac
import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F68"
EVENT_SOURCE = "/svd/r13-f68/airgap-nodes"

SUPPORTED_REGIMES = {"TPN_HIPAA", "TPN_GOLD", "HIPAA_AIRGAP", "GOV_SECRET"}
ALLOWED_NODE_STATUSES = {"active", "maintenance", "drained", "quarantined"}
BLOCKED_PUBLIC_REGISTRIES = (
    "docker.io",
    "gcr.io",
    "amazonaws.com",
    "azurecr.io",
    "ghcr.io",
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9-]+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _row_to_node(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "node_id": row["node_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "compliance_regime": row["compliance_regime"],
        "k8s_namespace": row["k8s_namespace"],
        "allow_cloud_egress": bool(row["allow_cloud_egress"]),
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_bundle(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "bundle_id": row["bundle_id"],
        "node_id": row["node_id"],
        "tenant_id": row["tenant_id"],
        "image_ref": row["image_ref"],
        "image_sha256": row["image_sha256"],
        "helm_chart_version": row["helm_chart_version"],
        "signature_hmac": row["signature_hmac"],
        "verified_at": row["verified_at"],
        "created_at": row["created_at"],
    }


def _validate_namespace(k8s_namespace: str) -> str:
    if not isinstance(k8s_namespace, str) or not _DNS_LABEL_RE.fullmatch(
        k8s_namespace.strip()
    ):
        raise DomainValidationError(
            "k8s_namespace must be a lowercase DNS label matching ^[a-z0-9-]+$.",
            code="INVALID_NAMESPACE",
        )
    return k8s_namespace.strip()


def _validate_offline_image_ref(image_ref: str) -> str:
    if not isinstance(image_ref, str) or not image_ref.strip():
        raise DomainValidationError(
            "image_ref must be a non-empty string.",
            code="INVALID_IMAGE_REF",
        )
    cleaned = image_ref.strip()
    if "/" not in cleaned:
        raise DomainValidationError(
            "Unqualified image references default to public registries and are blocked.",
            code="PUBLIC_REGISTRY_BLOCKED",
        )
    registry_host = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
    if not registry_host:
        raise DomainValidationError(
            "image_ref must specify an internal registry hostname.",
            code="PUBLIC_REGISTRY_BLOCKED",
        )
    for blocked in BLOCKED_PUBLIC_REGISTRIES:
        if registry_host == blocked or registry_host.endswith("." + blocked):
            raise DomainValidationError(
                f"Public cloud registry '{registry_host}' is blocked for air-gapped nodes.",
                code="PUBLIC_REGISTRY_BLOCKED",
            )
    return cleaned


def _validate_sha256_digest(image_sha256: str) -> str:
    if not isinstance(image_sha256, str) or not _SHA256_HEX_RE.fullmatch(image_sha256):
        raise DomainValidationError(
            "image_sha256 must be a 64-character lowercase hex SHA-256 digest.",
            code="INVALID_IMAGE_DIGEST",
        )
    return image_sha256


class AirGappedNodeService:
    """Service layer for managing air-gapped on-prem nodes, signed bundles, and drift checks."""

    def __init__(self, db: Batch6SqliteDatabase) -> None:
        self.db = db

    def _bundle_signature(
        self,
        *,
        tenant_id: str,
        node_id: str,
        image_ref: str,
        image_sha256: str,
        helm_chart_version: str,
    ) -> str:
        payload = (
            f"{tenant_id}|{node_id}|{image_ref}|{image_sha256}|{helm_chart_version}"
        )
        return hmac_sha256_hex(self.db.signing_secret, payload)

    def create_node(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        compliance_regime: str = "TPN_HIPAA",
        k8s_namespace: str = "svd-airgap",
        allow_cloud_egress: bool = False,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if allow_cloud_egress:
            raise DomainValidationError(
                "Air-gapped on-prem nodes prohibit cloud egress.",
                code="AIRGAP_EGRESS_FORBIDDEN",
            )
        if not isinstance(name, str) or not name.strip():
            raise DomainValidationError("Node name must be a non-empty string.")
        if compliance_regime not in SUPPORTED_REGIMES:
            raise DomainValidationError(
                f"Unsupported compliance_regime '{compliance_regime}'.",
                code="INVALID_COMPLIANCE_REGIME",
            )
        cleaned_name = name.strip()
        cleaned_ns = _validate_namespace(k8s_namespace)

        request_payload = {
            "name": cleaned_name,
            "compliance_regime": compliance_regime,
            "k8s_namespace": cleaned_ns,
            "allow_cloud_egress": False,
        }
        self.db.rate_limiter.consume(tenant_id)
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f68.create_node",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        node_id = f"agn_{secrets.token_hex(12)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_airgap_nodes
                (node_id, tenant_id, owner_actor_id, name, compliance_regime,
                 k8s_namespace, allow_cloud_egress, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, 'active', 1, ?, ?)
                """,
                (
                    node_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    compliance_regime,
                    cleaned_ns,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b6_airgap_nodes WHERE node_id = ? AND tenant_id = ?",
                (node_id, tenant_id),
            ).fetchone()

        result = _row_to_node(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=node_id,
            operation="create_node",
            units=1.0,
            unit_kind="nodes",
            metadata={"compliance_regime": compliance_regime},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f68.node.created",
            source=EVENT_SOURCE,
            subject=node_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f68.create_node",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=result,
        )
        return 201, result

    def list_nodes(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_airgap_nodes
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at ASC, node_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_node(row) for row in rows]

    def get_node(self, *, tenant_id: str, node_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b6_airgap_nodes
                WHERE node_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (node_id, tenant_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"Air-gapped node '{node_id}' not found for tenant."
            )
        return _row_to_node(row)

    def update_node(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        node_id: str,
        expected_version: int,
        name: str | None = None,
        k8s_namespace: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise DomainValidationError("Node name must be a non-empty string.")
        cleaned_ns = (
            _validate_namespace(k8s_namespace) if k8s_namespace is not None else None
        )
        if status is not None and status not in ALLOWED_NODE_STATUSES:
            raise DomainValidationError(
                f"Unsupported node status '{status}'.",
                code="INVALID_NODE_STATUS",
            )

        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM svd_b6_airgap_nodes
                WHERE node_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (node_id, tenant_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Air-gapped node '{node_id}' not found for tenant."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for node '{node_id}'.",
                    current_version=current_version,
                )
            new_name = name.strip() if name is not None else existing["name"]
            new_ns = cleaned_ns if cleaned_ns is not None else existing["k8s_namespace"]
            new_status = status if status is not None else existing["status"]
            now = utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE svd_b6_airgap_nodes
                SET name = ?, k8s_namespace = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE node_id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (
                    new_name,
                    new_ns,
                    new_status,
                    now,
                    node_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM svd_b6_airgap_nodes WHERE node_id = ? AND tenant_id = ?",
                    (node_id, tenant_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent update conflict for node '{node_id}'.",
                    current_version=latest_version,
                )
            updated_row = conn.execute(
                "SELECT * FROM svd_b6_airgap_nodes WHERE node_id = ? AND tenant_id = ?",
                (node_id, tenant_id),
            ).fetchone()

        result = _row_to_node(updated_row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=node_id,
            operation="update_node",
            units=1.0,
            unit_kind="ops",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f68.node.updated",
            source=EVENT_SOURCE,
            subject=node_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        return result

    def delete_node(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        node_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            existing = conn.execute(
                """
                SELECT version FROM svd_b6_airgap_nodes
                WHERE node_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (node_id, tenant_id),
            ).fetchone()
            if existing is None:
                raise ResourceNotFoundError(
                    f"Air-gapped node '{node_id}' not found for tenant."
                )
            current_version = int(existing["version"])
            if current_version != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for node '{node_id}'.",
                    current_version=current_version,
                )
            del_bundles = conn.execute(
                "DELETE FROM svd_b6_airgap_bundles WHERE node_id = ? AND tenant_id = ?",
                (node_id, tenant_id),
            )
            cursor = conn.execute(
                """
                UPDATE svd_b6_airgap_nodes
                SET status = 'deleted', deleted_at = ?,
                    version = version + 1, updated_at = ?
                WHERE node_id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (now, now, node_id, tenant_id, expected_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    "SELECT version FROM svd_b6_airgap_nodes WHERE node_id = ? AND tenant_id = ?",
                    (node_id, tenant_id),
                ).fetchone()
                latest_version = int(latest["version"]) if latest else current_version
                raise OptimisticLockError(
                    f"Concurrent delete conflict for node '{node_id}'.",
                    current_version=latest_version,
                )

        result = {
            "node_id": node_id,
            "tenant_id": tenant_id,
            "deleted": True,
            "deleted_bundles": del_bundles.rowcount,
            "version": expected_version + 1,
            "deleted_at": now,
        }
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=node_id,
            operation="delete_node",
            units=1.0,
            unit_kind="ops",
            metadata={"deleted_bundles": del_bundles.rowcount},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f68.node.deleted",
            source=EVENT_SOURCE,
            subject=node_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        return result

    def register_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        node_id: str,
        image_ref: str,
        image_sha256: str,
        helm_chart_version: str,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        cleaned_ref = _validate_offline_image_ref(image_ref)
        cleaned_sha = _validate_sha256_digest(image_sha256)
        if not isinstance(helm_chart_version, str) or not helm_chart_version.strip():
            raise DomainValidationError(
                "helm_chart_version must be a non-empty string.",
                code="INVALID_HELM_VERSION",
            )
        cleaned_chart = helm_chart_version.strip()

        # Verify parent node exists and belongs to tenant.
        self.get_node(tenant_id=tenant_id, node_id=node_id)

        signature_hmac = self._bundle_signature(
            tenant_id=tenant_id,
            node_id=node_id,
            image_ref=cleaned_ref,
            image_sha256=cleaned_sha,
            helm_chart_version=cleaned_chart,
        )
        bundle_id = f"agb_{secrets.token_hex(12)}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b6_airgap_bundles
                (bundle_id, node_id, tenant_id, image_ref, image_sha256,
                 helm_chart_version, signature_hmac, verified_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (node_id, image_ref) DO UPDATE SET
                    image_sha256 = excluded.image_sha256,
                    helm_chart_version = excluded.helm_chart_version,
                    signature_hmac = excluded.signature_hmac,
                    verified_at = excluded.verified_at
                """,
                (
                    bundle_id,
                    node_id,
                    tenant_id,
                    cleaned_ref,
                    cleaned_sha,
                    cleaned_chart,
                    signature_hmac,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM svd_b6_airgap_bundles
                WHERE node_id = ? AND tenant_id = ? AND image_ref = ?
                """,
                (node_id, tenant_id, cleaned_ref),
            ).fetchone()

        result = _row_to_bundle(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=result["bundle_id"],
            operation="register_bundle",
            units=1.0,
            unit_kind="bundles",
            metadata={"node_id": node_id, "image_ref": cleaned_ref},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f68.bundle.registered",
            source=EVENT_SOURCE,
            subject=node_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        return result

    def verify_drift(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        node_id: str,
        observed_digests: dict[str, str],
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.get_node(tenant_id=tenant_id, node_id=node_id)

        verified_at = utc_now_iso()
        drifted_images: list[str] = []
        missing_images: list[str] = []
        signature_failures: list[str] = []

        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b6_airgap_bundles
                WHERE node_id = ? AND tenant_id = ?
                ORDER BY image_ref ASC
                """,
                (node_id, tenant_id),
            ).fetchall()

            for row in rows:
                image_ref = row["image_ref"]
                stored_sha = row["image_sha256"]
                expected_sig = self._bundle_signature(
                    tenant_id=row["tenant_id"],
                    node_id=row["node_id"],
                    image_ref=image_ref,
                    image_sha256=stored_sha,
                    helm_chart_version=row["helm_chart_version"],
                )
                if not hmac.compare_digest(row["signature_hmac"], expected_sig):
                    signature_failures.append(image_ref)

                observed = observed_digests.get(image_ref)
                if observed is None:
                    missing_images.append(image_ref)
                elif not hmac.compare_digest(observed, stored_sha):
                    drifted_images.append(image_ref)

            if rows:
                conn.execute(
                    """
                    UPDATE svd_b6_airgap_bundles
                    SET verified_at = ?
                    WHERE node_id = ? AND tenant_id = ?
                    """,
                    (verified_at, node_id, tenant_id),
                )

        drift_detected = bool(drifted_images or missing_images)
        airgap_compliant = not drift_detected and not signature_failures
        result = {
            "node_id": node_id,
            "drift_detected": drift_detected,
            "verified_bundles": len(rows),
            "drifted_images": drifted_images,
            "missing_images": missing_images,
            "signature_failures": signature_failures,
            "airgap_compliant": airgap_compliant,
            "verified_at": verified_at,
        }
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=node_id,
            operation="verify_drift",
            units=float(max(1, len(rows))),
            unit_kind="checks",
            metadata={"airgap_compliant": airgap_compliant},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f68.drift.verified",
            source=EVENT_SOURCE,
            subject=node_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        return result
