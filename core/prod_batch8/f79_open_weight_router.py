"""R13-F79: Open-Weight AI Model Research & Unit Economics Router.

Provides tenant-scoped commercial-safe model catalog seeding, strict license
and model-name quarantine enforcement, unit-economics workload routing with
HMAC-SHA256 signed decisions, optimistic locking, idempotency, rate limiting,
circuit breaking, immutable usage ledger entries, CloudEvents 1.0 emission,
and hard cascading deletion.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch8.repositories import (
    Batch8SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F79"
EVENT_SOURCE = "/svd/batch8/r13-f79"

COMMERCIAL_SAFE_LICENSES: frozenset[str] = frozenset(
    {"Apache-2.0", "MIT", "BSD-3-Clause", "BSD-2-Clause", "ISC"}
)

QUARANTINED_MODEL_NAMES: tuple[str, ...] = (
    "jinaclip-v2",
    "jina reranker v3.5",
    "timesfm 3.0",
)

VALID_DEPLOYMENT_TIERS: frozenset[str] = frozenset(
    {"desktop_cpu", "balanced_cloud_l4", "enterprise_a40"}
)

VALID_COMBO_PROFILES: frozenset[str] = frozenset(
    {"desktop_cpu", "balanced_cloud_l4", "enterprise_a40"}
)

DEFAULT_COMMERCIAL_MATRIX: tuple[dict[str, Any], ...] = (
    {
        "model_name": "Qwen3.5-4B",
        "modality": "Metadata/Manifest SLM",
        "params_label": "4B",
        "weight_license": "Apache-2.0",
        "vram_profile": "CPU / 4 GB GGUF",
        "deployment_tier": "desktop_cpu",
        "cost_per_1k_transfers_usd": 0.0,
    },
    {
        "model_name": "SigLIP-2 Base",
        "modality": "Multimodal Embed",
        "params_label": "93M",
        "weight_license": "Apache-2.0",
        "vram_profile": "CPU / 2 GB ONNX",
        "deployment_tier": "desktop_cpu",
        "cost_per_1k_transfers_usd": 0.0,
    },
    {
        "model_name": "SigLIP-2 SO400M",
        "modality": "Multimodal Embed",
        "params_label": "400M",
        "weight_license": "Apache-2.0",
        "vram_profile": "L4 / 4 GB ONNX FP16",
        "deployment_tier": "balanced_cloud_l4",
        "cost_per_1k_transfers_usd": 0.06,
    },
    {
        "model_name": "Whisper-tiny",
        "modality": "Micro Audio Indexer",
        "params_label": "39M",
        "weight_license": "MIT",
        "vram_profile": "CPU / <1 GB",
        "deployment_tier": "desktop_cpu",
        "cost_per_1k_transfers_usd": 0.0,
    },
    {
        "model_name": "Moonshine-tiny",
        "modality": "Micro Audio Indexer",
        "params_label": "27M",
        "weight_license": "MIT",
        "vram_profile": "CPU / <1 GB",
        "deployment_tier": "desktop_cpu",
        "cost_per_1k_transfers_usd": 0.0,
    },
    {
        "model_name": "Toto 2.0 22M",
        "modality": "Telemetry TS SLM",
        "params_label": "22M",
        "weight_license": "Apache-2.0",
        "vram_profile": "CPU / <1 GB ONNX",
        "deployment_tier": "desktop_cpu",
        "cost_per_1k_transfers_usd": 0.0,
    },
    {
        "model_name": "Qwen3-Embedding-0.6B",
        "modality": "Local Text Embed",
        "params_label": "596M",
        "weight_license": "Apache-2.0",
        "vram_profile": "CPU / 2 GB ONNX",
        "deployment_tier": "balanced_cloud_l4",
        "cost_per_1k_transfers_usd": 0.05,
    },
)

_NON_COMMERCIAL_TOKEN_RE = re.compile(r"\bnc\b", re.IGNORECASE)


def _require_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DomainValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _evaluate_quarantine(
    *, model_name: str, weight_license: str
) -> tuple[bool, str | None]:
    """Enforce commercial-safe model and weight-license quarantine policy."""
    name_lower = model_name.strip().lower()
    for blocked in QUARANTINED_MODEL_NAMES:
        if blocked in name_lower:
            return (
                False,
                f"Model '{model_name}' is on the mandatory commercial quarantine list.",
            )

    lic_clean = weight_license.strip()
    lic_lower = lic_clean.lower()
    if (
        "cc by-nc" in lic_lower
        or "non-commercial" in lic_lower
        or _NON_COMMERCIAL_TOKEN_RE.search(lic_clean) is not None
    ):
        return (
            False,
            f"Weight license '{lic_clean}' is non-commercial and quarantined.",
        )

    if lic_clean not in COMMERCIAL_SAFE_LICENSES:
        return (
            False,
            f"Weight license '{lic_clean}' is not in the approved commercial-safe set.",
        )

    return True, None


def _row_to_model(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "model_id": row["model_id"],
        "tenant_id": row["tenant_id"],
        "model_name": row["model_name"],
        "modality": row["modality"],
        "params_label": row["params_label"],
        "weight_license": row["weight_license"],
        "vram_profile": row["vram_profile"],
        "deployment_tier": row["deployment_tier"],
        "cost_per_1k_transfers_usd": float(row["cost_per_1k_transfers_usd"]),
        "commercial_allowed": bool(row["commercial_allowed"]),
        "quarantine_reason": row["quarantine_reason"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_decision(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "decision_id": row["decision_id"],
        "model_id": row["model_id"],
        "tenant_id": row["tenant_id"],
        "combo_profile": row["combo_profile"],
        "workload_transfers": int(row["workload_transfers"]),
        "estimated_cost_usd": float(row["estimated_cost_usd"]),
        "gross_margin_pct": float(row["gross_margin_pct"]),
        "signature_hmac": row["signature_hmac"],
        "created_at": row["created_at"],
    }


class OpenWeightRouterService:
    """Service layer for R13-F79 Open-Weight AI Model Research & Unit Economics Router."""

    def __init__(self, db: Batch8SqliteDatabase) -> None:
        self.db = db

    def _guard_tenant(self, tenant_id: str) -> str:
        cleaned = _require_non_empty(tenant_id, "tenant_id")
        self.db.circuit_breaker.check(cleaned)
        self.db.rate_limiter.consume(cleaned)
        return cleaned

    def _insert_model_record(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        model_name: str,
        modality: str,
        params_label: str,
        weight_license: str,
        vram_profile: str,
        deployment_tier: str,
        cost_per_1k_transfers_usd: float,
    ) -> dict[str, Any]:
        commercial_allowed, quarantine_reason = _evaluate_quarantine(
            model_name=model_name,
            weight_license=weight_license,
        )
        model_id = f"mdl_{secrets.token_hex(10)}"
        now = utc_now_iso()

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b8_f79_model_catalog (
                    model_id, tenant_id, model_name, modality, params_label,
                    weight_license, vram_profile, deployment_tier,
                    cost_per_1k_transfers_usd, commercial_allowed,
                    quarantine_reason, version, created_at, updated_at, deleted_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)
                """,
                (
                    model_id,
                    tenant_id,
                    model_name,
                    modality,
                    params_label,
                    weight_license,
                    vram_profile,
                    deployment_tier,
                    float(cost_per_1k_transfers_usd),
                    1 if commercial_allowed else 0,
                    quarantine_reason,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b8_f79_model_catalog WHERE model_id = ? AND tenant_id = ?",
                (model_id, tenant_id),
            ).fetchone()

        assert row is not None
        model = _row_to_model(row)

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=model_id,
            operation="register_model",
            units=1.0,
            unit_kind="models",
            cost_usd=0.0,
            metadata={
                "model_name": model_name,
                "commercial_allowed": commercial_allowed,
                "deployment_tier": deployment_tier,
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.b8.f79.model.registered",
            source=EVENT_SOURCE,
            subject=model_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "model_id": model_id,
                "model_name": model_name,
                "weight_license": weight_license,
                "commercial_allowed": commercial_allowed,
                "quarantine_reason": quarantine_reason,
                "deployment_tier": deployment_tier,
            },
        )
        return model

    def seed_default_matrix(
        self, *, tenant_id: str, actor_id: str
    ) -> list[dict[str, Any]]:
        """Idempotently register the 7 audited commercial-safe models for a tenant."""
        tenant = self._guard_tenant(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")

        with self.db.connect() as conn:
            existing_rows = conn.execute(
                """
                SELECT * FROM svd_b8_f79_model_catalog
                WHERE tenant_id = ? AND deleted_at IS NULL
                """,
                (tenant,),
            ).fetchall()
        existing_by_name = {
            row["model_name"].strip().lower(): _row_to_model(row)
            for row in existing_rows
        }

        seeded: list[dict[str, Any]] = []
        for spec in DEFAULT_COMMERCIAL_MATRIX:
            key = str(spec["model_name"]).strip().lower()
            if key in existing_by_name:
                seeded.append(existing_by_name[key])
                continue
            created = self._insert_model_record(
                tenant_id=tenant,
                actor_id=actor,
                model_name=str(spec["model_name"]),
                modality=str(spec["modality"]),
                params_label=str(spec["params_label"]),
                weight_license=str(spec["weight_license"]),
                vram_profile=str(spec["vram_profile"]),
                deployment_tier=str(spec["deployment_tier"]),
                cost_per_1k_transfers_usd=float(spec["cost_per_1k_transfers_usd"]),
            )
            seeded.append(created)

        self.db.circuit_breaker.record_success(tenant)
        return seeded

    def register_model(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        model_name: str,
        modality: str,
        params_label: str,
        weight_license: str,
        vram_profile: str,
        deployment_tier: str,
        cost_per_1k_transfers_usd: float = 0.0,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Register a model in the catalog with automatic quarantine enforcement."""
        tenant = self._guard_tenant(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        clean_name = _require_non_empty(model_name, "model_name")
        clean_modality = _require_non_empty(modality, "modality")
        clean_params = _require_non_empty(params_label, "params_label")
        clean_license = _require_non_empty(weight_license, "weight_license")
        clean_vram = _require_non_empty(vram_profile, "vram_profile")
        clean_tier = _require_non_empty(deployment_tier, "deployment_tier")

        if clean_tier not in VALID_DEPLOYMENT_TIERS:
            raise DomainValidationError(
                f"Invalid deployment_tier '{clean_tier}'. Allowed: {sorted(VALID_DEPLOYMENT_TIERS)}.",
                code="INVALID_DEPLOYMENT_TIER",
            )
        if cost_per_1k_transfers_usd < 0.0:
            raise DomainValidationError(
                "cost_per_1k_transfers_usd must be >= 0.0.",
                code="INVALID_COST",
            )

        request_payload = {
            "model_name": clean_name,
            "modality": clean_modality,
            "params_label": clean_params,
            "weight_license": clean_license,
            "vram_profile": clean_vram,
            "deployment_tier": clean_tier,
            "cost_per_1k_transfers_usd": float(cost_per_1k_transfers_usd),
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant,
            scope="f79:register_model",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        model = self._insert_model_record(
            tenant_id=tenant,
            actor_id=actor,
            model_name=clean_name,
            modality=clean_modality,
            params_label=clean_params,
            weight_license=clean_license,
            vram_profile=clean_vram,
            deployment_tier=clean_tier,
            cost_per_1k_transfers_usd=float(cost_per_1k_transfers_usd),
        )
        self.db.save_idempotency(
            tenant_id=tenant,
            scope="f79:register_model",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=model,
        )
        self.db.circuit_breaker.record_success(tenant)
        return 201, model

    def list_models(
        self, *, tenant_id: str, include_quarantined: bool = True
    ) -> list[dict[str, Any]]:
        """List non-deleted models for the tenant."""
        tenant = self._guard_tenant(tenant_id)
        query = (
            "SELECT * FROM svd_b8_f79_model_catalog "
            "WHERE tenant_id = ? AND deleted_at IS NULL"
        )
        params: list[Any] = [tenant]
        if not include_quarantined:
            query += " AND commercial_allowed = 1"
        query += " ORDER BY created_at ASC, model_name ASC"

        with self.db.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        self.db.circuit_breaker.record_success(tenant)
        return [_row_to_model(row) for row in rows]

    def get_model(self, *, tenant_id: str, model_id: str) -> dict[str, Any]:
        """Fetch a single model along with its routing decision history."""
        tenant = self._guard_tenant(tenant_id)
        clean_id = _require_non_empty(model_id, "model_id")

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f79_model_catalog
                WHERE model_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (clean_id, tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Model '{clean_id}' not found for tenant '{tenant}'."
                )
            decision_rows = conn.execute(
                """
                SELECT * FROM svd_b8_f79_routing_decisions
                WHERE model_id = ? AND tenant_id = ?
                ORDER BY created_at DESC, decision_id DESC
                """,
                (clean_id, tenant),
            ).fetchall()

        model = _row_to_model(row)
        model["routing_decisions"] = [_row_to_decision(d) for d in decision_rows]
        self.db.circuit_breaker.record_success(tenant)
        return model

    def update_model(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        model_id: str,
        expected_version: int,
        cost_per_1k_transfers_usd: float | None = None,
        deployment_tier: str | None = None,
        vram_profile: str | None = None,
    ) -> dict[str, Any]:
        """Update mutable model metadata with optimistic locking (HTTP 409 on stale version)."""
        tenant = self._guard_tenant(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        clean_id = _require_non_empty(model_id, "model_id")

        if cost_per_1k_transfers_usd is not None and cost_per_1k_transfers_usd < 0.0:
            raise DomainValidationError(
                "cost_per_1k_transfers_usd must be >= 0.0.",
                code="INVALID_COST",
            )
        if (
            deployment_tier is not None
            and deployment_tier.strip() not in VALID_DEPLOYMENT_TIERS
        ):
            raise DomainValidationError(
                f"Invalid deployment_tier '{deployment_tier}'. Allowed: {sorted(VALID_DEPLOYMENT_TIERS)}.",
                code="INVALID_DEPLOYMENT_TIER",
            )
        clean_vram: str | None = None
        if vram_profile is not None:
            clean_vram = _require_non_empty(vram_profile, "vram_profile")

        now = utc_now_iso()
        with self.db.connect() as conn:
            current = conn.execute(
                """
                SELECT * FROM svd_b8_f79_model_catalog
                WHERE model_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (clean_id, tenant),
            ).fetchone()
            if current is None:
                raise ResourceNotFoundError(
                    f"Model '{clean_id}' not found for tenant '{tenant}'."
                )
            if int(current["version"]) != expected_version:
                raise OptimisticLockError(
                    f"Stale expected_version {expected_version} for model '{clean_id}'.",
                    current_version=int(current["version"]),
                )

            new_cost = (
                float(cost_per_1k_transfers_usd)
                if cost_per_1k_transfers_usd is not None
                else float(current["cost_per_1k_transfers_usd"])
            )
            new_tier = (
                deployment_tier.strip()
                if deployment_tier is not None
                else str(current["deployment_tier"])
            )
            new_vram = (
                clean_vram if clean_vram is not None else str(current["vram_profile"])
            )

            cursor = conn.execute(
                """
                UPDATE svd_b8_f79_model_catalog
                SET cost_per_1k_transfers_usd = ?,
                    deployment_tier = ?,
                    vram_profile = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE model_id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL
                """,
                (new_cost, new_tier, new_vram, now, clean_id, tenant, expected_version),
            )
            if cursor.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b8_f79_model_catalog
                    WHERE model_id = ? AND tenant_id = ? AND deleted_at IS NULL
                    """,
                    (clean_id, tenant),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"Model '{clean_id}' not found for tenant '{tenant}'."
                    )
                raise OptimisticLockError(
                    f"Stale expected_version {expected_version} for model '{clean_id}'.",
                    current_version=int(latest["version"]),
                )

            updated_row = conn.execute(
                "SELECT * FROM svd_b8_f79_model_catalog WHERE model_id = ? AND tenant_id = ?",
                (clean_id, tenant),
            ).fetchone()

        assert updated_row is not None
        updated = _row_to_model(updated_row)

        self.db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=clean_id,
            operation="update_model",
            units=1.0,
            unit_kind="updates",
            cost_usd=0.0,
            metadata={"new_version": updated["version"]},
        )
        self.db.emit_cloudevent(
            event_type="svd.b8.f79.model.updated",
            source=EVENT_SOURCE,
            subject=clean_id,
            tenant_id=tenant,
            actor_id=actor,
            data={
                "model_id": clean_id,
                "version": updated["version"],
                "cost_per_1k_transfers_usd": updated["cost_per_1k_transfers_usd"],
                "deployment_tier": updated["deployment_tier"],
                "vram_profile": updated["vram_profile"],
            },
        )
        self.db.circuit_breaker.record_success(tenant)
        return updated

    def route_workload(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        model_id: str,
        combo_profile: str,
        workload_transfers: int,
        tier_revenue_usd: float = 12.0,
    ) -> dict[str, Any]:
        """Compute unit economics, sign routing decision with HMAC-SHA256, and persist."""
        tenant = self._guard_tenant(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        clean_id = _require_non_empty(model_id, "model_id")
        clean_profile = _require_non_empty(combo_profile, "combo_profile")

        if clean_profile not in VALID_COMBO_PROFILES:
            raise DomainValidationError(
                f"Invalid combo_profile '{clean_profile}'. Allowed: {sorted(VALID_COMBO_PROFILES)}.",
                code="INVALID_COMBO_PROFILE",
            )
        if (
            not isinstance(workload_transfers, int)
            or isinstance(workload_transfers, bool)
            or workload_transfers <= 0
        ):
            raise DomainValidationError(
                "workload_transfers must be a positive integer.",
                code="INVALID_WORKLOAD_TRANSFERS",
            )
        if tier_revenue_usd <= 0.0:
            raise DomainValidationError(
                "tier_revenue_usd must be > 0.0.",
                code="INVALID_TIER_REVENUE",
            )

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f79_model_catalog
                WHERE model_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (clean_id, tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Model '{clean_id}' not found for tenant '{tenant}'."
                )
            if not bool(row["commercial_allowed"]):
                raise DomainValidationError(
                    f"Model '{row['model_name']}' is quarantined and blocked from commercial routing: "
                    f"{row['quarantine_reason']}",
                    code="QUARANTINED_MODEL",
                )

            if clean_profile == "desktop_cpu":
                estimated_cost_usd = 0.0
            else:
                estimated_cost_usd = round(
                    float(row["cost_per_1k_transfers_usd"])
                    * (workload_transfers / 1000.0),
                    6,
                )

            gross_margin_pct = round(
                (
                    (float(tier_revenue_usd) - estimated_cost_usd)
                    / float(tier_revenue_usd)
                )
                * 100.0,
                2,
            )

            decision_id = f"dec_{secrets.token_hex(10)}"
            created_at = utc_now_iso()
            sig_payload = (
                f"{decision_id}|{tenant}|{clean_id}|{clean_profile}|"
                f"{workload_transfers}|{estimated_cost_usd:.6f}|"
                f"{gross_margin_pct:.2f}|{created_at}"
            )
            signature_hmac = hmac_sha256_hex(self.db.signing_secret, sig_payload)

            conn.execute(
                """
                INSERT INTO svd_b8_f79_routing_decisions (
                    decision_id, model_id, tenant_id, combo_profile,
                    workload_transfers, estimated_cost_usd, gross_margin_pct,
                    signature_hmac, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    clean_id,
                    tenant,
                    clean_profile,
                    workload_transfers,
                    estimated_cost_usd,
                    gross_margin_pct,
                    signature_hmac,
                    created_at,
                ),
            )

        decision = {
            "decision_id": decision_id,
            "model_id": clean_id,
            "tenant_id": tenant,
            "model_name": str(row["model_name"]),
            "combo_profile": clean_profile,
            "workload_transfers": workload_transfers,
            "tier_revenue_usd": float(tier_revenue_usd),
            "estimated_cost_usd": estimated_cost_usd,
            "gross_margin_pct": gross_margin_pct,
            "signature_hmac": signature_hmac,
            "created_at": created_at,
        }

        self.db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=decision_id,
            operation="route_workload",
            units=float(workload_transfers),
            unit_kind="transfers",
            cost_usd=estimated_cost_usd,
            metadata={
                "model_id": clean_id,
                "combo_profile": clean_profile,
                "gross_margin_pct": gross_margin_pct,
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.b8.f79.workload.routed",
            source=EVENT_SOURCE,
            subject=decision_id,
            tenant_id=tenant,
            actor_id=actor,
            data={
                "decision_id": decision_id,
                "model_id": clean_id,
                "combo_profile": clean_profile,
                "workload_transfers": workload_transfers,
                "estimated_cost_usd": estimated_cost_usd,
                "gross_margin_pct": gross_margin_pct,
                "signature_hmac": signature_hmac,
            },
        )
        self.db.circuit_breaker.record_success(tenant)
        return decision

    def delete_model(
        self, *, tenant_id: str, actor_id: str, model_id: str
    ) -> dict[str, Any]:
        """Hard cascading delete of a model and all associated routing decisions."""
        tenant = self._guard_tenant(tenant_id)
        actor = _require_non_empty(actor_id, "actor_id")
        clean_id = _require_non_empty(model_id, "model_id")

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT model_id FROM svd_b8_f79_model_catalog
                WHERE model_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (clean_id, tenant),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Model '{clean_id}' not found for tenant '{tenant}'."
                )

            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM svd_b8_f79_routing_decisions
                WHERE model_id = ? AND tenant_id = ?
                """,
                (clean_id, tenant),
            ).fetchone()
            cascaded_decisions = int(count_row["cnt"]) if count_row is not None else 0

            conn.execute(
                "DELETE FROM svd_b8_f79_model_catalog WHERE model_id = ? AND tenant_id = ?",
                (clean_id, tenant),
            )

        self.db.record_usage(
            tenant_id=tenant,
            actor_id=actor,
            feature_id=FEATURE_ID,
            resource_id=clean_id,
            operation="delete_model",
            units=1.0,
            unit_kind="deletes",
            cost_usd=0.0,
            metadata={"cascaded_decisions": cascaded_decisions},
        )
        self.db.emit_cloudevent(
            event_type="svd.b8.f79.model.deleted",
            source=EVENT_SOURCE,
            subject=clean_id,
            tenant_id=tenant,
            actor_id=actor,
            data={
                "model_id": clean_id,
                "cascaded_decisions": cascaded_decisions,
            },
        )
        self.db.circuit_breaker.record_success(tenant)
        return {
            "deleted": True,
            "model_id": clean_id,
            "tenant_id": tenant,
            "cascaded_decisions": cascaded_decisions,
        }
