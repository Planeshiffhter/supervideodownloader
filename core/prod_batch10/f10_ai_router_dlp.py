"""R13-F10: R38 Unified AI Router & DLP Guardrails (Pareto cost-latency-quality routing, PII/secret DLP redaction & blocking, offline local fallback, HMAC traces)."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from core.prod_batch10.repositories import (
    Batch10SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
)

FEATURE_ID = "R13-F10"
EVENT_TYPE = "com.aether.r13.r38_unified_ai_router_dlp_guardrails.v1"
EVENT_SOURCE = "/supervideodownloader/r13-f10/r38-unified-ai-router-dlp-guardrails"

DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
)


def _scan_and_redact_dlp(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []
    sanitized = text
    for label, pattern in DLP_PATTERNS:
        if pattern.search(sanitized):
            findings.append(label)
            sanitized = pattern.sub(f"[REDACTED:{label.upper()}]", sanitized)
    return sanitized, findings


def _pareto_score(cost_usd: float, latency_ms: float, quality: float) -> float:
    """Pareto efficiency score balancing quality against latency and cost."""
    denom = max(0.01, (cost_usd * 50.0) + (latency_ms / 250.0))
    return round(quality / denom, 6)


class UnifiedAiRouterDlpService:
    """Live SQLite service for R13-F10 R38 Unified AI Router & DLP Guardrails."""

    def __init__(self, db: Batch10SqliteDatabase) -> None:
        self.db = db

    def create_router(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        router_name: str,
        candidates: list[dict[str, Any]] | None = None,
        dlp_mode: str = "redact",
        fallback_model: str = "local-qwen3.5-4b",
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        cleaned_name = router_name.strip()
        if not cleaned_name:
            raise DomainValidationError("router_name must be a non-empty string.")
        if dlp_mode not in {"redact", "block"}:
            raise DomainValidationError("dlp_mode must be 'redact' or 'block'.")
        cleaned_fallback = fallback_model.strip()
        if not cleaned_fallback:
            raise DomainValidationError("fallback_model must be a non-empty string.")

        model_candidates = candidates or [
            {
                "model": "qwen3.5-4b-local",
                "cost_usd": 0.0001,
                "latency_ms": 45.0,
                "quality": 0.88,
            },
            {
                "model": "r38-balanced-l4",
                "cost_usd": 0.0020,
                "latency_ms": 110.0,
                "quality": 0.94,
            },
            {
                "model": "r38-frontier-pro",
                "cost_usd": 0.0150,
                "latency_ms": 280.0,
                "quality": 0.98,
            },
        ]
        validated: list[dict[str, Any]] = []
        for c in model_candidates:
            name = str(c.get("model", "")).strip()
            cost = float(c.get("cost_usd", 0.0))
            lat = float(c.get("latency_ms", 0.0))
            qual = float(c.get("quality", 0.0))
            if not name or cost < 0 or lat <= 0 or not (0.0 < qual <= 1.0):
                raise DomainValidationError(
                    "Each candidate requires model, cost_usd>=0, latency_ms>0, and 0<quality<=1."
                )
            validated.append(
                {"model": name, "cost_usd": cost, "latency_ms": lat, "quality": qual}
            )

        req_payload = {
            "router_name": cleaned_name,
            "candidates": validated,
            "dlp_mode": dlp_mode,
            "fallback_model": cleaned_fallback,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f10:create_router",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        now = utc_now_iso()
        router_id = f"f10_rtr_{secrets.token_hex(8)}"
        audit_checksum = sha256_hex(
            f"{router_id}|{tenant_id}|{cleaned_name}|{dlp_mode}|{canonical_json(validated)}".encode()
        )
        payload_obj = {"contract": "contracts.ai.router.openai.v1", "own_id": "OWN-04"}

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO supervideodownloader_ai_routing_traces_f10
                (id, tenant_id, idempotency_key, router_name, candidates_json,
                 dlp_mode, fallback_model, status, payload_json, audit_checksum,
                 version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    router_id,
                    tenant_id,
                    idempotency_key,
                    cleaned_name,
                    canonical_json(validated),
                    dlp_mode,
                    cleaned_fallback,
                    canonical_json(payload_obj),
                    audit_checksum,
                    now,
                    now,
                ),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=router_id,
            operation="create_router",
        )
        event = self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=router_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "id": router_id,
                "dlp_mode": dlp_mode,
                "candidate_count": len(validated),
            },
        )
        result = self.get_router(tenant_id=tenant_id, router_id=router_id)
        result["cloudevent_id"] = event["id"]
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f10:create_router",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def list_routers(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_ai_routing_traces_f10
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_row(r) for r in rows]

    def get_router(self, *, tenant_id: str, router_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ai_routing_traces_f10
                WHERE id = ? AND tenant_id = ?
                """,
                (router_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"AI router '{router_id}' not found.")
            events = conn.execute(
                """
                SELECT * FROM svd_b10_f10_dlp_events
                WHERE router_id = ? AND tenant_id = ?
                ORDER BY created_at DESC
                """,
                (router_id, tenant_id),
            ).fetchall()
        item = self._serialize_row(row)
        item["dlp_events"] = [dict(e) for e in events]
        return item

    def route_prompt(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        router_id: str,
        prompt_text: str,
        min_quality: float = 0.85,
        simulate_r38_offline: bool = False,
    ) -> dict[str, Any]:
        """Run DLP guardrail scan + Pareto routing (or deterministic local fallback) and record HMAC trace."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        if not prompt_text or not isinstance(prompt_text, str):
            raise DomainValidationError("prompt_text must be a non-empty string.")

        router = self.get_router(tenant_id=tenant_id, router_id=router_id)
        sanitized_prompt, findings = _scan_and_redact_dlp(prompt_text)
        blocked = bool(findings and router["dlp_mode"] == "block")

        if simulate_r38_offline:
            selected_model = str(router["fallback_model"])
            best_score = 0.0
            fallback_used = True
        else:
            eligible = [
                c
                for c in router["candidates"]
                if float(c["quality"]) >= float(min_quality)
            ] or router["candidates"]
            scored = [
                (
                    _pareto_score(
                        float(c["cost_usd"]),
                        float(c["latency_ms"]),
                        float(c["quality"]),
                    ),
                    c,
                )
                for c in eligible
            ]
            best_score, best_candidate = max(scored, key=lambda pair: pair[0])
            selected_model = str(best_candidate["model"])
            fallback_used = False

        now = utc_now_iso()
        trace_id = f"f10_tr_{secrets.token_hex(8)}"
        sanitized_sha = sha256_hex(sanitized_prompt.encode())
        trace_hmac = hmac_sha256_hex(
            self.db.signing_secret,
            f"{trace_id}|{router_id}|{tenant_id}|{selected_model}|{sanitized_sha}|{int(blocked)}",
        )

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b10_f10_dlp_events
                (trace_id, router_id, tenant_id, selected_model, pareto_score,
                 dlp_findings_json, sanitized_prompt_sha256, blocked, trace_hmac, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace_id,
                    router_id,
                    tenant_id,
                    selected_model,
                    float(best_score),
                    canonical_json(findings),
                    sanitized_sha,
                    1 if blocked else 0,
                    trace_hmac,
                    now,
                ),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=router_id,
            operation="route_prompt",
            metadata={
                "selected_model": selected_model,
                "dlp_findings": findings,
                "blocked": blocked,
            },
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=router_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "trace_id": trace_id,
                "selected_model": selected_model,
                "dlp_findings": findings,
                "blocked": blocked,
                "degraded_fallback_used": fallback_used,
            },
        )
        if blocked:
            raise DomainValidationError(
                f"Prompt blocked by DLP guardrail ({findings}).",
                code="DLP_BLOCKED",
            )
        return {
            "trace_id": trace_id,
            "router_id": router_id,
            "selected_model": selected_model,
            "pareto_score": float(best_score),
            "dlp_findings": findings,
            "sanitized_prompt": sanitized_prompt,
            "sanitized_prompt_sha256": sanitized_sha,
            "degraded_fallback_used": fallback_used,
            "trace_hmac": trace_hmac,
            "created_at": now,
        }

    def update_router(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        router_id: str,
        expected_version: int,
        dlp_mode: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_ai_routing_traces_f10
                WHERE id = ? AND tenant_id = ?
                """,
                (router_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"AI router '{router_id}' not found.")
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for router '{router_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            new_mode = dlp_mode if dlp_mode is not None else str(row["dlp_mode"])
            if new_mode not in {"redact", "block"}:
                raise DomainValidationError("dlp_mode must be 'redact' or 'block'.")
            new_status = status if status is not None else str(row["status"])
            if new_status not in {"active", "paused"}:
                raise DomainValidationError("status must be 'active' or 'paused'.")
            new_checksum = sha256_hex(
                f"{router_id}|{tenant_id}|{row['audit_checksum']}|{new_mode}|{new_status}|{current_ver + 1}".encode()
            )
            conn.execute(
                """
                UPDATE supervideodownloader_ai_routing_traces_f10
                SET dlp_mode = ?, status = ?, audit_checksum = ?,
                    version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_mode,
                    new_status,
                    new_checksum,
                    now,
                    router_id,
                    tenant_id,
                    expected_version,
                ),
            )
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=router_id,
            operation="update_router",
        )
        return self.get_router(tenant_id=tenant_id, router_id=router_id)

    def delete_router(
        self, *, tenant_id: str, actor_id: str, router_id: str
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM supervideodownloader_ai_routing_traces_f10
                WHERE id = ? AND tenant_id = ?
                """,
                (router_id, tenant_id),
            )
            if cur.rowcount == 0:
                raise ResourceNotFoundError(f"AI router '{router_id}' not found.")
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=router_id,
            operation="delete_router",
        )
        self.db.emit_cloudevent(
            event_type=EVENT_TYPE,
            source=EVENT_SOURCE,
            subject=router_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"id": router_id, "deleted": True},
        )
        return {"deleted": True, "id": router_id}

    @staticmethod
    def _serialize_row(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "router_name": row["router_name"],
            "candidates": json.loads(row["candidates_json"]),
            "dlp_mode": row["dlp_mode"],
            "fallback_model": row["fallback_model"],
            "status": row["status"],
            "payload": json.loads(row["payload_json"]),
            "audit_checksum": row["audit_checksum"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
