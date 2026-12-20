"""R13-F80: Autonomous Natural-Language AI Execution Engine (gd3-mcp RPC tools, HITL GB/domain approval gate, resumable SQLite chunk checkpoints, 1-click pause/purge)."""

from __future__ import annotations

import hmac
import json
import secrets
from typing import Any
from urllib.parse import urlparse

from core.prod_batch8.repositories import (
    Batch8SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

FEATURE_ID = "R13-F80"
EVENT_SOURCE = "/supervideodownloader/r13-f80/nl-ai-execution"

GD3_MCP_TOOLS: tuple[str, ...] = (
    "resolve_media_manifest",
    "enqueue_multi_proto_job",
    "throttle_and_route_vpn",
    "verify_checksum_and_index",
    "mirror_hf_arxiv_corpus",
)


def _parse_nl_prompt_to_tools(prompt_text: str) -> list[str]:
    """Deterministic NL intent-to-gd3-mcp tool planner."""
    lower = prompt_text.lower()
    tools: list[str] = []
    if any(
        k in lower for k in ("arxiv", "huggingface", "hf", "gguf", "corpus", "paper")
    ):
        tools.append("mirror_hf_arxiv_corpus")
    if any(
        k in lower for k in ("manifest", "csv", "hls", "playlist", "clip", "resolve")
    ):
        tools.append("resolve_media_manifest")
    if any(
        k in lower for k in ("vpn", "tunnel", "throttle", "cap", "mb/s", "kill-switch")
    ):
        tools.append("throttle_and_route_vpn")
    if any(
        k in lower
        for k in ("download", "pull", "mirror", "torrent", "enqueue", "archive")
    ):
        tools.append("enqueue_multi_proto_job")
    if any(
        k in lower
        for k in ("verify", "sha", "checksum", "index", "hash", "ocr", "notebook")
    ):
        tools.append("verify_checksum_and_index")
    if not tools:
        tools = [
            "resolve_media_manifest",
            "enqueue_multi_proto_job",
            "verify_checksum_and_index",
        ]
    return tools


class AutonomousNLExecutionService:
    """Live SQLite service for R13-F80 Autonomous Natural-Language AI Execution Engine."""

    def __init__(self, db: Batch8SqliteDatabase) -> None:
        self.db = db

    def create_plan(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        prompt_text: str,
        target_urls: list[str],
        estimated_gb: float,
        disk_cap_gb: float = 100.0,
        bandwidth_cap_mbps: float = 500.0,
        requested_tools: list[str] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        cleaned_prompt = prompt_text.strip()
        if not cleaned_prompt:
            raise DomainValidationError("prompt_text must be a non-empty string.")
        if not target_urls:
            raise DomainValidationError(
                "At least one external HTTPS target URL is required for HITL domain preview."
            )
        if estimated_gb <= 0:
            raise DomainValidationError("estimated_gb must be positive.")
        if disk_cap_gb <= 0 or bandwidth_cap_mbps <= 0:
            raise DomainValidationError(
                "disk_cap_gb and bandwidth_cap_mbps must be positive."
            )
        if estimated_gb > disk_cap_gb:
            raise DomainValidationError(
                f"Estimated download size ({estimated_gb} GB) exceeds hard disk cap ({disk_cap_gb} GB).",
                code="DISK_CAP_EXCEEDED",
            )

        validated_urls: list[str] = []
        domains: list[str] = []
        for url in target_urls:
            safe_url = validate_public_https_url(url)
            validated_urls.append(safe_url)
            host = (urlparse(safe_url).hostname or "").lower()
            if host and host not in domains:
                domains.append(host)

        if requested_tools is not None:
            if not requested_tools:
                raise DomainValidationError("requested_tools cannot be empty.")
            unknown = [t for t in requested_tools if t not in GD3_MCP_TOOLS]
            if unknown:
                raise DomainValidationError(
                    f"Unsupported gd3-mcp tools: {unknown}. Allowed: {list(GD3_MCP_TOOLS)}."
                )
            parsed_tools = list(dict.fromkeys(requested_tools))
        else:
            parsed_tools = _parse_nl_prompt_to_tools(cleaned_prompt)

        req_payload = {
            "prompt_text": cleaned_prompt,
            "target_urls": validated_urls,
            "estimated_gb": float(estimated_gb),
            "disk_cap_gb": float(disk_cap_gb),
            "bandwidth_cap_mbps": float(bandwidth_cap_mbps),
            "parsed_tools": parsed_tools,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f80:create_plan",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
        )
        if cached is not None:
            return cached

        now = utc_now_iso()
        plan_id = f"f80_plan_{secrets.token_hex(8)}"
        manifest_sig = hmac_sha256_hex(
            self.db.signing_secret,
            f"{plan_id}|{tenant_id}|{canonical_json(parsed_tools)}|{canonical_json(domains)}|{estimated_gb:.4f}",
        )

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b8_f80_nl_plans
                (plan_id, tenant_id, actor_id, prompt_text, parsed_tools_json,
                 target_domains_json, estimated_gb, disk_cap_gb, bandwidth_cap_mbps,
                 hitl_approved, hitl_approved_by, hitl_approved_at, status,
                 manifest_hmac, version, created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, 'awaiting_hitl', ?, 1, ?, ?, NULL)
                """,
                (
                    plan_id,
                    tenant_id,
                    actor_id,
                    cleaned_prompt,
                    canonical_json(parsed_tools),
                    canonical_json(domains),
                    float(estimated_gb),
                    float(disk_cap_gb),
                    float(bandwidth_cap_mbps),
                    manifest_sig,
                    now,
                    now,
                ),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=plan_id,
            operation="create_nl_plan",
            units=float(estimated_gb),
            unit_kind="gb_estimated",
            metadata={"tools": parsed_tools, "domains": domains},
        )
        event = self.db.emit_cloudevent(
            event_type="svd.r13.f80.nl_plan.created",
            source=EVENT_SOURCE,
            subject=plan_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "plan_id": plan_id,
                "tools": parsed_tools,
                "target_domains": domains,
                "estimated_gb": float(estimated_gb),
                "hitl_required": True,
            },
        )
        result = self.get_plan(tenant_id=tenant_id, plan_id=plan_id)
        result["cloudevent_id"] = event["id"]
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f80:create_plan",
            idempotency_key=idempotency_key,
            request_payload=req_payload,
            status_code=201,
            response_payload=result,
        )
        self.db.circuit_breaker.record_success(tenant_id)
        return 201, result

    def list_plans(self, *, tenant_id: str) -> list[dict[str, Any]]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b8_f80_nl_plans
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._serialize_plan_row(r) for r in rows]

    def get_plan(self, *, tenant_id: str, plan_id: str) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id, cost=0.5)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f80_nl_plans
                WHERE plan_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (plan_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"NL execution plan '{plan_id}' not found.")
            checkpoints = conn.execute(
                """
                SELECT * FROM svd_b8_f80_chunk_checkpoints
                WHERE plan_id = ? AND tenant_id = ?
                ORDER BY chunk_index ASC, updated_at ASC
                """,
                (plan_id, tenant_id),
            ).fetchall()
        item = self._serialize_plan_row(row)
        item["checkpoints"] = [dict(c) for c in checkpoints]
        return item

    def approve_hitl(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plan_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """Explicit Human-in-the-Loop approval after reviewing GB/disk impact and external domains."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f80_nl_plans
                WHERE plan_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (plan_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"NL execution plan '{plan_id}' not found.")
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for plan '{plan_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            conn.execute(
                """
                UPDATE svd_b8_f80_nl_plans
                SET hitl_approved = 1, hitl_approved_by = ?, hitl_approved_at = ?,
                    status = 'running', version = version + 1, updated_at = ?
                WHERE plan_id = ? AND tenant_id = ? AND version = ?
                """,
                (actor_id, now, now, plan_id, tenant_id, expected_version),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=plan_id,
            operation="hitl_approve",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13.f80.nl_plan.hitl_approved",
            source=EVENT_SOURCE,
            subject=plan_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"plan_id": plan_id, "approved_by": actor_id},
        )
        return self.get_plan(tenant_id=tenant_id, plan_id=plan_id)

    def record_chunk_checkpoint(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plan_id: str,
        tool_name: str,
        target_uri: str,
        chunk_index: int,
        total_chunks: int,
        bytes_transferred: int,
        chunk_sha256: str,
    ) -> dict[str, Any]:
        """Persist a resumable SQLite chunk checkpoint (blocked until HITL approved and not paused)."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)

        if tool_name not in GD3_MCP_TOOLS:
            raise DomainValidationError(f"Unknown gd3-mcp tool '{tool_name}'.")
        safe_uri = validate_public_https_url(target_uri)
        if chunk_index < 0 or total_chunks <= 0 or chunk_index >= total_chunks:
            raise DomainValidationError(
                "chunk_index must be in [0, total_chunks - 1] with positive total_chunks."
            )
        if bytes_transferred <= 0:
            raise DomainValidationError("bytes_transferred must be positive.")
        digest = chunk_sha256.strip().lower()
        if len(digest) != 64:
            raise DomainValidationError("chunk_sha256 must be a 64-char hex digest.")

        now = utc_now_iso()
        with self.db.connect() as conn:
            plan_row = conn.execute(
                """
                SELECT * FROM svd_b8_f80_nl_plans
                WHERE plan_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (plan_id, tenant_id),
            ).fetchone()
            if plan_row is None:
                raise ResourceNotFoundError(f"NL execution plan '{plan_id}' not found.")
            if not int(plan_row["hitl_approved"]):
                raise DomainValidationError(
                    "Bulk transfer execution is blocked until HITL approval is granted.",
                    code="HITL_APPROVAL_REQUIRED",
                )
            if plan_row["status"] == "paused":
                raise DomainValidationError(
                    "Cannot checkpoint chunks while execution plan is paused.",
                    code="PLAN_PAUSED",
                )
            allowed_domains = set(json.loads(plan_row["target_domains_json"]))
            host = (urlparse(safe_uri).hostname or "").lower()
            if host not in allowed_domains:
                raise DomainValidationError(
                    f"Domain '{host}' was not pre-approved in HITL egress policy.",
                    code="EGRESS_DOMAIN_NOT_APPROVED",
                )

            checkpoint_id = f"f80_chk_{secrets.token_hex(8)}"
            conn.execute(
                """
                INSERT INTO svd_b8_f80_chunk_checkpoints
                (checkpoint_id, plan_id, tenant_id, tool_name, target_uri,
                 chunk_index, total_chunks, bytes_transferred, sha256_hex, status, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'checkpointed', ?)
                """,
                (
                    checkpoint_id,
                    plan_id,
                    tenant_id,
                    tool_name,
                    safe_uri,
                    chunk_index,
                    total_chunks,
                    bytes_transferred,
                    digest,
                    now,
                ),
            )
            completed_count = conn.execute(
                """
                SELECT COUNT(DISTINCT chunk_index) FROM svd_b8_f80_chunk_checkpoints
                WHERE plan_id = ? AND tenant_id = ?
                """,
                (plan_id, tenant_id),
            ).fetchone()[0]
            if int(completed_count) >= total_chunks:
                conn.execute(
                    """
                    UPDATE svd_b8_f80_nl_plans
                    SET status = 'completed', updated_at = ?
                    WHERE plan_id = ? AND tenant_id = ?
                    """,
                    (now, plan_id, tenant_id),
                )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=plan_id,
            operation="chunk_checkpoint",
            units=float(bytes_transferred),
            unit_kind="bytes",
            metadata={"tool_name": tool_name, "chunk_index": chunk_index},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13.f80.chunk.checkpointed",
            source=EVENT_SOURCE,
            subject=plan_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "plan_id": plan_id,
                "checkpoint_id": checkpoint_id,
                "tool_name": tool_name,
                "chunk_index": chunk_index,
                "total_chunks": total_chunks,
            },
        )
        return {
            "checkpoint_id": checkpoint_id,
            "plan_id": plan_id,
            "tool_name": tool_name,
            "target_uri": safe_uri,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "bytes_transferred": bytes_transferred,
            "sha256_hex": digest,
            "status": "checkpointed",
            "updated_at": now,
        }

    def pause_plan(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plan_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        """1-click pause for an autonomous execution plan."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b8_f80_nl_plans
                WHERE plan_id = ? AND tenant_id = ? AND deleted_at IS NULL
                """,
                (plan_id, tenant_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(f"NL execution plan '{plan_id}' not found.")
            current_ver = int(row["version"])
            if current_ver != expected_version:
                raise OptimisticLockError(
                    f"Version mismatch for plan '{plan_id}': expected {expected_version}, got {current_ver}.",
                    current_version=current_ver,
                )
            conn.execute(
                """
                UPDATE svd_b8_f80_nl_plans
                SET status = 'paused', version = version + 1, updated_at = ?
                WHERE plan_id = ? AND tenant_id = ? AND version = ?
                """,
                (now, plan_id, tenant_id, expected_version),
            )

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=plan_id,
            operation="pause_nl_plan",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13.f80.nl_plan.paused",
            source=EVENT_SOURCE,
            subject=plan_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"plan_id": plan_id, "status": "paused"},
        )
        return self.get_plan(tenant_id=tenant_id, plan_id=plan_id)

    def purge_plan(
        self, *, tenant_id: str, actor_id: str, plan_id: str
    ) -> dict[str, Any]:
        """1-click purge: hard cascading delete of plan and all SQLite chunk checkpoints."""
        self.db.rate_limiter.consume(tenant_id)
        self.db.circuit_breaker.check(tenant_id)
        with self.db.connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM svd_b8_f80_nl_plans
                WHERE plan_id = ? AND tenant_id = ?
                """,
                (plan_id, tenant_id),
            )
            if cur.rowcount == 0:
                raise ResourceNotFoundError(f"NL execution plan '{plan_id}' not found.")
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=FEATURE_ID,
            resource_id=plan_id,
            operation="purge_nl_plan",
        )
        self.db.emit_cloudevent(
            event_type="svd.r13.f80.nl_plan.purged",
            source=EVENT_SOURCE,
            subject=plan_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={"plan_id": plan_id, "cascade_deleted": True},
        )
        return {"deleted": True, "purged": True, "plan_id": plan_id}

    def verify_manifest_hmac(self, *, tenant_id: str, plan_id: str) -> bool:
        plan = self.get_plan(tenant_id=tenant_id, plan_id=plan_id)
        expected = hmac_sha256_hex(
            self.db.signing_secret,
            f"{plan['plan_id']}|{plan['tenant_id']}|{canonical_json(plan['parsed_tools'])}|{canonical_json(plan['target_domains'])}|{float(plan['estimated_gb']):.4f}",
        )
        return hmac.compare_digest(plan["manifest_hmac"], expected)

    @staticmethod
    def _serialize_plan_row(row: Any) -> dict[str, Any]:
        return {
            "plan_id": row["plan_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "prompt_text": row["prompt_text"],
            "parsed_tools": json.loads(row["parsed_tools_json"]),
            "target_domains": json.loads(row["target_domains_json"]),
            "estimated_gb": float(row["estimated_gb"]),
            "disk_cap_gb": float(row["disk_cap_gb"]),
            "bandwidth_cap_mbps": float(row["bandwidth_cap_mbps"]),
            "hitl_approved": bool(row["hitl_approved"]),
            "hitl_approved_by": row["hitl_approved_by"],
            "hitl_approved_at": row["hitl_approved_at"],
            "status": row["status"],
            "manifest_hmac": row["manifest_hmac"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "available_mcp_tools": list(GD3_MCP_TOOLS),
            "digest_sha256": sha256_hex(
                f"{row['plan_id']}|{row['manifest_hmac']}".encode()
            ),
        }
