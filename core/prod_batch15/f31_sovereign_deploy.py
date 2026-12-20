"""R13-F31: Air-Gapped Sovereign Docker/Helm Bundle (Digest-Pinned OCI Images + HMAC Release Attestation)."""

from __future__ import annotations

import re
import secrets
from typing import Any

from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
    utc_now_iso,
    verify_hmac_sha256,
)

FEATURE_CODE = "R13-F31"
CLOUDEVENT_TYPE = "com.aether.r13.air_gapped_sovereign_docker_helm_bundle.v1"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class SovereignDeployBundleService:
    """Live SQLite service for R13-F31 air-gapped sovereign Docker/Helm release bundles."""

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_release(row: Any) -> dict[str, Any]:
        return {
            "release_id": row["release_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "release_tag": row["release_tag"],
            "chart_version": row["chart_version"],
            "air_gapped": bool(row["air_gapped"]),
            "helm_values_yaml": row["helm_values_yaml"],
            "attestation_hmac": row["attestation_hmac"],
            "status": row["status"],
            "version": int(row["version"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_releases(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM supervideodownloader_deployment_release_meta_f31
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_release(r) for r in rows]

    def get_release(self, tenant_id: str, release_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervideodownloader_deployment_release_meta_f31
                WHERE tenant_id = ? AND release_id = ?
                """,
                (tenant_id, release_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Sovereign release '{release_id}' not found for tenant '{tenant_id}'."
                )
            images = conn.execute(
                """
                SELECT * FROM supervideodownloader_release_images_f31
                WHERE tenant_id = ? AND release_id = ?
                ORDER BY component_name ASC
                """,
                (tenant_id, release_id),
            ).fetchall()
        doc = self._row_to_release(row)
        doc["images"] = [dict(i) for i in images]
        return doc

    def create_release(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        release_tag: str,
        chart_version: str,
        images: list[dict[str, str]],
        air_gapped: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        tag = release_tag.strip()
        chart = chart_version.strip()
        if not tag or not chart:
            raise DomainValidationError(
                "release_tag and chart_version must be non-empty."
            )
        if not isinstance(images, list) or not images:
            raise DomainValidationError("images must be a non-empty list.")

        normalized_images: list[tuple[str, str, str]] = []
        for img in images:
            comp = str(img.get("component_name", "")).strip()
            ref = str(img.get("image_ref", "")).strip()
            digest = str(img.get("digest_sha256", "")).strip().lower()
            if not comp or not ref:
                raise DomainValidationError(
                    "Each image requires component_name and image_ref."
                )
            if not DIGEST_RE.match(digest):
                raise DomainValidationError(
                    f"Image '{comp}' digest_sha256 must match sha256:<64 hex chars>."
                )
            normalized_images.append((comp, ref, digest))

        payload_fp = {
            "release_tag": tag,
            "chart_version": chart,
            "air_gapped": air_gapped,
            "images": normalized_images,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
        )
        if cached is not None:
            return cached

        yaml_lines = [
            f"releaseTag: {tag}",
            f"chartVersion: {chart}",
            f"airGapped: {'true' if air_gapped else 'false'}",
            "images:",
        ]
        for comp, ref, digest in sorted(normalized_images):
            yaml_lines.append(f"  {comp}:")
            yaml_lines.append(f"    ref: {ref}")
            yaml_lines.append(f"    digest: {digest}")
        helm_yaml = "\n".join(yaml_lines) + "\n"
        attestation = hmac_sha256_hex(
            self.db.signing_secret, f"{tenant_id}|{tag}|{chart}|{helm_yaml}"
        )

        release_id = f"rel_{secrets.token_hex(10)}"
        now = utc_now_iso()
        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO supervideodownloader_deployment_release_meta_f31 (
                        release_id, tenant_id, actor_id, release_tag, chart_version,
                        air_gapped, helm_values_yaml, attestation_hmac, status,
                        version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'staged', 1, ?, ?)
                    """,
                    (
                        release_id,
                        tenant_id,
                        actor_id,
                        tag,
                        chart,
                        1 if air_gapped else 0,
                        helm_yaml,
                        attestation,
                        now,
                        now,
                    ),
                )
                for comp, ref, digest in normalized_images:
                    conn.execute(
                        """
                        INSERT INTO supervideodownloader_release_images_f31 (
                            image_id, release_id, tenant_id, component_name,
                            image_ref, digest_sha256, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"img_{secrets.token_hex(8)}",
                            release_id,
                            tenant_id,
                            comp,
                            ref,
                            digest,
                            now,
                        ),
                    )
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise DomainValidationError(
                    f"release_tag '{tag}' already exists for tenant '{tenant_id}'.",
                    code="DUPLICATE_RELEASE",
                ) from exc
            raise

        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="create_release",
            resource_id=release_id,
            units=float(len(normalized_images)),
        )
        event = self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=release_id,
            data={"action": "release.created", "release_tag": tag},
        )
        doc = self.get_release(tenant_id, release_id)
        doc["cloudevent"] = event
        self.db.save_idempotency(
            tenant_id=tenant_id,
            feature_code=FEATURE_CODE,
            idempotency_key=idempotency_key,
            request_payload=payload_fp,
            status_code=201,
            response_payload=doc,
        )
        return 201, doc

    def verify_attestation(self, tenant_id: str, release_id: str) -> dict[str, Any]:
        doc = self.get_release(tenant_id, release_id)
        msg = f"{tenant_id}|{doc['release_tag']}|{doc['chart_version']}|{doc['helm_values_yaml']}"
        valid = verify_hmac_sha256(self.db.signing_secret, msg, doc["attestation_hmac"])
        return {"release_id": release_id, "valid": valid}

    def delete_release(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        release_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT version FROM supervideodownloader_deployment_release_meta_f31
                WHERE tenant_id = ? AND release_id = ?
                """,
                (tenant_id, release_id),
            ).fetchone()
            if row is None:
                raise ResourceNotFoundError(
                    f"Sovereign release '{release_id}' not found for tenant '{tenant_id}'."
                )
            cur_ver = int(row["version"])
            if cur_ver != expected_version:
                raise OptimisticLockError(
                    f"Release version mismatch: expected {expected_version}, got {cur_ver}.",
                    current_version=cur_ver,
                )
            conn.execute(
                """
                DELETE FROM supervideodownloader_deployment_release_meta_f31
                WHERE tenant_id = ? AND release_id = ?
                """,
                (tenant_id, release_id),
            )
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation="delete_release",
            resource_id=release_id,
            units=1.0,
        )
        return {"deleted": True, "release_id": release_id}
