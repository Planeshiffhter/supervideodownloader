"""F31 draft release metadata: digest-pinned values and local integrity checks."""

from __future__ import annotations

import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from core.prod_batch15.f31_local_oci import verify_layout
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    hmac_sha256_hex,
    utc_now_iso,
    verify_hmac_sha256,
)

FEATURE_CODE = "R13-F31"
CLOUDEVENT_TYPE = "com.aether.r13.air_gapped_sovereign_docker_helm_bundle.v1"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62})")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
REF = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*"
)


def _normalize_images(images):
    if not isinstance(images, list) or not 1 <= len(images) <= 64:
        raise DomainValidationError("Expected 1–64 image components.")
    result = {}
    for image in images:
        if not isinstance(image, dict):
            raise DomainValidationError("Invalid image component.")
        component, ref, digest = (
            image.get(key) for key in ("component_name", "image_ref", "digest_sha256")
        )
        if (
            not all(isinstance(x, str) for x in (component, ref, digest))
            or not NAME.fullmatch(component)
            or not DIGEST_RE.fullmatch(digest)
            or len(ref) > 512
        ):
            raise DomainValidationError("Invalid image component or digest.")
        repository, sep, embedded = ref.partition("@")
        if (
            (sep and embedded != digest)
            or not REF.fullmatch(repository)
            or "." not in repository.split("/")[0].split(":")[0]
            and ":" not in repository.split("/")[0]
        ):
            raise DomainValidationError(
                "Use an explicit registry repository with a matching digest."
            )
        if component in result:
            raise DomainValidationError("Duplicate image component.")
        result[component] = {"ref": repository + "@" + digest, "digest": digest}
    return result


def _values(tag, chart, air_gapped, images):
    # JSON is a YAML-compatible representation; do not interpolate text into YAML.
    return (
        canonical_json(
            {
                "releaseTag": tag,
                "chartVersion": chart,
                "airGapped": air_gapped,
                "images": images,
            }
        )
        + "\n"
    )


def _attestation_message(doc):
    return canonical_json(
        {
            "purpose": "f31-release-draft-v2",
            **{
                key: doc[key]
                for key in (
                    "release_id",
                    "tenant_id",
                    "actor_id",
                    "release_tag",
                    "chart_version",
                    "air_gapped",
                    "helm_values_yaml",
                    "status",
                    "version",
                )
            },
        }
    )


class SovereignDeployBundleService:
    """Catalog of proposed deployment plans, not a deployment authority."""

    def __init__(self, db: Batch15SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_release(row):
        doc = dict(row)
        doc["air_gapped"] = (
            bool(doc["air_gapped"]) if doc["air_gapped"] in (0, 1) else None
        )
        doc["artifact_bytes_verified"] = False
        doc["release_authoritative"] = False
        return doc

    def _get(self, conn, tenant_id, release_id):
        row = conn.execute(
            "SELECT * FROM supervideodownloader_deployment_release_meta_f31 WHERE tenant_id=? AND release_id=?",
            (tenant_id, release_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Release not found.")
        doc = self._row_to_release(row)
        doc["images"] = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM supervideodownloader_release_images_f31 WHERE tenant_id=? AND release_id=? ORDER BY component_name",
                (tenant_id, release_id),
            )
        ]
        return doc

    def list_releases(self, tenant_id: str) -> list[dict[str, Any]]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return [
                self._row_to_release(row)
                for row in conn.execute(
                    "SELECT * FROM supervideodownloader_deployment_release_meta_f31 WHERE tenant_id=? ORDER BY created_at DESC",
                    (tenant_id,),
                )
            ]

    def get_release(self, tenant_id: str, release_id: str) -> dict[str, Any]:
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            return self._get(conn, tenant_id, release_id)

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
    ):
        self.db.enforce_guards(tenant_id)
        if (
            not isinstance(actor_id, str)
            or not actor_id.strip()
            or len(actor_id) > 128
            or not isinstance(release_tag, str)
            or not VERSION.fullmatch(release_tag)
            or not isinstance(chart_version, str)
            or not VERSION.fullmatch(chart_version)
            or type(air_gapped) is not bool
        ):
            raise DomainValidationError("Invalid release metadata.")
        normalized = _normalize_images(images)
        values = _values(release_tag, chart_version, air_gapped, normalized)
        payload = {"actor_id": actor_id, "values": values}
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                current = self._get(conn, tenant_id, cached[1]["release_id"])
                if current["actor_id"] != actor_id or not self._integrity(current):
                    raise ResourceNotFoundError("Release not found or no longer valid.")
                return cached[0], current | {"cloudevent": cached[1]["cloudevent"]}
            release_id = "rel_" + secrets.token_hex(10)
            now = utc_now_iso()
            doc = {
                "release_id": release_id,
                "tenant_id": tenant_id,
                "actor_id": actor_id,
                "release_tag": release_tag,
                "chart_version": chart_version,
                "air_gapped": air_gapped,
                "helm_values_yaml": values,
                "status": "draft",
                "version": 1,
            }
            signature = hmac_sha256_hex(
                self.db.signing_secret, _attestation_message(doc)
            )
            try:
                conn.execute(
                    """INSERT INTO supervideodownloader_deployment_release_meta_f31
                    (release_id,tenant_id,actor_id,release_tag,chart_version,air_gapped,helm_values_yaml,attestation_hmac,status,version,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,'draft',1,?,?)""",
                    (
                        release_id,
                        tenant_id,
                        actor_id,
                        release_tag,
                        chart_version,
                        int(air_gapped),
                        values,
                        signature,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Duplicate release tag or invalid release."
                ) from exc
            for component, image in sorted(normalized.items()):
                conn.execute(
                    """INSERT INTO supervideodownloader_release_images_f31
                    (image_id,release_id,tenant_id,component_name,image_ref,digest_sha256,created_at)
                    VALUES (?,?,?,?,?,?,?)""",
                    (
                        "img_" + secrets.token_hex(8),
                        release_id,
                        tenant_id,
                        component,
                        image["ref"],
                        image["digest"],
                        now,
                    ),
                )
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="create_release",
                resource_id=release_id,
                units=1,
                unit_type="draft_release",
                connection=conn,
            )
            event = self.db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=release_id,
                data={"action": "release.created", "status": "draft"},
                connection=conn,
            )
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload,
                status_code=201,
                response_payload={"release_id": release_id, "cloudevent": event},
                connection=conn,
            )
            return 201, self._get(conn, tenant_id, release_id) | {"cloudevent": event}

    def _integrity(self, doc):
        if (
            doc["status"] != "draft"
            or doc["version"] != 1
            or type(doc["air_gapped"]) is not bool
        ):
            return False
        try:
            normalized = _normalize_images(doc["images"])
            if any(
                image["image_ref"] != normalized[image["component_name"]]["ref"]
                for image in doc["images"]
            ):
                return False
            if (
                _values(
                    doc["release_tag"],
                    doc["chart_version"],
                    doc["air_gapped"],
                    normalized,
                )
                != doc["helm_values_yaml"]
            ):
                return False
            return verify_hmac_sha256(
                self.db.signing_secret,
                _attestation_message(doc),
                doc["attestation_hmac"],
            )
        except (DomainValidationError, TypeError, ValueError):
            return False

    def verify_attestation(self, tenant_id: str, release_id: str):
        doc = self.get_release(tenant_id, release_id)
        return {
            "release_id": release_id,
            "valid": self._integrity(doc),
            "artifact_bytes_verified": False,
            "release_authoritative": False,
        }

    def verify_local_release(
        self, tenant_id: str, release_id: str, layout: Path, *, expected_version: int
    ):
        doc = self.get_release(tenant_id, release_id)
        if (
            type(expected_version) is not int
            or doc["version"] != expected_version
            or not doc["air_gapped"]
            or not self._integrity(doc)
        ):
            raise DomainValidationError(
                "Release draft failed integrity, version or air-gap intent checks."
            )
        report = verify_layout(
            layout, [image["digest_sha256"] for image in doc["images"]]
        )
        if self.get_release(tenant_id, release_id) != doc:
            raise DomainValidationError("Release changed during local preflight.")
        return report | {
            "release_id": release_id,
            "version": expected_version,
            "metadata_integrity_verified": True,
        }

    def delete_release(
        self, *, tenant_id: str, actor_id: str, release_id: str, expected_version: int
    ):
        self.db.enforce_guards(tenant_id)
        if type(expected_version) is not int or expected_version < 1:
            raise DomainValidationError("Expected a positive integer version.")
        with self.db.transaction() as conn:
            doc = self._get(conn, tenant_id, release_id)
            if doc["actor_id"] != actor_id:
                raise ResourceNotFoundError("Release not found.")
            if doc["version"] != expected_version:
                raise OptimisticLockError(
                    "Release version mismatch.", current_version=doc["version"]
                )
            conn.execute(
                "DELETE FROM supervideodownloader_deployment_release_meta_f31 WHERE tenant_id=? AND release_id=?",
                (tenant_id, release_id),
            )
            self.db.append_usage_ledger(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                operation="delete_release",
                resource_id=release_id,
                units=1,
                unit_type="draft_release",
                connection=conn,
            )
            self.db.emit_cloudevent(
                tenant_id=tenant_id,
                actor_id=actor_id,
                feature_code=FEATURE_CODE,
                event_type=CLOUDEVENT_TYPE,
                subject=release_id,
                data={"action": "release.deleted"},
                connection=conn,
            )
            return {"deleted": True, "release_id": release_id}
