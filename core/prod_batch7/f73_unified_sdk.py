"""R13-F73: Rust/Python/Node/Go Unified SDK service (Batch 7)."""

from __future__ import annotations

import re
import secrets
import sqlite3
from typing import Any

from core.prod_batch7.repositories import (
    Batch7SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    sha256_hex,
    utc_now_iso,
    validate_public_https_url,
)

SUPPORTED_LANGUAGES: set[str] = {"rust", "python", "node", "go"}

_FEATURE_ID = "R13-F73"
_EVENT_SOURCE = "urn:svd:batch7:r13-f73"
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _row_to_profile(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "profile_id": row["profile_id"],
        "tenant_id": row["tenant_id"],
        "owner_actor_id": row["owner_actor_id"],
        "name": row["name"],
        "oidc_audience": row["oidc_audience"],
        "mtls_required": bool(row["mtls_required"]),
        "grpc_endpoint": row["grpc_endpoint"],
        "status": row["status"],
        "version": int(row["version"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deleted_at": row["deleted_at"],
    }


def _row_to_contract(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "contract_id": row["contract_id"],
        "profile_id": row["profile_id"],
        "tenant_id": row["tenant_id"],
        "sdk_lang": row["sdk_lang"],
        "semver": row["semver"],
        "abi_sha256": row["abi_sha256"],
        "created_at": row["created_at"],
    }


def _normalize_language(sdk_lang: str) -> str:
    if not isinstance(sdk_lang, str) or not sdk_lang.strip():
        raise DomainValidationError(
            "sdk_lang must be a non-empty string.",
            code="UNSUPPORTED_LANGUAGE",
        )
    lang = sdk_lang.strip().lower()
    if lang not in SUPPORTED_LANGUAGES:
        allowed = ", ".join(sorted(SUPPORTED_LANGUAGES))
        raise DomainValidationError(
            f"Unsupported SDK language '{sdk_lang}'. Supported: {allowed}.",
            code="UNSUPPORTED_LANGUAGE",
        )
    return lang


def _escape_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _build_snippet(
    *,
    sdk_lang: str,
    grpc_endpoint: str,
    oidc_audience: str,
    asset_uri: str,
) -> tuple[str, str]:
    ep = _escape_literal(grpc_endpoint)
    aud = _escape_literal(oidc_audience)
    uri = _escape_literal(asset_uri)
    if sdk_lang == "rust":
        return (
            "PyO3/quinn",
            (
                f'svd_quinn::Client::connect_mtls("{ep}", "{aud}")'
                f'.await?.fetch("{uri}").await?;'
            ),
        )
    if sdk_lang == "python":
        return (
            "svd_sdk",
            f'await svd_sdk.connect_mtls("{ep}", audience="{aud}").fetch("{uri}")',
        )
    if sdk_lang == "node":
        return (
            "N-API",
            (
                f'await svdNapi.connectMtls("{ep}", {{ audience: "{aud}" }})'
                f'.fetch("{uri}");'
            ),
        )
    return (
        "cgo/gRPC",
        f'svd.MustConnectMTLS("{ep}", "{aud}").Fetch(ctx, "{uri}")',
    )


class UnifiedSdkService:
    """Multi-tenant unified SDK profile, ABI contract, and codegen service."""

    def __init__(self, db: Batch7SqliteDatabase) -> None:
        self.db = db

    def create_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        name: str,
        oidc_audience: str,
        grpc_endpoint: str,
        mtls_required: bool = True,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not isinstance(name, str) or not name.strip():
            raise DomainValidationError("Profile name must be a non-empty string.")
        if not isinstance(oidc_audience, str) or not oidc_audience.strip():
            raise DomainValidationError("oidc_audience must be a non-empty string.")
        validated_endpoint = validate_public_https_url(grpc_endpoint)
        if not mtls_required:
            raise DomainValidationError(
                "mTLS is mandatory for unified SDK profiles.",
                code="MTLS_REQUIRED",
            )

        self.db.rate_limiter.consume(tenant_id)

        cleaned_name = name.strip()
        cleaned_audience = oidc_audience.strip()
        request_payload = {
            "name": cleaned_name,
            "oidc_audience": cleaned_audience,
            "grpc_endpoint": validated_endpoint,
            "mtls_required": True,
        }
        cached = self.db.check_idempotency(
            tenant_id=tenant_id,
            scope="f73.create_profile",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
        )
        if cached is not None:
            return cached

        now = utc_now_iso()
        profile_id = f"sdkp_{secrets.token_hex(12)}"
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO svd_b7_sdk_profiles
                (profile_id, tenant_id, owner_actor_id, name, oidc_audience,
                 mtls_required, grpc_endpoint, status, version,
                 created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, 'active', 1, ?, ?, NULL)
                """,
                (
                    profile_id,
                    tenant_id,
                    actor_id,
                    cleaned_name,
                    cleaned_audience,
                    validated_endpoint,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM svd_b7_sdk_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()

        profile = _row_to_profile(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=profile_id,
            operation="create_profile",
            units=1.0,
            unit_kind="profiles",
            metadata={"oidc_audience": cleaned_audience},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f73.sdk_profile.created",
            source=_EVENT_SOURCE,
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "profile_id": profile_id,
                "name": cleaned_name,
                "oidc_audience": cleaned_audience,
                "grpc_endpoint": validated_endpoint,
                "mtls_required": True,
                "version": 1,
            },
        )
        self.db.save_idempotency(
            tenant_id=tenant_id,
            scope="f73.create_profile",
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            status_code=201,
            response_payload=profile,
        )
        return 201, profile

    def list_profiles(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM svd_b7_sdk_profiles
                WHERE tenant_id = ? AND deleted_at IS NULL
                ORDER BY created_at ASC, profile_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [_row_to_profile(row) for row in rows]

    def get_profile(self, *, tenant_id: str, profile_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM svd_b7_sdk_profiles
                WHERE tenant_id = ? AND profile_id = ? AND deleted_at IS NULL
                """,
                (tenant_id, profile_id),
            ).fetchone()
        if row is None:
            raise ResourceNotFoundError(
                f"SDK profile '{profile_id}' not found for tenant '{tenant_id}'."
            )
        return _row_to_profile(row)

    def update_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        expected_version: int,
        name: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        current = self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise DomainValidationError("Profile name must be a non-empty string.")
        if status is not None and (not isinstance(status, str) or not status.strip()):
            raise DomainValidationError("Profile status must be a non-empty string.")

        new_name = name.strip() if name is not None else current["name"]
        new_status = status.strip() if status is not None else current["status"]
        now = utc_now_iso()

        with self.db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b7_sdk_profiles
                SET name = ?, status = ?, version = version + 1, updated_at = ?
                WHERE profile_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (new_name, new_status, now, profile_id, tenant_id, expected_version),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b7_sdk_profiles
                    WHERE profile_id = ? AND tenant_id = ? AND deleted_at IS NULL
                    """,
                    (profile_id, tenant_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"SDK profile '{profile_id}' not found for tenant "
                        f"'{tenant_id}'."
                    )
                raise OptimisticLockError(
                    f"Version conflict updating SDK profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )
            row = conn.execute(
                "SELECT * FROM svd_b7_sdk_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()

        updated = _row_to_profile(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=profile_id,
            operation="update_profile",
            units=1.0,
            unit_kind="ops",
            metadata={"version": updated["version"], "status": updated["status"]},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f73.sdk_profile.updated",
            source=_EVENT_SOURCE,
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data={
                "profile_id": profile_id,
                "name": updated["name"],
                "status": updated["status"],
                "version": updated["version"],
            },
        )
        return updated

    def delete_profile(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        now = utc_now_iso()

        with self.db.connect() as conn:
            cur = conn.execute(
                """
                UPDATE svd_b7_sdk_profiles
                SET status = 'deleted', version = version + 1,
                    updated_at = ?, deleted_at = ?
                WHERE profile_id = ? AND tenant_id = ?
                  AND version = ? AND deleted_at IS NULL
                """,
                (now, now, profile_id, tenant_id, expected_version),
            )
            if cur.rowcount == 0:
                latest = conn.execute(
                    """
                    SELECT version FROM svd_b7_sdk_profiles
                    WHERE profile_id = ? AND tenant_id = ? AND deleted_at IS NULL
                    """,
                    (profile_id, tenant_id),
                ).fetchone()
                if latest is None:
                    raise ResourceNotFoundError(
                        f"SDK profile '{profile_id}' not found for tenant "
                        f"'{tenant_id}'."
                    )
                raise OptimisticLockError(
                    f"Version conflict deleting SDK profile '{profile_id}'.",
                    current_version=int(latest["version"]),
                )
            deleted_contracts = conn.execute(
                """
                DELETE FROM svd_b7_sdk_contracts
                WHERE profile_id = ? AND tenant_id = ?
                """,
                (profile_id, tenant_id),
            ).rowcount
            row = conn.execute(
                "SELECT version FROM svd_b7_sdk_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()

        result = {
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "status": "deleted",
            "deleted_contracts": int(deleted_contracts),
            "version": int(row["version"]),
            "deleted_at": now,
        }
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=profile_id,
            operation="delete_profile",
            units=1.0,
            unit_kind="ops",
            metadata={"deleted_contracts": int(deleted_contracts)},
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f73.sdk_profile.deleted",
            source=_EVENT_SOURCE,
            subject=profile_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=result,
        )
        return result

    def register_contract(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        sdk_lang: str,
        semver: str,
        abi_sha256: str,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        lang = _normalize_language(sdk_lang)

        if not isinstance(semver, str) or not _SEMVER_RE.match(semver.strip()):
            raise DomainValidationError(
                "semver must match MAJOR.MINOR.PATCH format.",
                code="INVALID_SEMVER",
            )
        cleaned_semver = semver.strip()
        major = int(cleaned_semver.split(".", 1)[0])

        if not isinstance(abi_sha256, str) or not _SHA256_HEX_RE.match(
            abi_sha256.strip()
        ):
            raise DomainValidationError(
                "abi_sha256 must be a 64-character hexadecimal string.",
                code="INVALID_ABI_SHA256",
            )
        normalized_abi = abi_sha256.strip().lower()

        with self.db.connect() as conn:
            existing_rows = conn.execute(
                """
                SELECT semver, abi_sha256 FROM svd_b7_sdk_contracts
                WHERE profile_id = ? AND tenant_id = ? AND sdk_lang = ?
                """,
                (profile_id, tenant_id, lang),
            ).fetchall()
            for existing in existing_rows:
                existing_major = int(str(existing["semver"]).split(".", 1)[0])
                if (
                    existing_major == major
                    and str(existing["abi_sha256"]).lower() != normalized_abi
                ):
                    raise DomainValidationError(
                        "ABI break detected within same major semver; "
                        "bump major version.",
                        code="ABI_BREAK_DETECTED",
                    )

            contract_id = f"sdkc_{secrets.token_hex(12)}"
            now = utc_now_iso()
            try:
                conn.execute(
                    """
                    INSERT INTO svd_b7_sdk_contracts
                    (contract_id, profile_id, tenant_id, sdk_lang,
                     semver, abi_sha256, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        contract_id,
                        profile_id,
                        tenant_id,
                        lang,
                        cleaned_semver,
                        normalized_abi,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    f"Contract {lang}@{cleaned_semver} already registered "
                    f"for profile '{profile_id}'.",
                    code="DUPLICATE_CONTRACT",
                ) from exc

            row = conn.execute(
                "SELECT * FROM svd_b7_sdk_contracts WHERE contract_id = ?",
                (contract_id,),
            ).fetchone()

        contract = _row_to_contract(row)
        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=contract_id,
            operation="register_contract",
            units=1.0,
            unit_kind="contracts",
            metadata={
                "profile_id": profile_id,
                "sdk_lang": lang,
                "semver": cleaned_semver,
            },
        )
        self.db.emit_cloudevent(
            event_type="svd.r13_f73.sdk_contract.registered",
            source=_EVENT_SOURCE,
            subject=contract_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            data=contract,
        )
        return contract

    def generate_codegen(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        profile_id: str,
        sdk_lang: str,
        asset_uri: str,
    ) -> dict[str, Any]:
        self.db.rate_limiter.consume(tenant_id)
        profile = self.get_profile(tenant_id=tenant_id, profile_id=profile_id)
        lang = _normalize_language(sdk_lang)
        if not isinstance(asset_uri, str) or not asset_uri.strip():
            raise DomainValidationError("asset_uri must be a non-empty string.")
        cleaned_uri = asset_uri.strip()

        binding, snippet = _build_snippet(
            sdk_lang=lang,
            grpc_endpoint=profile["grpc_endpoint"],
            oidc_audience=profile["oidc_audience"],
            asset_uri=cleaned_uri,
        )
        snippet_sha256 = sha256_hex(snippet.encode("utf-8"))

        self.db.record_usage(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_id=_FEATURE_ID,
            resource_id=profile_id,
            operation="generate_codegen",
            units=1.0,
            unit_kind="codegen",
            metadata={"sdk_lang": lang, "snippet_sha256": snippet_sha256},
        )
        return {
            "profile_id": profile_id,
            "tenant_id": tenant_id,
            "sdk_lang": lang,
            "binding": binding,
            "asset_uri": cleaned_uri,
            "snippet": snippet,
            "snippet_sha256": snippet_sha256,
            "oidc_mtls": {
                "oidc_audience": profile["oidc_audience"],
                "grpc_endpoint": profile["grpc_endpoint"],
                "mtls_required": profile["mtls_required"],
                "auth_mode": "oidc_mtls",
                "transport": "grpc_http2",
            },
        }
