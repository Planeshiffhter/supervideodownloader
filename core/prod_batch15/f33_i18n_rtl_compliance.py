"""F33 bounded locale messages, deterministic fallback and advisory policy metadata."""

from __future__ import annotations

import gzip
import json
import re
import secrets
import sqlite3

from .repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

FEATURE_CODE = "R13-F33"
CLOUDEVENT_TYPE = "com.aether.r13.full_i18n_rtl_regional_compliance_pack.v1"
TABLE_NAME = "supervideodownloader_i18n_override_bundles_f33"
MAX_GZIP_BYTES = 15000
MAX_RAW_BYTES = 65536
VALID_COMPLIANCE_REGIONS = frozenset({"GLOBAL", "EU-GDPR", "US-CCPA", "IN-DPDP"})
RTL_LANGUAGES = frozenset({"ar", "he", "fa", "ur", "ps", "dv", "yi"})
RTL_SCRIPTS = frozenset(
    {"Arab", "Hebr", "Thaa", "Nkoo", "Adlm", "Rohg", "Syrc", "Samr", "Mand"}
)
LOCALE = re.compile(r"([A-Za-z]{2,3})(?:-([A-Za-z]{4}))?(?:-([A-Za-z]{2}|[0-9]{3}))?")
MESSAGE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")
DEFAULT_MESSAGES = {
    "workspace.title": "Workspace",
    "workspace.status": "Download status",
    "workspace.empty": "No downloads in this preview.",
    "workspace.refresh": "Refresh",
}


def _validate_locale(locale):
    if not isinstance(locale, str):
        raise DomainValidationError("Invalid locale.")
    m = LOCALE.fullmatch(locale)
    if not m:
        raise DomainValidationError(
            "Expected language, optional script and optional region."
        )
    language, script, region = m.groups()
    return "-".join(
        v
        for v in (
            language.lower(),
            script.title() if script else None,
            region.upper() if region else None,
        )
        if v
    )


def _detect_is_rtl(locale):
    language, script, _ = LOCALE.fullmatch(locale).groups()
    return script in RTL_SCRIPTS if script else language in RTL_LANGUAGES


def _validate_compliance_region(value):
    if not isinstance(value, str) or value not in VALID_COMPLIANCE_REGIONS:
        raise DomainValidationError("Invalid advisory region.")
    return value


def _validate_retention_days(value):
    if type(value) is not int or not 1 <= value <= 3650:
        raise DomainValidationError("Retention days must be an integer from 1 to 3650.")
    return value


def _encode_messages(messages):
    if not isinstance(messages, dict) or len(messages) > 256:
        raise DomainValidationError("Expected a bounded message mapping.")
    for key, value in messages.items():
        if (
            not isinstance(key, str)
            or not MESSAGE_KEY.fullmatch(key)
            or not isinstance(value, str)
            or not 1 <= len(value) <= 2048
            or any(
                (ord(c) < 32 and c not in "\n\t")
                or 0x7F <= ord(c) <= 0x9F
                or 0x202A <= ord(c) <= 0x202E
                or 0x2066 <= ord(c) <= 0x2069
                or 0xD800 <= ord(c) <= 0xDFFF
                for c in value
            )
        ):
            raise DomainValidationError("Invalid message key or value.")
    encoded = canonical_json(messages).encode()
    if len(encoded) > MAX_RAW_BYTES:
        raise DomainValidationError("Raw message bundle exceeds limit.")
    compressed = gzip.compress(encoded, mtime=0)
    if len(compressed) >= MAX_GZIP_BYTES:
        raise DomainValidationError("Compressed locale bundle must be below 15 KB.")
    return encoded.decode(), len(compressed), sha256_hex(encoded)


def _row_to_bundle(row):
    doc = dict(row)
    locale = _validate_locale(doc["locale"])
    try:
        messages = json.loads(doc.pop("messages_json"))
    except (ValueError, RecursionError) as exc:
        raise DomainValidationError("Unreadable persisted locale bundle.") from exc
    _, size, digest = _encode_messages(messages)
    if (
        digest != doc["bundle_sha256"]
        or size != doc["gzip_bytes"]
        or doc["is_rtl"] != int(_detect_is_rtl(locale))
    ):
        raise DomainValidationError("Locale bundle integrity or direction mismatch.")
    doc["locale"] = locale
    doc["is_rtl"] = _detect_is_rtl(locale)
    doc["messages"] = messages
    _validate_compliance_region(doc["compliance_region"])
    _validate_retention_days(doc["retention_days"])
    doc["compliance_verified"] = False
    doc["retention_enforced"] = False
    return doc


def _chain(locale):
    language, script, region = LOCALE.fullmatch(locale).groups()
    result = [locale]
    if script and region:
        result.append(f"{language}-{script}")
    # Do not reuse a language-default direction for an explicitly different script.
    if not script or _detect_is_rtl(language) == _detect_is_rtl(locale):
        result.append(language)
    result.append("en")
    return list(dict.fromkeys(result))


class I18nRtlComplianceService:
    """Tenant locale overrides; policy settings are advisory, not certification."""

    def __init__(self, db: Batch15SqliteDatabase):
        self.db = db

    def _get(self, conn, tenant_id, bundle_id):
        row = conn.execute(
            f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? AND bundle_id=?",
            (tenant_id, bundle_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Locale bundle not found.")
        return _row_to_bundle(row)

    def list_bundles(self, tenant_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return [
                _row_to_bundle(row)
                for row in conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? ORDER BY created_at DESC,rowid DESC",
                    (tenant_id,),
                )
            ]

    def get_bundle(self, tenant_id: str, bundle_id: str):
        self.db.enforce_guards(tenant_id)
        with self.db.use_connection() as conn:
            return self._get(conn, tenant_id, bundle_id)

    def _record(self, conn, tenant_id, actor_id, operation, bundle_id, doc):
        meta = {key: doc[key] for key in ("locale", "bundle_sha256", "version")}
        self.db.append_usage_ledger(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            operation=operation,
            resource_id=bundle_id,
            units=1,
            unit_type="locale_bundle_metadata",
            metadata=meta,
            connection=conn,
        )
        self.db.emit_cloudevent(
            tenant_id=tenant_id,
            actor_id=actor_id,
            feature_code=FEATURE_CODE,
            event_type=CLOUDEVENT_TYPE,
            subject=f"bundle/{bundle_id}",
            data={"action": operation, **meta},
            connection=conn,
        )

    def create_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        locale: str,
        messages: dict[str, str],
        compliance_region="GLOBAL",
        retention_days=90,
        idempotency_key=None,
    ):
        self.db.enforce_guards(tenant_id)
        if not isinstance(actor_id, str) or not actor_id.strip() or len(actor_id) > 128:
            raise DomainValidationError("Invalid actor.")
        locale = _validate_locale(locale)
        region = _validate_compliance_region(compliance_region)
        days = _validate_retention_days(retention_days)
        encoded, size, digest = _encode_messages(messages)
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128
        ):
            raise DomainValidationError("Invalid idempotency key.")
        payload = {
            "actor_id": actor_id,
            "locale": locale,
            "messages": messages,
            "compliance_region": region,
            "retention_days": days,
        }
        with self.db.transaction() as conn:
            cached = self.db.check_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload,
                connection=conn,
            )
            if cached:
                doc = self._get(conn, tenant_id, cached[1]["bundle_id"])
                if doc["actor_id"] != actor_id:
                    raise ResourceNotFoundError("Locale bundle not found.")
                return cached[0], doc
            if conn.execute(
                f"SELECT 1 FROM {TABLE_NAME} WHERE tenant_id=? AND lower(locale)=?",
                (tenant_id, locale.lower()),
            ).fetchone():
                raise DomainValidationError("Locale already exists.")
            bundle_id = "i18n_" + secrets.token_hex(12)
            now = utc_now_iso()
            try:
                conn.execute(
                    f"""INSERT INTO {TABLE_NAME}
                (bundle_id,tenant_id,actor_id,locale,is_rtl,messages_json,gzip_bytes,bundle_sha256,compliance_region,retention_days,version,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,1,?,?)""",
                    (
                        bundle_id,
                        tenant_id,
                        actor_id,
                        locale,
                        int(_detect_is_rtl(locale)),
                        encoded,
                        size,
                        digest,
                        region,
                        days,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DomainValidationError(
                    "Locale already exists or invalid."
                ) from exc
            doc = self._get(conn, tenant_id, bundle_id)
            self._record(conn, tenant_id, actor_id, "create_bundle", bundle_id, doc)
            self.db.save_idempotency(
                tenant_id=tenant_id,
                feature_code=FEATURE_CODE,
                idempotency_key=idempotency_key,
                request_payload=payload,
                status_code=201,
                response_payload={"bundle_id": bundle_id},
                connection=conn,
            )
            return 201, doc

    def _owned(self, conn, tenant_id, actor_id, bundle_id, expected_version):
        doc = self._get(conn, tenant_id, bundle_id)
        if doc["actor_id"] != actor_id:
            raise ResourceNotFoundError("Locale bundle not found.")
        if type(expected_version) is not int or expected_version != doc["version"]:
            raise OptimisticLockError(
                "Locale version mismatch.", current_version=doc["version"]
            )
        return doc

    def update_bundle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        bundle_id: str,
        expected_version: int,
        messages=None,
        compliance_region=None,
        retention_days=None,
    ):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, bundle_id, expected_version)
            encoded, size, digest = _encode_messages(
                doc["messages"] if messages is None else messages
            )
            region = _validate_compliance_region(
                doc["compliance_region"]
                if compliance_region is None
                else compliance_region
            )
            days = _validate_retention_days(
                doc["retention_days"] if retention_days is None else retention_days
            )
            if (digest, region, days) == (
                doc["bundle_sha256"],
                doc["compliance_region"],
                doc["retention_days"],
            ):
                return doc
            conn.execute(
                f"""UPDATE {TABLE_NAME} SET messages_json=?,gzip_bytes=?,bundle_sha256=?,compliance_region=?,retention_days=?,version=version+1,updated_at=? WHERE tenant_id=? AND bundle_id=?""",
                (
                    encoded,
                    size,
                    digest,
                    region,
                    days,
                    utc_now_iso(),
                    tenant_id,
                    bundle_id,
                ),
            )
            doc = self._get(conn, tenant_id, bundle_id)
            self._record(conn, tenant_id, actor_id, "update_bundle", bundle_id, doc)
            return doc

    def delete_bundle(
        self, *, tenant_id: str, actor_id: str, bundle_id: str, expected_version: int
    ):
        self.db.enforce_guards(tenant_id)
        with self.db.transaction() as conn:
            doc = self._owned(conn, tenant_id, actor_id, bundle_id, expected_version)
            conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE tenant_id=? AND bundle_id=?",
                (tenant_id, bundle_id),
            )
            self._record(conn, tenant_id, actor_id, "delete_bundle", bundle_id, doc)
            return {
                "deleted": True,
                "bundle_id": bundle_id,
                "tenant_id": tenant_id,
                "locale": doc["locale"],
                "version": expected_version,
            }

    def resolve_workspace(self, tenant_id: str, locale: str):
        """Resolve only explicit workspace UI keys in one tenant snapshot."""
        self.db.enforce_guards(tenant_id)
        locale = _validate_locale(locale)
        resolved = {}
        source = {}
        with self.db.use_connection() as conn:
            conn.execute("BEGIN")
            for candidate in _chain(locale):
                rows = conn.execute(
                    f"SELECT * FROM {TABLE_NAME} WHERE tenant_id=? AND lower(locale)=? LIMIT 2",
                    (tenant_id, candidate.lower()),
                ).fetchall()
                if len(rows) > 1:
                    raise DomainValidationError("Ambiguous locale aliases in catalog.")
                if not rows:
                    continue
                doc = _row_to_bundle(rows[0])
                for key in DEFAULT_MESSAGES:
                    if key not in resolved and key in doc["messages"]:
                        resolved[key] = doc["messages"][key]
                        source[key] = doc["locale"]
        for key, value in DEFAULT_MESSAGES.items():
            if key not in resolved:
                resolved[key] = value
                source[key] = "builtin-en"
        return {
            "locale": locale,
            "direction": "rtl" if _detect_is_rtl(locale) else "ltr",
            "messages": resolved,
            "source_locales": source,
            "compliance_verified": False,
            "retention_enforced": False,
        }
