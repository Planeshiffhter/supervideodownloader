"""Bounded offline import previews. No network fetch or downloader execution."""

import argparse
import csv
import io
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from core.prod_batch12.repositories import (
    DomainValidationError,
    validate_public_https_url,
)

MAX_IMPORT_BYTES = 1024 * 1024
MAX_ITEMS = 1000
LOCAL_SOURCE = "local:provided-export"


def safe_asset_url(raw: str, field: str) -> str:
    if (
        not isinstance(raw, str)
        or len(raw) > 4096
        or any(ord(c) < 32 or ord(c) == 127 for c in raw)
    ):
        raise DomainValidationError("Invalid asset URL.")
    try:
        result = validate_public_https_url(raw, field_name=field)
        parts = urlsplit(result)
        # Avoid persisting credential-bearing or ephemeral signed URLs.
        if (
            parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or "\\" in result
        ):
            raise DomainValidationError(
                "Only credential-free, query-free HTTPS links are accepted."
            )
        _ = parts.port
    except ValueError as error:
        raise DomainValidationError("Invalid asset URL.") from error
    return result


def normalize_items(items):
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        raise DomainValidationError("Import requires 1 to 1000 items.")
    result = []
    seen = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item) - {"url", "title"}:
            raise DomainValidationError(
                "An import item may contain only URL and title."
            )
        url = safe_asset_url(item.get("url"), f"items[{index}].url")
        title = item.get("title")
        if title is not None and (
            not isinstance(title, str)
            or len(title) > 256
            or any(ord(c) < 32 for c in title)
        ):
            raise DomainValidationError("Item title is invalid.")
        if url not in seen:
            seen.add(url)
            result.append({"url": url, **({"title": title} if title else {})})
    return result


class _BookmarkLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.items.append({"url": href})
                if len(self.items) > MAX_ITEMS:
                    raise DomainValidationError("Too many bookmark links.")


def parse_export(raw: bytes, source_format: str):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_IMPORT_BYTES:
        raise DomainValidationError("Import file must be between 1 byte and 1 MiB.")
    try:
        text = raw.decode("utf-8-sig")
        if source_format == "idm_csv":
            reader = csv.DictReader(io.StringIO(text), strict=True)
            headers = [h.strip().lower() for h in (reader.fieldnames or [])]
            if (
                "url" not in headers
                or len(set(headers)) != len(headers)
                or set(headers) - {"url", "title"}
            ):
                raise DomainValidationError(
                    "CSV requires a URL column and optional Title."
                )
            items = []
            for row in reader:
                if None in row:
                    raise DomainValidationError("Unexpected CSV field.")
                values = dict(zip(headers, row.values(), strict=True))
                items.append(values)
                if len(items) > MAX_ITEMS:
                    raise DomainValidationError("Too many CSV rows.")
        elif source_format == "aria2_txt":
            items = []
            for line in text.splitlines():
                if not line.strip() or line.startswith("#"):
                    continue
                if line != line.strip() or any(c.isspace() for c in line):
                    raise DomainValidationError(
                        "Only one HTTPS link per line; no downloader options."
                    )
                items.append({"url": line})
        elif source_format == "ytdlp_json":
            parsed = json.loads(text)
            entries = parsed.get("entries") if isinstance(parsed, dict) else parsed
            if not isinstance(entries, list) or len(entries) > MAX_ITEMS:
                raise DomainValidationError(
                    "JSON must contain a bounded entries array."
                )
            items = []
            for entry in entries:
                if not isinstance(entry, dict):
                    raise DomainValidationError("Invalid JSON entry.")
                # Ignore unrelated metadata instead of storing cookies, headers or command options.
                items.append(
                    {
                        "url": entry.get("webpage_url") or entry.get("url"),
                        "title": entry.get("title"),
                    }
                )
        elif source_format == "browser_bookmarks":
            parser = _BookmarkLinks()
            parser.feed(text)
            parser.close()
            items = parser.items
        else:
            raise DomainValidationError("Unsupported import format.")
    except (UnicodeError, csv.Error, json.JSONDecodeError) as error:
        raise DomainValidationError("Unable to parse local export.") from error
    return normalize_items(items)


def main(argv=None):
    from app.services.prod_auth_guard import (
        AuthConfigurationError,
        load_validated_secrets,
    )
    from core.prod_batch12.f19_onboarding_importer_templates import (
        OnboardingImporterService,
    )
    from core.prod_batch12.repositories import Batch12Error, Batch12SqliteDatabase

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--onboarding", required=True)
    parser.add_argument("--format", required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--idempotency-key", required=True)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file() or not args.input.is_file():
            raise OSError("Existing database and local export required.")
        with args.input.open("rb") as stream:
            raw = stream.read(MAX_IMPORT_BYTES + 1)
        secret = load_validated_secrets()
        result = OnboardingImporterService(
            Batch12SqliteDatabase(args.database),
            signing_secret=secret.signing_secret,
        ).import_local_export(
            args.tenant,
            "local-import-operator",
            args.onboarding,
            source_format=args.format,
            raw=raw,
            idempotency_key=args.idempotency_key,
        )
    except (AuthConfigurationError, Batch12Error, OSError) as error:
        print(f"Import failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
