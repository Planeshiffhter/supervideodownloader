"""Run one explicitly approved F01 job as a local service operator."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch9.f01_https_transport import TransportError, fetch_verified_asset
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    Batch9Error,
    Batch9SqliteDatabase,
    DomainValidationError,
)


def run_one(
    service: MultiStreamQuicAcceleratorService,
    *,
    tenant_id: str,
    transfer_id: str,
    approved_url: str,
    approved_origin: str,
    expected_sha256: str,
    output_dir: Path,
    ca_bundle: Path | None = None,
) -> dict[str, Any]:
    """Claim one queued job, verify the response, and persist its result."""
    if not re.fullmatch(r"f01_tx_[0-9a-f]{16}", transfer_id) or not re.fullmatch(
        r"[0-9a-fA-F]{64}", expected_sha256
    ):
        raise DomainValidationError("A valid transfer ID and SHA-256 are required.")
    if not output_dir.is_dir():
        raise DomainValidationError("A private, existing output directory is required.")
    artifact = output_dir / (transfer_id + ".bin")
    if os.path.lexists(artifact):
        raise FileExistsError("The artifact already exists; reconcile before retrying.")

    transfer = service.get_transfer(tenant_id=tenant_id, transfer_id=transfer_id)
    if transfer["status"] != "queued" or transfer["target_url"] != approved_url:
        raise DomainValidationError("The job is not queued for the approved URL.")

    def advance(status: str, digest: str | None = None) -> None:
        nonlocal transfer
        transfer = service.transition_transfer(
            tenant_id=tenant_id,
            actor_id="f01-local-worker",
            transfer_id=transfer_id,
            expected_version=transfer["version"],
            target_status=status,
            artifact_sha256=digest,
        )

    # The optimistic version and SQLite write lock allow only one worker to claim.
    advance("negotiating_h3")
    try:
        protocol = fetch_verified_asset(
            approved_url,
            artifact,
            approved_origin=approved_origin,
            expected_bytes=transfer["payload"]["total_bytes"],
            expected_sha256=expected_sha256,
            ca_bundle=ca_bundle,
        )
    except (TransportError, OSError):
        advance("degraded")
        raise

    # No state is marked completed unless the transport published verified bytes.
    # If the process dies after publishing but before committing the receipt, leave
    # the file intact and refuse to overwrite it on retry.
    advance("fallback_h2" if protocol == "HTTP/2" else "streaming")
    advance("verified")
    advance("completed", expected_sha256.lower())
    return {
        "id": transfer_id,
        "status": transfer["status"],
        "protocol": protocol,
        "artifact": artifact.name,
        "sha256": transfer["payload"]["artifact_sha256"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--transfer", required=True)
    parser.add_argument("--approved-url", required=True)
    parser.add_argument("--approved-origin", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--ca-bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("An existing queue database is required.")
        secrets = load_validated_secrets()
        service = MultiStreamQuicAcceleratorService(
            Batch9SqliteDatabase(
                args.database,
                signing_secret=secrets.signing_secret,
                encryption_key=secrets.encryption_key,
            )
        )
        result = run_one(
            service,
            tenant_id=args.tenant,
            transfer_id=args.transfer,
            approved_url=args.approved_url,
            approved_origin=args.approved_origin,
            expected_sha256=args.sha256,
            output_dir=args.output_dir,
            ca_bundle=args.ca_bundle,
        )
    except (
        AuthConfigurationError,
        Batch9Error,
        TransportError,
        OSError,
        sqlite3.Error,
    ) as error:
        print(f"F01 worker failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
