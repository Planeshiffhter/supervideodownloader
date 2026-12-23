"""Run one explicitly approved F01 job as a local service operator."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch9.f01_https_transport import (
    MAX_TRANSFER_BYTES,
    TransportError,
    fetch_verified_asset,
    normalize_asset_url,
)
from core.prod_batch9.f01_multi_stream_quic import MultiStreamQuicAcceleratorService
from core.prod_batch9.repositories import (
    Batch9Error,
    Batch9SqliteDatabase,
    DomainValidationError,
)


def _check_artifact(path: Path, *, expected_bytes: int, expected_sha256: str) -> int:
    if path.is_symlink() or not path.is_file() or path.stat().st_size != expected_bytes:
        raise TransportError(
            "The staged or published artifact is missing or has the wrong size."
        )
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hmac.compare_digest(actual, expected_sha256):
        raise TransportError("The file does not match the verified job digest.")
    return expected_bytes


def _same_artifact(staged: Path, artifact: Path) -> bool:
    return (
        not staged.is_symlink()
        and not artifact.is_symlink()
        and staged.is_file()
        and artifact.is_file()
        and staged.samefile(artifact)
    )


def _check_output_directory(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise DomainValidationError(
            "A private, existing output directory is required."
        ) from error
    if not stat.S_ISDIR(info.st_mode):
        raise DomainValidationError(
            "Output must be a real directory, not a symlink or file."
        )
    if os.name == "posix" and (
        info.st_uid != os.geteuid() or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        raise DomainValidationError(
            "Output directory must be owned by this worker and deny group and other access."
        )


def _sync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _sync_directory(path: Path) -> None:
    # Directory fsync is available on POSIX. A Windows worker still
    # flushes the file but does not provide this directory durability.
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
    resume_publication: bool = False,
    retry_degraded: bool = False,
) -> dict[str, Any]:
    """Claim one queued job, verify the response, and persist its result."""
    if resume_publication and retry_degraded:
        raise DomainValidationError(
            "Publication recovery and retry are separate operations."
        )
    if not re.fullmatch(r"f01_tx_[0-9a-f]{16}", transfer_id) or not re.fullmatch(
        r"[0-9a-fA-F]{64}", expected_sha256
    ):
        raise DomainValidationError("A valid transfer ID and SHA-256 are required.")
    _check_output_directory(output_dir)
    artifact = output_dir / (transfer_id + ".bin")
    staged = output_dir / ("." + transfer_id + ".pending")
    digest = expected_sha256.lower()
    if not resume_publication and (
        os.path.lexists(artifact) or os.path.lexists(staged)
    ):
        raise FileExistsError(
            "An artifact file already exists; reconcile before retrying."
        )

    transfer = service.get_transfer(tenant_id=tenant_id, transfer_id=transfer_id)
    expected_bytes = transfer["payload"]["total_bytes"]
    if transfer["target_url"] != approved_url:
        raise DomainValidationError("The job is not queued for the approved URL.")
    if resume_publication:
        if transfer["status"] not in {"verified", "completed"} or (
            transfer["payload"].get("artifact_sha256") != digest
        ):
            raise DomainValidationError(
                "The job has no matching verified artifact receipt."
            )
    elif retry_degraded:
        if transfer["status"] != "degraded":
            raise DomainValidationError("Only a degraded transfer can be retried.")
    elif transfer["status"] != "queued":
        raise DomainValidationError("The job is not queued for the approved URL.")

    def advance(
        status: str,
        digest: str | None = None,
        *,
        verified_held_bytes: int | None = None,
    ) -> None:
        nonlocal transfer
        transfer = service.transition_transfer(
            tenant_id=tenant_id,
            actor_id="f01-local-worker",
            transfer_id=transfer_id,
            expected_version=transfer["version"],
            target_status=status,
            artifact_sha256=digest,
            verified_held_bytes=verified_held_bytes,
        )

    if not resume_publication:
        if not 1 <= expected_bytes <= MAX_TRANSFER_BYTES:
            raise DomainValidationError(
                f"Transfer size must be between 1 and {MAX_TRANSFER_BYTES} bytes."
            )
        normalize_asset_url(approved_url, approved_origin=approved_origin)
        # The optimistic version and SQLite write lock allow only one claim.
        advance("negotiating_h3")
        try:
            protocol = fetch_verified_asset(
                approved_url,
                staged,
                approved_origin=approved_origin,
                expected_bytes=expected_bytes,
                expected_sha256=digest,
                ca_bundle=ca_bundle,
            )
        except (TransportError, OSError):
            advance("degraded")
            raise
        _sync_file(staged)
        _sync_directory(output_dir)
        advance("fallback_h2" if protocol == "HTTP/2" else "streaming")
        advance("verified", digest)

    if transfer["status"] == "verified":
        measured_bytes = _check_artifact(
            staged, expected_bytes=expected_bytes, expected_sha256=digest
        )
        if resume_publication:
            _sync_file(staged)
        try:
            os.link(staged, artifact, follow_symlinks=False)
        except FileExistsError:
            if not _same_artifact(staged, artifact):
                raise FileExistsError("Refusing to replace an unrelated artifact file.")
        _sync_directory(output_dir)
        advance("completed", digest, verified_held_bytes=measured_bytes)
    else:
        _check_artifact(artifact, expected_bytes=expected_bytes, expected_sha256=digest)
    if _same_artifact(staged, artifact):
        staged.unlink(missing_ok=True)
    protocol = "HTTP/2" if transfer["protocol"] == "http2_tls_fallback" else "HTTP/3"
    return {
        "id": transfer_id,
        "status": transfer["status"],
        "protocol": protocol,
        "artifact": artifact.name,
        "sha256": transfer["payload"]["artifact_sha256"],
        "release_status": "held",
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--resume-publication", action="store_true")
    mode.add_argument("--retry-degraded", action="store_true")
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
            resume_publication=args.resume_publication,
            retry_degraded=args.retry_degraded,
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
