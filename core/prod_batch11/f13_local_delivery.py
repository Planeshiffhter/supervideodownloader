"""Deliver one held lifecycle notice to an explicitly selected private local receiver.

This is a local integration adapter, not execution of the bridge's external DAG.
The receiver must durably deduplicate by run_id before acknowledging.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
import time
from contextlib import closing
from pathlib import Path

from app.services.prod_auth_guard import AuthConfigurationError, load_validated_secrets
from core.prod_batch11.f13_r03_cloudevents_bridge import (
    F01_TYPE,
    F13_EVENT_TYPE,
    F13_SOURCE,
)
from core.prod_batch11.repositories import (
    Batch11Error,
    Batch11SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    canonical_json,
    sha256_hex,
    verify_hmac_sha256,
)

LEASE_SECONDS = 30
MAX_RECEIPT_BYTES = 1024
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_ACTIONS = {
    F01_TYPE: {"artifact_verified_held"},
    "com.aether.r13.resumable_blake3_weight_dataset_fetcher.v1": {
        "artifact_verified",
        "artifact_identity_backfilled",
    },
    "com.aether.r13.malware_hash_quarantine_scanner.v1": {
        "artifact.quarantined",
        "artifact.scanned_clean",
    },
}


def private_receiver(path: Path) -> Path:
    """Only an existing directory private to the local operator is allowed."""
    if os.name != "posix":
        raise DomainValidationError("Private POSIX receiver directory required.")
    path = path.resolve(strict=True)
    entry = path.stat()
    if (
        not stat.S_ISDIR(entry.st_mode)
        or entry.st_uid != os.geteuid()
        or entry.st_mode & 0o077
    ):
        raise DomainValidationError("Receiver directory must be private.")
    return path


def _notice(conn, run, bridge, signing_secret: str) -> tuple[dict, dict]:
    output = json.loads(run["output_json"])
    event = conn.execute(
        "SELECT * FROM svd_b11_cloudevents_outbox WHERE id=? AND tenant_id=?",
        (run["event_id"], run["tenant_id"]),
    ).fetchone()
    if event is None or (
        event["specversion"] != "1.0"
        or event["event_type"] != F13_EVENT_TYPE
        or event["source"] != F13_SOURCE
        or event["subject"] != f"bridge/{run['bridge_id']}"
        or event["datacontenttype"] != "application/json"
        or event["signature_hmac"] != run["envelope_hmac"]
        or not verify_hmac_sha256(
            signing_secret,
            "|".join(
                str(event[k])
                for k in (
                    "specversion",
                    "id",
                    "tenant_id",
                    "event_type",
                    "source",
                    "subject",
                    "event_time",
                    "data_json",
                )
            ),
            event["signature_hmac"],
        )
    ):
        raise DomainValidationError("Invalid queued envelope.")
    data = json.loads(event["data_json"])
    if (
        not isinstance(output, dict)
        or not isinstance(data, dict)
        or data.get("action") != "workflow.queued"
        or data.get("bridge_id") != run["bridge_id"]
        or data.get("bridge_version") != bridge["version"]
        or output.get("bridge_version") != bridge["version"]
        or data.get("release_status") != "held"
        or output.get("release_status") != "held"
        or data.get("source_type") != run["event_type"]
        or bridge["trigger_event_type"] != run["event_type"]
        or data.get("source_event_id") != output.get("source_event_id")
        or not isinstance(data.get("source_event_id"), str)
        or not _ID.fullmatch(data["source_event_id"])
        or not _ID.fullmatch(run["id"])
        or not isinstance(data.get("lifecycle_action"), str)
        or data["lifecycle_action"] not in _ACTIONS.get(run["event_type"], set())
    ):
        raise DomainValidationError("Run is not a current held lifecycle notice.")
    return {
        "run_id": run["id"],
        "source_event_id": data["source_event_id"],
        "event_type": run["event_type"],
        "lifecycle_action": data["lifecycle_action"],
        "release_status": "held",
    }, output


def _read_private(directory: int, name: str) -> bytes | None:
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        entry = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(entry.st_mode)
            or entry.st_uid != os.geteuid()
            or entry.st_mode & 0o077
            or entry.st_nlink != 1
        ):
            raise DomainValidationError(
                "Receiver message is not a private regular file."
            )
        data = stream.read(MAX_RECEIPT_BYTES + 1)
        if len(data) > MAX_RECEIPT_BYTES:
            raise DomainValidationError("Receiver message exceeds size limit.")
        return data


def _exchange(receiver: Path, notice: dict, *, publish: bool) -> bool:
    """Atomically publish a single immutable notice; read only its exact receipt."""
    directory = os.open(receiver, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(directory)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise DomainValidationError("Receiver directory changed.")
        name = notice["run_id"] + ".notice.json"
        expected = canonical_json(notice).encode() + b"\n"
        existing = _read_private(directory, name)
        if existing is None:
            if not publish:
                raise DomainValidationError("Previously published notice is missing.")
            temp = ".notice-" + secrets.token_hex(12)
            fd = os.open(
                temp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory,
            )
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(expected)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(
                        temp,
                        name,
                        src_dir_fd=directory,
                        dst_dir_fd=directory,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    pass
            finally:
                os.unlink(temp, dir_fd=directory)
                os.fsync(directory)
            existing = _read_private(directory, name)
        if existing != expected:
            raise DomainValidationError("Existing receiver notice does not match.")
        response = _read_private(directory, notice["run_id"] + ".receipt.json")
        if response is None:
            return False
        receipt = json.loads(response)
        if not (
            isinstance(receipt, dict)
            and set(receipt) == {"run_id", "accepted"}
            and receipt["run_id"] == notice["run_id"]
            and receipt["accepted"] is True
        ):
            raise DomainValidationError("Receiver acknowledgement is invalid.")
        return True
    finally:
        os.close(directory)


def deliver_local(
    db: Batch11SqliteDatabase,
    *,
    signing_secret: str,
    tenant: str,
    bridge_id: str,
    run_id: str,
    expected_version: int,
    receiver: Path,
    recover: bool = False,
) -> dict:
    """One attempt, with a durable claim and stable receiver-bound replay key."""
    if type(expected_version) is not int or expected_version < 1:
        raise DomainValidationError("Positive bridge version required.")
    receiver = private_receiver(receiver)
    receiver_id = sha256_hex(str(receiver).encode())
    with closing(db.connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        bridge = conn.execute(
            "SELECT * FROM supervideodownloader_cloudevents_outbox_f13 WHERE tenant_id=? AND id=?",
            (tenant, bridge_id),
        ).fetchone()
        run = conn.execute(
            "SELECT * FROM svd_b11_f13_workflow_runs WHERE tenant_id=? AND bridge_id=? AND id=?",
            (tenant, bridge_id, run_id),
        ).fetchone()
        if bridge is None or run is None:
            raise ResourceNotFoundError("Workflow run not found.")
        if bridge["version"] != expected_version or bridge["status"] != "active":
            raise DomainValidationError(
                "Bridge is no longer active at the expected version."
            )
        notice, output = _notice(conn, run, bridge, signing_secret)
        local = output.get("local_delivery", {})
        if not isinstance(local, dict) or (
            local and local.get("receiver_id") != receiver_id
        ):
            raise DomainValidationError("Run is bound to a different receiver.")
        status = run["run_status"]
        attempts = int(run["attempt_count"])
        if status == "local_acknowledged":
            return {"run_id": run_id, "status": status, "attempt_count": attempts}
        if status == "local_delivering":
            if not recover or time.time() < local.get("lease_until", float("inf")):
                raise DomainValidationError(
                    "An attempt is still claimed; recovery requires expiry."
                )
        elif status not in {"queued", "local_pending"}:
            raise DomainValidationError("Run is not queued for local delivery.")
        publish = status != "local_pending"
        if status == "local_delivering" and local.get("receipt_only") is True:
            publish = False
        final_recovery = False
        if publish and attempts >= int(bridge["retry_limit"]) + 1:
            if status != "local_delivering":
                raise DomainValidationError("Local retry limit exhausted.")
            # Expired final claim may have published before crashing. Read only.
            publish = False
            final_recovery = True
        if publish:
            attempts += 1
        output["local_delivery"] = {
            "receiver_id": receiver_id,
            "lease_until": time.time() + LEASE_SECONDS,
            "receipt_only": not publish,
            "claim_id": secrets.token_hex(16),
        }
        claim = canonical_json(output)
        conn.execute(
            """UPDATE svd_b11_f13_workflow_runs SET run_status='local_delivering',
               attempt_count=?, output_json=? WHERE tenant_id=? AND bridge_id=? AND id=?""",
            (attempts, claim, tenant, bridge_id, run_id),
        )
        limit = int(bridge["retry_limit"]) + 1

    try:
        accepted = _exchange(private_receiver(receiver), notice, publish=publish)
        status = "local_acknowledged" if accepted else "local_pending"
    except (OSError, ValueError, UnicodeError, DomainValidationError):
        # An error after publication may be ambiguous; never publish again from pending.
        accepted = False
        status = (
            "local_delivery_unknown"
            if final_recovery
            else "local_pending"
            if not publish
            else "queued"
            if attempts < limit
            else "local_delivery_unknown"
        )
    output["local_delivery"] = {"receiver_id": receiver_id, "acknowledged": accepted}
    with closing(db.connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        changed = conn.execute(
            """UPDATE svd_b11_f13_workflow_runs SET run_status=?, output_json=?
               WHERE tenant_id=? AND bridge_id=? AND id=? AND run_status='local_delivering'
               AND attempt_count=? AND output_json=?""",
            (
                status,
                canonical_json(output),
                tenant,
                bridge_id,
                run_id,
                attempts,
                claim,
            ),
        ).rowcount
        if changed != 1:
            raise DomainValidationError("Claim changed while awaiting acknowledgement.")
    return {"run_id": run_id, "status": status, "attempt_count": attempts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--bridge", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--expected-version", type=int, required=True)
    parser.add_argument(
        "--receiver",
        type=Path,
        required=True,
        help="Existing owner-only local spool directory",
    )
    parser.add_argument(
        "--recover", action="store_true", help="Recover only an expired local claim"
    )
    args = parser.parse_args(argv)
    try:
        if not args.database.is_file():
            raise OSError("An existing composed database is required.")
        secret = load_validated_secrets()
        result = deliver_local(
            Batch11SqliteDatabase(args.database),
            signing_secret=secret.signing_secret,
            tenant=args.tenant,
            bridge_id=args.bridge,
            run_id=args.run,
            expected_version=args.expected_version,
            receiver=args.receiver,
            recover=args.recover,
        )
    except (
        AuthConfigurationError,
        Batch11Error,
        OSError,
        sqlite3.Error,
        ValueError,
    ) as error:
        print(f"Local delivery failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] in {"local_pending", "local_acknowledged"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
