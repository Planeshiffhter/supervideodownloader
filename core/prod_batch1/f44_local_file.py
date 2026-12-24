"""Explicit selected local shard integrity preflight; no download or model execution."""

import argparse
import getpass
import hashlib
import json
import os
import stat
from contextlib import closing
from pathlib import Path

from core.prod_batch1.repositories import DomainValidationError

MAX_SHARD = 64 * 1024**3
MAX_HEADER = 8 * 1024**2
DTYPE = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
}


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate JSON field.")
        result[k] = v
    return result


def check_header(raw, data_size):
    try:
        if not raw.startswith(b"{"):
            raise ValueError()
        doc = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(doc, dict) or not 1 <= len(doc) <= 100000:
            raise ValueError()
        extents = []
        tensor_count = 0
        for name, entry in doc.items():
            if name == "__metadata__":
                if not isinstance(entry, dict) or any(
                    not isinstance(v, str) for v in entry.values()
                ):
                    raise ValueError()
                continue
            if (
                not name
                or len(name) > 512
                or not isinstance(entry, dict)
                or set(entry) != {"dtype", "shape", "data_offsets"}
            ):
                raise ValueError()
            dtype = entry["dtype"]
            shape = entry["shape"]
            offsets = entry["data_offsets"]
            if (
                not isinstance(dtype, str)
                or dtype not in DTYPE
                or not isinstance(shape, list)
                or len(shape) > 16
                or not isinstance(offsets, list)
                or len(offsets) != 2
            ):
                raise ValueError()
            elements = 1
            for dim in shape:
                if type(dim) is not int or not 0 <= dim <= MAX_SHARD:
                    raise ValueError()
                elements *= dim
                if elements > MAX_SHARD:
                    raise ValueError()
            start, end = offsets
            if (
                type(start) is not int
                or type(end) is not int
                or not 0 <= start <= end <= data_size
                or end - start != elements * DTYPE[dtype]
            ):
                raise ValueError()
            tensor_count += 1
            extents.append((start, end))
        if tensor_count == 0:
            raise ValueError()
        cursor = 0
        for start, end in sorted(extents):
            if start != cursor:
                raise ValueError()
            cursor = end
        if cursor != data_size:
            raise ValueError()
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise DomainValidationError(
            "Malformed or unsupported safetensors structure."
        ) from exc


def inspect_local_shard(path, *, safetensors=False):
    """Stream exact selected bytes; validate header only, never deserialize tensor data."""
    path = Path(path)
    fd = None
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_SHARD:
            raise DomainValidationError(
                "Select a regular local file within the shard limit."
            )
        fd = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0),
        )
        opened = os.fstat(fd)

        def identity(s):
            return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

        if not stat.S_ISREG(opened.st_mode) or identity(opened) != identity(before):
            raise DomainValidationError("Selected shard changed.")
        digest = hashlib.sha256()
        remaining = opened.st_size

        def read_exact(amount):
            nonlocal remaining
            if amount > remaining:
                raise DomainValidationError("Truncated shard.")
            parts = bytearray()
            while len(parts) < amount:
                chunk = os.read(fd, min(65536, amount - len(parts)))
                if not chunk:
                    raise DomainValidationError("Truncated shard.")
                parts.extend(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            return bytes(parts)

        if safetensors:
            n = int.from_bytes(read_exact(8), "little")
            if not 2 <= n <= MAX_HEADER:
                raise DomainValidationError("Invalid safetensors header size.")
            header = read_exact(n)
            check_header(header, remaining)
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                raise DomainValidationError("Truncated shard.")
            digest.update(chunk)
            remaining -= len(chunk)
        if (
            os.read(fd, 1)
            or identity(os.fstat(fd)) != identity(opened)
            or identity(path.lstat()) != identity(opened)
        ):
            raise DomainValidationError("Selected shard changed.")
        return digest.hexdigest(), opened.st_size, safetensors
    except OSError as exc:
        raise DomainValidationError("Cannot read selected shard.") from exc
    finally:
        if fd is not None:
            os.close(fd)


def main():
    from app.services.prod_auth_guard import (
        AuthConfigurationError,
        SqliteAuthRepository,
        load_validated_secrets,
    )
    from core.prod_batch1.f44_hf_sharder import HuggingFaceSharderService
    from core.prod_batch1.repositories import (
        Batch1SqliteDatabase,
        ResourceNotFoundError,
        OptimisticLockError,
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--expected-version", type=int, required=True)
    parser.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    try:
        if not args.database.is_file():
            raise DomainValidationError("Existing database required.")
        secrets = load_validated_secrets()
        key = getpass.getpass("Local admin API key: ")
        with closing(SqliteAuthRepository(args.database)) as auth:
            principal = auth.lookup_api_key(key)
        if principal is None or "admin" not in principal.roles:
            raise DomainValidationError("Local admin access required.")
        with closing(
            Batch1SqliteDatabase(args.database, signing_secret=secrets.signing_secret)
        ) as db:
            svc = HuggingFaceSharderService(db)
            # A second access check occurs before the transaction, after the potentially long file read.
            before = svc.get_shard_job(
                principal.tenant_id, args.job, principal.actor_id
            )
            svc._version(before, args.expected_version)
            if before["status"] not in {"queued", "corrupted", "mirror_review"}:
                raise DomainValidationError("Shard is terminal.")
            digest, size, checked = inspect_local_shard(
                args.file,
                safetensors=before["shard_filename"].lower().endswith(".safetensors"),
            )
            with closing(SqliteAuthRepository(args.database)) as auth:
                if auth.lookup_api_key(key) != principal:
                    raise DomainValidationError("Local access changed.")
            report = svc._commit_digest(
                principal.tenant_id,
                principal.actor_id,
                args.job,
                args.expected_version,
                digest,
                size,
                "selected_local_file",
                checked,
            )
        print(json.dumps(report, sort_keys=True))
        return 0
    except (
        DomainValidationError,
        ResourceNotFoundError,
        OptimisticLockError,
        AuthConfigurationError,
    ):
        print("Local shard review failed; no release authorized.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
