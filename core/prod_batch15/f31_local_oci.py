"""Read-only, bounded local OCI descriptor integrity preflight."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

from core.prod_batch15.repositories import DomainValidationError

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER_TYPES = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
    }
)
MAX_JSON = 4 * 1024 * 1024
MAX_BYTES = 2 * 1024 * 1024 * 1024


def _invalid():
    return DomainValidationError(
        "Local OCI layout failed structural or byte-integrity checks."
    )


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _decode(data):
    try:
        value = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise _invalid() from error
    if not isinstance(value, dict):
        raise _invalid()
    return value


@contextmanager
def _directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read(parent, name, limit, *, expected_size=None, digest=None, collect=True):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size > limit
            or (expected_size is not None and before.st_size != expected_size)
        ):
            raise _invalid()
        hasher = hashlib.sha256()
        data = bytearray()
        count = 0
        while chunk := os.read(fd, min(1024 * 1024, limit - count + 1)):
            count += len(chunk)
            if count > limit:
                raise _invalid()
            hasher.update(chunk)
            if collect:
                data.extend(chunk)
        after = os.fstat(fd)
        if count != before.st_size or (
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise _invalid()
        if digest is not None and hasher.hexdigest() != digest:
            raise _invalid()
        return bytes(data), count
    finally:
        os.close(fd)


def _descriptor(value, allowed):
    if (
        not isinstance(value, dict)
        or value.get("mediaType") not in allowed
        or "urls" in value
        or "data" in value
    ):
        raise _invalid()
    digest, size = value.get("digest"), value.get("size")
    if (
        not isinstance(digest, str)
        or not DIGEST.fullmatch(digest)
        or type(size) is not int
        or not 0 < size <= MAX_BYTES
    ):
        raise _invalid()
    return digest, size


def verify_layout(layout: Path, expected: list[str]) -> dict:
    """Hash direct OCI image manifests and referenced config/layer bytes.

    Does not unpack or run images, validate signatures, verify uncompressed
    layer diff IDs, render Helm templates or assert deployment readiness.
    """
    if not 1 <= len(expected) <= 64 or any(
        not isinstance(d, str) or not DIGEST.fullmatch(d) for d in expected
    ):
        raise _invalid()
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise DomainValidationError(
            "Offline OCI verifier requires no-follow POSIX file access."
        )
    unique = set(expected)
    consumed = 0
    blobs = {}
    try:
        with (
            _directory(layout) as root,
            _directory("blobs", root) as folder,
            _directory("sha256", folder) as blobdir,
        ):
            info = _decode(_read(root, "oci-layout", MAX_JSON)[0])
            if info.get("imageLayoutVersion") != "1.0.0":
                raise _invalid()
            index = _decode(_read(root, "index.json", MAX_JSON)[0])
            manifests = index.get("manifests")
            if (
                type(index.get("schemaVersion")) is not int
                or index["schemaVersion"] != 2
                or not isinstance(manifests, list)
                or not 1 <= len(manifests) <= 64
            ):
                raise _invalid()
            by_digest = {}
            for entry in manifests:
                digest, size = _descriptor(entry, {MANIFEST})
                if digest in by_digest:
                    raise _invalid()
                by_digest[digest] = size
            if set(by_digest) != unique:
                raise _invalid()

            def checked(descriptor, allowed, *, collect):
                nonlocal consumed
                digest, size = _descriptor(descriptor, allowed)
                if digest in blobs:
                    previous_size, previous_type, previous_data = blobs[digest]
                    if (
                        size != previous_size
                        or descriptor["mediaType"] != previous_type
                    ):
                        raise _invalid()
                    return previous_data
                if (
                    len(blobs) >= 512
                    or size > MAX_BYTES - consumed
                    or (collect and size > MAX_JSON)
                ):
                    raise _invalid()
                data, count = _read(
                    blobdir,
                    digest[7:],
                    size,
                    expected_size=size,
                    digest=digest[7:],
                    collect=collect,
                )
                consumed += count
                blobs[digest] = (size, descriptor["mediaType"], data)
                return data

            for digest in sorted(unique):
                manifest = _decode(
                    checked(
                        {
                            "digest": digest,
                            "size": by_digest[digest],
                            "mediaType": MANIFEST,
                        },
                        {MANIFEST},
                        collect=True,
                    )
                )
                if (
                    type(manifest.get("schemaVersion")) is not int
                    or manifest["schemaVersion"] != 2
                    or manifest.get("mediaType") != MANIFEST
                ):
                    raise _invalid()
                layers = manifest.get("layers")
                if not isinstance(layers, list) or not 1 <= len(layers) <= 256:
                    raise _invalid()
                config = _decode(
                    checked(manifest.get("config"), {CONFIG}, collect=True)
                )
                rootfs = config.get("rootfs")
                if (
                    not isinstance(config.get("architecture"), str)
                    or not isinstance(config.get("os"), str)
                    or not isinstance(rootfs, dict)
                    or rootfs.get("type") != "layers"
                ):
                    raise _invalid()
                diffids = rootfs.get("diff_ids")
                if (
                    not isinstance(diffids, list)
                    or len(diffids) != len(layers)
                    or any(
                        not isinstance(x, str) or not DIGEST.fullmatch(x)
                        for x in diffids
                    )
                ):
                    raise _invalid()
                for layer in layers:
                    checked(layer, LAYER_TYPES, collect=False)
            # Re-read the index, and compare metadata after scanning.
            if _decode(_read(root, "index.json", MAX_JSON)[0]) != index:
                raise _invalid()
    except (OSError, TypeError, KeyError) as error:
        raise _invalid() from error
    return {
        "descriptor_bytes_verified": True,
        "manifest_digests": sorted(unique),
        "verified_blob_count": len(blobs),
        "verified_bytes": consumed,
        "image_runtime_verified": False,
        "release_authoritative": False,
    }
