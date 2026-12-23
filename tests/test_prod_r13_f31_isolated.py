"""F31 local release catalog integrity regressions."""

import json

import pytest

from core.prod_batch15.f31_sovereign_deploy import SovereignDeployBundleService
from core.prod_batch15.repositories import (
    Batch15SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
)

DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def state(tmp_path):
    db = Batch15SqliteDatabase(tmp_path / "release.db", signing_secret="s" * 32)
    return db, SovereignDeployBundleService(db)


def create(svc, **kwargs):
    return svc.create_release(
        **(
            {
                "tenant_id": "a",
                "actor_id": "alice",
                "release_tag": "v1.0.0",
                "chart_version": "1.0.0",
                "images": [
                    {
                        "component_name": "app",
                        "image_ref": "registry.invalid/app",
                        "digest_sha256": DIGEST,
                    }
                ],
                "idempotency_key": "create",
            }
            | kwargs
        )
    )


def test_atomic_release_and_replay(state, monkeypatch):
    db, svc = state
    real = db.emit_cloudevent

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(svc)
    assert svc.list_releases("a") == []
    monkeypatch.setattr(db, "emit_cloudevent", real)
    _, doc = create(svc)
    assert create(svc)[1] == doc
    assert len(svc.list_releases("a")) == 1


def test_pinned_values_not_release_claim(state):
    _, svc = state
    _, doc = create(svc)
    values = json.loads(doc["helm_values_yaml"])
    assert values["images"]["app"]["ref"] == "registry.invalid/app@" + DIGEST
    assert doc["status"] == "draft"
    verdict = svc.verify_attestation("a", doc["release_id"])
    assert (
        verdict["valid"]
        and not verdict["artifact_bytes_verified"]
        and not verdict["release_authoritative"]
    )


def test_catalog_integrity_binds_images(state):
    db, svc = state
    _, doc = create(svc)
    with db.connect() as conn:
        conn.execute(
            "UPDATE supervideodownloader_release_images_f31 SET digest_sha256=?",
            ("sha256:" + "b" * 64,),
        )
    assert not svc.verify_attestation("a", doc["release_id"])["valid"]


def test_actor_replay_and_delete(state):
    _, svc = state
    _, doc = create(svc)
    with pytest.raises(DomainValidationError):
        create(svc, actor_id="bob")
    with pytest.raises(ResourceNotFoundError):
        svc.delete_release(
            tenant_id="a",
            actor_id="bob",
            release_id=doc["release_id"],
            expected_version=1,
        )
    svc.delete_release(
        tenant_id="a",
        actor_id="alice",
        release_id=doc["release_id"],
        expected_version=1,
    )
    with pytest.raises(ResourceNotFoundError):
        create(svc)


@pytest.mark.parametrize(
    "data",
    [
        {"release_tag": "v1\nunsafe: true"},
        {"air_gapped": "false"},
        {
            "images": [
                {
                    "component_name": "app\ninvalid",
                    "image_ref": "registry.invalid/app",
                    "digest_sha256": DIGEST,
                }
            ]
        },
        {
            "images": [
                {
                    "component_name": "app",
                    "image_ref": "registry.invalid/app@sha256:" + "b" * 64,
                    "digest_sha256": DIGEST,
                }
            ]
        },
    ],
)
def test_invalid_release_input(state, data):
    _, svc = state
    with pytest.raises(DomainValidationError):
        create(svc, **data)


def make_layout(root):
    import hashlib
    import io
    import tarfile
    from core.prod_batch15.f31_local_oci import MANIFEST, CONFIG

    root.mkdir()
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def blob(data, media):
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return {"digest": "sha256:" + digest, "size": len(data), "mediaType": media}

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        info = tarfile.TarInfo("fixture.txt")
        content = b"harmless fixture"
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    layer = blob(stream.getvalue(), "application/vnd.oci.image.layer.v1.tar")
    config = blob(
        json.dumps(
            {
                "architecture": "amd64",
                "os": "linux",
                "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
            }
        ).encode(),
        CONFIG,
    )
    manifest = blob(
        json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": config,
                "layers": [layer],
            }
        ).encode(),
        MANIFEST,
    )
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (root / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": [manifest]})
    )
    return manifest["digest"], blobs / layer["digest"][7:]


def test_actual_layout_preflight_and_changed_bytes(state, tmp_path):
    db, svc = state
    root = tmp_path / "oci"
    digest, layer = make_layout(root)
    _, doc = create(
        svc,
        images=[
            {
                "component_name": "app",
                "image_ref": "registry.invalid/app",
                "digest_sha256": digest,
            }
        ],
    )
    report = svc.verify_local_release("a", doc["release_id"], root, expected_version=1)
    assert report["descriptor_bytes_verified"] and report["verified_blob_count"] == 3
    assert not report["image_runtime_verified"] and not report["release_authoritative"]
    raw = layer.read_bytes()
    layer.write_bytes(b"x" + raw[1:])
    with pytest.raises(DomainValidationError):
        svc.verify_local_release("a", doc["release_id"], root, expected_version=1)
    layer.write_bytes(raw)
    # No symlink traversal or unexpected root manifests.
    outside = tmp_path / "outside"
    outside.write_bytes(raw)
    layer.unlink()
    layer.symlink_to(outside)
    with pytest.raises(DomainValidationError):
        svc.verify_local_release("a", doc["release_id"], root, expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        svc.verify_local_release("b", doc["release_id"], root, expected_version=1)


def test_delete_rolls_back(state, monkeypatch):
    db, svc = state
    _, doc = create(svc)

    def fail(**kwargs):
        raise RuntimeError("fixture outbox unavailable")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        svc.delete_release(
            tenant_id="a",
            actor_id="alice",
            release_id=doc["release_id"],
            expected_version=1,
        )
    assert svc.verify_attestation("a", doc["release_id"])["valid"]


def test_legacy_and_unpinned_metadata_not_verified(state):
    db, svc = state
    _, doc = create(svc)
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_release_images_f31 SET image_ref='registry.invalid/app'"
        )
    assert not svc.verify_attestation("a", doc["release_id"])["valid"]
    with db.use_connection() as conn:
        conn.execute(
            "UPDATE supervideodownloader_release_images_f31 SET image_ref=?",
            ("registry.invalid/app@" + DIGEST,),
        )
        conn.execute(
            "UPDATE supervideodownloader_deployment_release_meta_f31 SET status='staged'"
        )
    assert not svc.verify_attestation("a", doc["release_id"])["valid"]
