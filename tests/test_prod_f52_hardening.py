import pytest
from core.prod_batch3.f52_branded_portal import BrandedPortalWatchFolderService
from core.prod_batch3.repositories import Batch3SqliteDatabase, DomainValidationError


@pytest.fixture
def db(tmp_path):
    db = Batch3SqliteDatabase(
        tmp_path / "fixture.db",
        signing_secret="s" * 32,
        encryption_key="e" * 32,
        storage_root=tmp_path / "storage",
    )
    yield db
    db.close()


def create(db, quota=1024):
    return BrandedPortalWatchFolderService(db).create_portal(
        "a",
        "owner",
        portal_slug="fixture",
        brand_name="Fixture",
        watch_subdir="inbox",
        quota_bytes=quota,
    )[1]


def upload(db, p, filename="fixture.txt", payload=b"synthetic", version=1):
    return BrandedPortalWatchFolderService(db).ingest_upload(
        "a",
        "owner",
        p["portal_id"],
        filename=filename,
        payload_bytes=payload,
        expected_version=version,
    )


@pytest.mark.parametrize("quota", [True, 1.5, 2**63 - 1])
def test_invalid_quota(db, quota):
    with pytest.raises(DomainValidationError):
        create(db, quota)


def test_traversal_filename_rejected(db):
    p = create(db)
    with pytest.raises(DomainValidationError):
        upload(db, p, filename="../synthetic.txt")


def test_upload_held_not_released(db):
    p = create(db)
    result = upload(db, p)
    assert result["latest_upload"]["scan_verdict"] == "held_pending_scan"
    assert not result["latest_upload"]["release_authorized"]


def test_create_outbox_failure_rolls_back(db, monkeypatch):
    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        create(db)
    assert BrandedPortalWatchFolderService(db).list_portals("a", "owner") == []
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b3_portals").fetchone()[0] == 0


def test_ingest_outbox_failure_rolls_back(db, monkeypatch):
    p = create(db)

    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        upload(db, p)
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b3_portal_uploads").fetchone()[0] == 0
    )


def test_private_hold_replay_quota_owner_and_retire(db):
    from core.prod_batch3.repositories import ResourceNotFoundError

    svc = BrandedPortalWatchFolderService(db)
    p = create(db, quota=12)
    pid = p["portal_id"]
    held = upload(db, p)
    assert held["bytes_used"] == 9
    assert upload(db, p)["replayed"]
    assert (
        upload(db, p, filename="second.txt", payload=b"more", version=2)[
            "latest_upload"
        ]["scan_verdict"]
        == "blocked_quota"
    )
    with pytest.raises(DomainValidationError):
        upload(db, p, payload=b"changed", version=3)
    for tenant, actor in [("a", "other"), ("b", "owner")]:
        with pytest.raises(ResourceNotFoundError):
            svc.get_portal(tenant, pid, actor_id=actor)
    assert (
        db.conn.execute(
            "SELECT COUNT(*) FROM svd_b3_f52_held WHERE payload IS NOT NULL"
        ).fetchone()[0]
        == 1
    )
    svc.delete_portal("a", "owner", pid, expected_version=3)
    assert db.conn.execute("SELECT COUNT(*) FROM svd_b3_f52_held").fetchone()[0] == 0
    with pytest.raises(ResourceNotFoundError):
        svc.get_portal("a", pid, actor_id="owner")


def test_watch_folder_private_nofollow_and_no_overwrite(db, tmp_path):
    svc = BrandedPortalWatchFolderService(db)
    p = create(db)
    pid = p["portal_id"]
    folder = svc.get_watch_folder_path("a", pid, actor_id="owner")
    folder.mkdir(mode=0o700)
    (folder / "good.txt").write_bytes(b"local fixture")
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"not intake")
    (folder / "symlink.txt").symlink_to(outside)
    (folder / "hardlink.txt").hardlink_to(outside)
    result = svc.scan_watch_folder("a", "owner", pid, expected_version=1)
    assert result["watch_folder_new_files"] == 1 and result["watch_folder_skipped"] == 2
    assert (
        svc.scan_watch_folder("a", "owner", pid, expected_version=2)[
            "watch_folder_new_files"
        ]
        == 0
    )
    assert (
        folder / "good.txt"
    ).read_bytes() == b"local fixture" and outside.read_bytes() == b"not intake"
    assert [r["filename"] for r in svc.list_uploads("a", pid, actor_id="owner")] == [
        "good.txt"
    ]


def test_marker_rejected_no_payload(db):
    p = create(db)
    result = upload(db, p, payload=b"MZsynthetic fixture")
    assert result["latest_upload"]["scan_verdict"] == "blocked_marker"
    assert result["bytes_used"] == 0 and not result["release_authorized"]
    assert db.conn.execute("SELECT payload FROM svd_b3_f52_held").fetchone()[0] is None


def test_watch_folder_symlink_directory_denied(db, tmp_path):
    svc = BrandedPortalWatchFolderService(db)
    p = create(db)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (outside / "fixture.txt").write_bytes(b"outside")
    folder = svc.get_watch_folder_path("a", p["portal_id"], actor_id="owner")
    folder.symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError):
        svc.scan_watch_folder("a", "owner", p["portal_id"], expected_version=1)
    assert svc.list_uploads("a", p["portal_id"], actor_id="owner") == []


def test_oversize_and_stale_version(db):
    from core.prod_batch3.repositories import OptimisticLockError

    p = create(db, quota=2 * 1024 * 1024)
    with pytest.raises(DomainValidationError):
        upload(db, p, payload=b"a" * (1024 * 1024 + 1))
    upload(db, p)
    with pytest.raises(OptimisticLockError):
        upload(db, p, filename="different.txt", version=1)
