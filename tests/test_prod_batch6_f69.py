"""Production tests for R13-F69: Proxy-Free LAN Peer Cache (mDNS)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.prod_batch6.f69_lan_peer_cache import LanPeerCacheService
from core.prod_batch6.repositories import (
    Batch6SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    hmac_sha256_hex,
)

ASSET_HASH_A = "a" * 64
ASSET_HASH_B = "b" * 64
PUBKEY_FAST = "1" * 64
PUBKEY_SLOW = "2" * 64


@pytest.fixture
def env(tmp_path: Path) -> tuple[Batch6SqliteDatabase, LanPeerCacheService]:
    db = Batch6SqliteDatabase(
        tmp_path / "batch6_f69.db",
        signing_secret="test-signing-secret-f69",
        encryption_key="test-encryption-key-f69",
    )
    return db, LanPeerCacheService(db)


def test_cache_crud_idempotency_optimistic_lock_and_isolation(
    env: tuple[Batch6SqliteDatabase, LanPeerCacheService],
) -> None:
    db, svc = env

    status1, created = svc.create_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        name="Studio LAN",
        mdns_service_name="_svd-studio._udp.local",
        subnet_cidr="10.20.0.0/16",
        allow_manual_seed=True,
        idempotency_key="idem-cache-1",
    )
    assert status1 == 201
    cache_id = created["cache_id"]
    assert created["subnet_cidr"] == "10.20.0.0/16"
    assert created["version"] == 1

    # Idempotent replay returns identical result
    status2, replayed = svc.create_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        name="Studio LAN",
        mdns_service_name="_svd-studio._udp.local",
        subnet_cidr="10.20.0.0/16",
        allow_manual_seed=True,
        idempotency_key="idem-cache-1",
    )
    assert status2 == 201
    assert replayed["cache_id"] == cache_id

    # Tenant isolation
    assert svc.list_caches(tenant_id="tenant-alpha")[0]["cache_id"] == cache_id
    assert svc.list_caches(tenant_id="tenant-beta") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_cache(tenant_id="tenant-beta", cache_id=cache_id)

    # Update increments version
    updated = svc.update_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        expected_version=1,
        name="Studio LAN Primary",
        allow_manual_seed=False,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["name"] == "Studio LAN Primary"
    assert updated["allow_manual_seed"] is False
    assert updated["status"] == "paused"

    # Stale optimistic lock raises 409 conflict
    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_cache(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            cache_id=cache_id,
            expected_version=1,
            name="Stale Update",
        )
    assert exc_info.value.current_version == 2

    # Register a peer before delete to verify child cleanup
    svc.register_peer(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        peer_hostname="nas-01.local",
        lan_ip="10.20.1.10",
        quic_port=4433,
        discovery_mode="mdns",
        peer_pubkey_sha256=PUBKEY_FAST,
        cached_hashes=[ASSET_HASH_A],
        link_speed_gbps=10.0,
    )

    deleted = svc.delete_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        expected_version=2,
    )
    assert deleted["deleted"] is True
    assert deleted["peers_removed"] == 1
    assert deleted["version"] == 3

    with pytest.raises(ResourceNotFoundError):
        svc.get_cache(tenant_id="tenant-alpha", cache_id=cache_id)

    with db.connect() as conn:
        peer_count = conn.execute(
            "SELECT COUNT(*) FROM svd_b6_lan_peers WHERE cache_id = ?",
            (cache_id,),
        ).fetchone()[0]
        event_types = [
            row[0]
            for row in conn.execute(
                """
                SELECT event_type FROM svd_b6_cloudevents_outbox
                WHERE tenant_id = ? ORDER BY created_at ASC
                """,
                ("tenant-alpha",),
            ).fetchall()
        ]
    assert peer_count == 0
    assert "svd.r13_f69.cache.created" in event_types
    assert "svd.r13_f69.cache.deleted" in event_types


def test_reject_public_cidr_and_invalid_mdns(
    env: tuple[Batch6SqliteDatabase, LanPeerCacheService],
) -> None:
    _, svc = env

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_cache(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            name="Bad Public WAN",
            subnet_cidr="8.8.8.0/24",
        )
    assert exc_info.value.code == "NON_PRIVATE_SUBNET"

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_cache(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            name="Bad mDNS Suffix",
            mdns_service_name="_svd-lan._udp.example.com",
            subnet_cidr="192.168.1.0/24",
        )
    assert exc_info.value.code == "INVALID_MDNS_SERVICE_NAME"


def test_register_peer_validation_and_manual_seed_guard(
    env: tuple[Batch6SqliteDatabase, LanPeerCacheService],
) -> None:
    _, svc = env

    _, cache = svc.create_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        name="Edit Bay Cache",
        subnet_cidr="192.168.10.0/24",
        allow_manual_seed=False,
    )
    cache_id = cache["cache_id"]

    # Out-of-subnet private IP rejected
    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_peer(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            cache_id=cache_id,
            peer_hostname="other-vlan.local",
            lan_ip="10.0.0.5",
            peer_pubkey_sha256=PUBKEY_FAST,
            cached_hashes=[ASSET_HASH_A],
        )
    assert exc_info.value.code == "PEER_OUTSIDE_SUBNET"

    # Public IP rejected
    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_peer(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            cache_id=cache_id,
            peer_hostname="wan-node.local",
            lan_ip="8.8.8.8",
            peer_pubkey_sha256=PUBKEY_FAST,
            cached_hashes=[ASSET_HASH_A],
        )
    assert exc_info.value.code == "PEER_OUTSIDE_SUBNET"

    # Manual seed rejected when allow_manual_seed=False
    with pytest.raises(DomainValidationError) as exc_info:
        svc.register_peer(
            tenant_id="tenant-alpha",
            actor_id="actor-1",
            cache_id=cache_id,
            peer_hostname="seed-box.local",
            lan_ip="192.168.10.20",
            discovery_mode="manual_seed",
            peer_pubkey_sha256=PUBKEY_FAST,
            cached_hashes=[ASSET_HASH_A],
        )
    assert exc_info.value.code == "MANUAL_SEED_DISABLED"


def test_resolve_asset_selects_fastest_peer_and_handles_miss(
    env: tuple[Batch6SqliteDatabase, LanPeerCacheService],
) -> None:
    db, svc = env

    _, cache = svc.create_cache(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        name="Render LAN",
        subnet_cidr="192.168.50.0/24",
        allow_manual_seed=True,
    )
    cache_id = cache["cache_id"]

    svc.register_peer(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        peer_hostname="workstation-slow.local",
        lan_ip="192.168.50.11",
        quic_port=4433,
        discovery_mode="mdns",
        peer_pubkey_sha256=PUBKEY_SLOW,
        cached_hashes=[ASSET_HASH_A],
        link_speed_gbps=2.5,
    )
    fast_peer = svc.register_peer(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        peer_hostname="nas-fast.local",
        lan_ip="192.168.50.12",
        quic_port=4433,
        discovery_mode="manual_seed",
        peer_pubkey_sha256=PUBKEY_FAST,
        cached_hashes=[ASSET_HASH_A],
        link_speed_gbps=10.0,
    )

    asset_size = 500_000_000  # 500 MB
    hit = svc.resolve_asset(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        asset_sha256=ASSET_HASH_A,
        asset_size_bytes=asset_size,
    )
    expected_token = hmac_sha256_hex(
        db.signing_secret,
        f"tenant-alpha|{cache_id}|{fast_peer['peer_id']}|{ASSET_HASH_A}",
    )
    assert hit["cache_hit"] is True
    assert hit["candidate_count"] == 2
    assert hit["selected_peer"]["peer_id"] == fast_peer["peer_id"]
    assert hit["selected_peer"]["link_speed_gbps"] == 10.0
    assert hit["peer_auth_token"] == expected_token
    assert hit["wan_bytes_saved"] == asset_size
    assert hit["estimated_transfer_sec"] == round(
        (asset_size * 8.0) / 10_000_000_000.0, 4
    )

    miss = svc.resolve_asset(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        cache_id=cache_id,
        asset_sha256=ASSET_HASH_B,
        asset_size_bytes=asset_size,
    )
    assert miss == {
        "cache_hit": False,
        "selected_peer": None,
        "candidate_count": 0,
        "peer_auth_token": None,
        "wan_bytes_saved": 0,
        "fallback": "origin_wan",
    }
