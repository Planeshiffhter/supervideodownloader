"""Pytest suite for R13-F77: High-Latency Satellite/Edge Mode."""

from __future__ import annotations

import hmac
from pathlib import Path

import pytest

from core.prod_batch8.f77_satellite_edge import SatelliteEdgeService
from core.prod_batch8.repositories import (
    Batch8SqliteDatabase,
    DomainValidationError,
    OptimisticLockError,
    ResourceNotFoundError,
    SSRFBlockedError,
    hmac_sha256_hex,
    sha256_hex,
)


def _make_service(tmp_path: Path) -> tuple[Batch8SqliteDatabase, SatelliteEdgeService]:
    db = Batch8SqliteDatabase(
        tmp_path / "batch8_f77.db",
        signing_secret="test-signing-secret-f77",
        encryption_key="test-encryption-key-f77",
    )
    return db, SatelliteEdgeService(db)


def test_create_get_list_update_delete_lifecycle(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    status, created = svc.create_link(
        tenant_id="t-alpha",
        actor_id="u-1",
        link_name="LEO-Polar-1",
        endpoint_url="https://edge.satellite-example.org/uplink",
        rtt_ms=600.0,
        packet_loss_pct=5.0,
        max_fec_overhead_pct=35.0,
    )
    assert status == 201
    link_id = created["link_id"]
    assert created["version"] == 1
    assert created["status"] == "active"
    assert created["effective_utilization_pct"] >= 75.0
    overhead = (created["fec_parity_shards"] / created["fec_data_shards"]) * 100.0
    assert overhead <= 35.0

    listed = svc.list_links(tenant_id="t-alpha")
    assert len(listed) == 1
    assert listed[0]["link_id"] == link_id

    fetched = svc.get_link(tenant_id="t-alpha", link_id=link_id)
    assert fetched["link_id"] == link_id
    assert fetched["fec_blocks"] == []

    updated = svc.update_link(
        tenant_id="t-alpha",
        actor_id="u-1",
        link_id=link_id,
        expected_version=1,
        rtt_ms=650.0,
        packet_loss_pct=12.0,
        max_fec_overhead_pct=35.0,
        status="degraded",
    )
    assert updated["version"] == 2
    assert updated["status"] == "degraded"
    assert (updated["fec_parity_shards"] / updated["fec_data_shards"]) * 100.0 <= 35.0

    deleted = svc.delete_link(tenant_id="t-alpha", actor_id="u-1", link_id=link_id)
    assert deleted["deleted"] is True

    with pytest.raises(ResourceNotFoundError):
        svc.get_link(tenant_id="t-alpha", link_id=link_id)
    assert svc.list_links(tenant_id="t-alpha") == []

    with db.connect() as conn:
        usage_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b8_usage_ledger WHERE tenant_id = ?",
            ("t-alpha",),
        ).fetchone()["cnt"]
        ce_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b8_cloudevents_outbox WHERE tenant_id = ?",
            ("t-alpha",),
        ).fetchone()["cnt"]
    assert usage_count == 3
    assert ce_count == 3


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://edge.satellite-example.org/uplink",
        "https://localhost/uplink",
        "https://127.0.0.1/uplink",
        "https://10.0.0.5/uplink",
        "https://192.168.1.10/uplink",
        "https://169.254.169.254/latest/meta-data/",
        "https://ground.internal/uplink",
    ],
)
def test_ssrf_blocks_insecure_or_private_endpoints(
    tmp_path: Path, bad_url: str
) -> None:
    _, svc = _make_service(tmp_path)
    with pytest.raises(SSRFBlockedError):
        svc.create_link(
            tenant_id="t-sec",
            actor_id="u-1",
            link_name="Bad-Link",
            endpoint_url=bad_url,
        )


def test_long_rtt_bbr_utilization_and_dynamic_fec_cap(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="t-perf",
        actor_id="u-1",
        link_name="GEO-Link",
        endpoint_url="https://geo.satellite-example.org/ingest",
        rtt_ms=600.0,
        packet_loss_pct=5.0,
        max_fec_overhead_pct=35.0,
    )
    assert link["effective_utilization_pct"] >= 75.0
    assert (link["fec_parity_shards"] / link["fec_data_shards"]) * 100.0 <= 35.0

    _, capped = svc.create_link(
        tenant_id="t-perf",
        actor_id="u-1",
        link_name="Lossy-Capped",
        endpoint_url="https://lossy.satellite-example.org/ingest",
        rtt_ms=600.0,
        packet_loss_pct=25.0,
        max_fec_overhead_pct=20.0,
    )
    assert (capped["fec_parity_shards"] / capped["fec_data_shards"]) * 100.0 <= 20.0


def test_fec_encode_recover_and_unrecoverable_loss(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="t-fec",
        actor_id="u-1",
        link_name="FEC-Test",
        endpoint_url="https://fec.satellite-example.org/uplink",
        rtt_ms=600.0,
        packet_loss_pct=5.0,
        max_fec_overhead_pct=35.0,
    )
    link_id = link["link_id"]
    parity_shards = link["fec_parity_shards"]
    assert parity_shards >= 2

    payload = b"telemetry-frame-" * 17 + b"EOF"
    block = svc.encode_and_recover_block(
        tenant_id="t-fec",
        actor_id="u-1",
        link_id=link_id,
        payload_bytes=payload,
        drop_shard_indices=[0, 3],
    )
    assert block["verified"] is True
    assert block["recovered_shards"] == 2
    assert block["payload_sha256"] == sha256_hex(payload)
    assert block["recovered_sha256"] == sha256_hex(payload)
    assert block["overhead_pct"] <= 35.0

    # Mixed drop: 1 data shard + 1 parity shard (total drops == parity_shards) is still recoverable
    mixed = svc.encode_and_recover_block(
        tenant_id="t-fec",
        actor_id="u-1",
        link_id=link_id,
        payload_bytes=payload,
        drop_shard_indices=[1, link["fec_data_shards"]],
    )
    assert mixed["verified"] is True
    assert mixed["recovered_shards"] == 1

    # Dropping more shards than parity_shards must raise UNRECOVERABLE_LOSS
    too_many = list(range(parity_shards + 1))
    with pytest.raises(DomainValidationError) as exc_info:
        svc.encode_and_recover_block(
            tenant_id="t-fec",
            actor_id="u-1",
            link_id=link_id,
            payload_bytes=payload,
            drop_shard_indices=too_many,
        )
    assert exc_info.value.code == "UNRECOVERABLE_LOSS"


def test_cross_tenant_isolation(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="tenant-a",
        actor_id="u-a",
        link_name="Private-A",
        endpoint_url="https://a.satellite-example.org/uplink",
    )
    link_id = link["link_id"]

    assert svc.list_links(tenant_id="tenant-b") == []
    with pytest.raises(ResourceNotFoundError):
        svc.get_link(tenant_id="tenant-b", link_id=link_id)
    with pytest.raises(ResourceNotFoundError):
        svc.update_link(
            tenant_id="tenant-b",
            actor_id="u-b",
            link_id=link_id,
            expected_version=1,
            status="paused",
        )
    with pytest.raises(ResourceNotFoundError):
        svc.encode_and_recover_block(
            tenant_id="tenant-b",
            actor_id="u-b",
            link_id=link_id,
            payload_bytes=b"intrusion",
        )
    with pytest.raises(ResourceNotFoundError):
        svc.delete_link(tenant_id="tenant-b", actor_id="u-b", link_id=link_id)


def test_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    status1, first = svc.create_link(
        tenant_id="t-idem",
        actor_id="u-1",
        link_name="Idem-Link",
        endpoint_url="https://idem.satellite-example.org/uplink",
        rtt_ms=600.0,
        packet_loss_pct=5.0,
        max_fec_overhead_pct=35.0,
        idempotency_key="key-001",
    )
    status2, second = svc.create_link(
        tenant_id="t-idem",
        actor_id="u-1",
        link_name="Idem-Link",
        endpoint_url="https://idem.satellite-example.org/uplink",
        rtt_ms=600.0,
        packet_loss_pct=5.0,
        max_fec_overhead_pct=35.0,
        idempotency_key="key-001",
    )
    assert status1 == 201
    assert status2 == 201
    assert first["link_id"] == second["link_id"]

    with pytest.raises(DomainValidationError) as exc_info:
        svc.create_link(
            tenant_id="t-idem",
            actor_id="u-1",
            link_name="Different-Name",
            endpoint_url="https://idem.satellite-example.org/uplink",
            rtt_ms=600.0,
            packet_loss_pct=5.0,
            max_fec_overhead_pct=35.0,
            idempotency_key="key-001",
        )
    assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"


def test_optimistic_lock_conflict(tmp_path: Path) -> None:
    _, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="t-opt",
        actor_id="u-1",
        link_name="Lock-Test",
        endpoint_url="https://lock.satellite-example.org/uplink",
    )
    link_id = link["link_id"]

    updated = svc.update_link(
        tenant_id="t-opt",
        actor_id="u-1",
        link_id=link_id,
        expected_version=1,
        status="paused",
    )
    assert updated["version"] == 2

    with pytest.raises(OptimisticLockError) as exc_info:
        svc.update_link(
            tenant_id="t-opt",
            actor_id="u-1",
            link_id=link_id,
            expected_version=1,
            status="active",
        )
    assert exc_info.value.current_version == 2


def test_cascading_delete_prevents_resurrection(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="t-del",
        actor_id="u-1",
        link_name="Cascade-Link",
        endpoint_url="https://cascade.satellite-example.org/uplink",
    )
    link_id = link["link_id"]

    svc.encode_and_recover_block(
        tenant_id="t-del",
        actor_id="u-1",
        link_id=link_id,
        payload_bytes=b"block-one-payload",
        drop_shard_indices=[0],
    )
    svc.encode_and_recover_block(
        tenant_id="t-del",
        actor_id="u-1",
        link_id=link_id,
        payload_bytes=b"block-two-payload",
        drop_shard_indices=[2],
    )

    fetched = svc.get_link(tenant_id="t-del", link_id=link_id)
    assert len(fetched["fec_blocks"]) == 2

    deleted = svc.delete_link(tenant_id="t-del", actor_id="u-1", link_id=link_id)
    assert deleted["cascade_deleted_blocks"] == 2

    with db.connect() as conn:
        link_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b8_f77_sat_links WHERE link_id = ?",
            (link_id,),
        ).fetchone()["cnt"]
        block_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b8_f77_fec_blocks WHERE link_id = ?",
            (link_id,),
        ).fetchone()["cnt"]
    assert link_cnt == 0
    assert block_cnt == 0

    with pytest.raises(ResourceNotFoundError):
        svc.encode_and_recover_block(
            tenant_id="t-del",
            actor_id="u-1",
            link_id=link_id,
            payload_bytes=b"should-not-resurrect",
        )


def test_usage_ledger_and_cloudevents_hmac_verification(tmp_path: Path) -> None:
    db, svc = _make_service(tmp_path)

    _, link = svc.create_link(
        tenant_id="t-audit",
        actor_id="u-audit",
        link_name="Audit-Link",
        endpoint_url="https://audit.satellite-example.org/uplink",
    )
    block = svc.encode_and_recover_block(
        tenant_id="t-audit",
        actor_id="u-audit",
        link_id=link["link_id"],
        payload_bytes=b"signed-payload-data",
        drop_shard_indices=[0],
    )
    assert block["verified"] is True

    with db.connect() as conn:
        ce_rows = conn.execute(
            """
            SELECT event_id, specversion, event_type, source, subject, tenant_id,
                   created_at, data_json, signature_hmac
            FROM svd_b8_cloudevents_outbox
            WHERE tenant_id = ?
            ORDER BY created_at ASC
            """,
            ("t-audit",),
        ).fetchall()
        usage_rows = conn.execute(
            """
            SELECT feature_id, operation, units
            FROM svd_b8_usage_ledger
            WHERE tenant_id = ?
            ORDER BY created_at ASC
            """,
            ("t-audit",),
        ).fetchall()

    assert len(ce_rows) == 2
    for row in ce_rows:
        sig_payload = (
            f"{row['specversion']}|{row['event_id']}|{row['event_type']}"
            f"|{row['source']}|{row['subject']}|{row['tenant_id']}"
            f"|{row['created_at']}|{row['data_json']}"
        )
        expected_sig = hmac_sha256_hex(db.signing_secret, sig_payload)
        assert hmac.compare_digest(row["signature_hmac"], expected_sig)

    assert len(usage_rows) == 2
    assert {r["feature_id"] for r in usage_rows} == {"R13-F77"}
    assert {r["operation"] for r in usage_rows} == {
        "create_link",
        "encode_and_recover_block",
    }
