"""Comprehensive pytest suite for Feature R13-F39 Standalone Desktop Application."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import ssl
import struct
import time
from typing import Any

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
import pytest

from apps.desktop.src.delta_sync_worker import (
    CircuitState,
    ConflictPolicy,
    DeltaOperation,
    DeltaSyncWorker,
    SyncCircuitBreaker,
    reconcile_deltas,
)
from apps.desktop.src.native_bridge import (
    ALLOWED_IPC_METHODS,
    IPC_URI_PREFIX,
    MAX_NATIVE_MESSAGE_BYTES,
    AdaptiveSpeedBoosterPlanner,
    AirGapPolicy,
    AirGapViolationError,
    DesktopTelemetryBudget,
    GlobalHotkeyRegistry,
    NativeMessagingBridge,
    NativeMessagingError,
    OSKeychainStore,
    OSNotificationDispatcher,
    OSPlatform,
    SHA256IntegrityVerifier,
    SignedUpdaterVerifier,
    SystemTrayDropZone,
    TLS13PinValidator,
    TypedLocalIPCRouter,
    WatchedFolderScanner,
    build_local_ipc_http_app,
    decode_native_message,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    encode_native_message,
)
from apps.desktop.src.offline_store import (
    SYNC_STATE_TABLE,
    LocalVaultCipher,
    OfflineStore,
    TenantIsolationError,
    VaultIntegrityError,
    verify_scope_access,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "contracts"
    / "col-22"
    / "contracts.desktop.shell.v1.schema.json"
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _ipc_envelope(
    method: str,
    payload: dict[str, Any],
    *,
    tenant_id: str = "tenant-alpha",
    device_id: str = "dev-win11-01",
    request_id: str = "req-001",
) -> dict[str, Any]:
    return {
        "uri": f"{IPC_URI_PREFIX}{method}",
        "method": method,
        "request_id": request_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "payload": payload,
        "timestamp": _now_iso(),
    }


def _validate_against_def(
    instance: dict[str, Any],
    def_name: str,
    schema: dict[str, Any],
) -> None:
    """Strict pure-stdlib validator for COL-22 JSON Schema 2020-12 definitions."""
    defs = schema["$defs"]
    spec = defs[def_name]
    assert isinstance(instance, dict)
    for req_key in spec.get("required", []):
        assert req_key in instance, f"Missing required field {req_key} for {def_name}"
    props = spec.get("properties", {})
    if spec.get("additionalProperties") is False:
        extra = set(instance.keys()) - set(props.keys())
        assert not extra, f"Unexpected extra fields {extra} for {def_name}"

    for key, val in instance.items():
        if key not in props:
            continue
        pspec = props[key]
        if "const" in pspec:
            assert val == pspec["const"]
        if "enum" in pspec:
            assert val in pspec["enum"], f"{key}={val!r} not in {pspec['enum']}"
        if "type" in pspec:
            expected_types = pspec["type"] if isinstance(pspec["type"], list) else [pspec["type"]]
            matched = False
            for et in expected_types:
                if et == "null" and val is None:
                    matched = True
                elif et == "string" and isinstance(val, str):
                    matched = True
                elif et == "boolean" and isinstance(val, bool):
                    matched = True
                elif et == "integer" and isinstance(val, int) and not isinstance(val, bool):
                    matched = True
                elif et == "number" and isinstance(val, (int, float)) and not isinstance(val, bool):
                    matched = True
                elif et == "object" and isinstance(val, dict):
                    matched = True
                elif et == "array" and isinstance(val, list):
                    matched = True
            assert matched, f"{key}={val!r} does not match types {expected_types}"
        if "pattern" in pspec and isinstance(val, str):
            assert re.match(pspec["pattern"], val), f"{key}={val!r} failed pattern"
        if "minimum" in pspec and isinstance(val, (int, float)):
            assert val >= pspec["minimum"]
        if "items" in pspec and isinstance(val, list):
            item_ref = pspec["items"].get("$ref")
            if isinstance(item_ref, str) and item_ref.startswith("#/$defs/"):
                nested_name = item_ref.removeprefix("#/$defs/")
                for elem in val:
                    _validate_against_def(elem, nested_name, schema)


# ---------------------------------------------------------------------------
# 1. Encrypted SQLite OfflineStore, Crash Recovery & IDOR Isolation
# ---------------------------------------------------------------------------
def test_local_vault_cipher_encrypt_decrypt_and_tamper_detection() -> None:
    cipher = LocalVaultCipher("super-secret-master-key", iterations=20_000)
    aad = "tenant-alpha:dev-01"
    encrypted = cipher.encrypt_json({"url": "https://example.com/v.mp4", "token": "tok_123"}, aad=aad)
    assert "tok_123" not in encrypted
    assert cipher.decrypt_json(encrypted, aad=aad) == {
        "url": "https://example.com/v.mp4",
        "token": "tok_123",
    }

    # Wrong AAD (cross-tenant/cross-device transplant) must fail authentication.
    with pytest.raises(VaultIntegrityError):
        cipher.decrypt_json(encrypted, aad="tenant-beta:dev-01")

    # Tampered ciphertext must fail MAC verification before decryption.
    env = json.loads(encrypted)
    env["ct"] = env["ct"][:-2] + ("AA" if not env["ct"].endswith("AA") else "BB")
    with pytest.raises(VaultIntegrityError):
        cipher.decrypt_json(json.dumps(env), aad=aad)

    # Malformed envelopes must fail cleanly.
    with pytest.raises(VaultIntegrityError):
        cipher.decrypt_bytes("not-json", aad=b"")
    with pytest.raises(VaultIntegrityError):
        cipher.decrypt_bytes(json.dumps({"v": 99, "alg": "bad"}), aad=b"")


def test_offline_store_wal_encrypted_persistence_and_abrupt_poweroff_recovery(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "desktop_offline.sqlite3"
    cipher = LocalVaultCipher("vault-key-f39", iterations=15_000)

    with OfflineStore(db_file, cipher) as store:
        assert store.get_journal_mode() == "wal"

        rec = store.upsert_task(
            "tenant-alpha",
            "dev-01",
            "task-001",
            {"url": "https://cdn.example.com/movie.mkv", "title": "SecretTitle42"},
        )
        assert rec.seq == 1
        assert rec.deleted is False

        fetched = store.get_task("tenant-alpha", "dev-01", "task-001")
        assert fetched is not None
        assert fetched.payload["title"] == "SecretTitle42"

        state = store.get_sync_state("tenant-alpha", "dev-01")
        assert len(state.pending_ops) == 1
        assert state.pending_ops[0]["entity_id"] == "task-001"

        # Simulate abrupt mid-transaction crash: rollback must leave committed state intact.
        with pytest.raises(RuntimeError, match="simulated-power-loss"):
            with store.transaction() as cur:
                cur.execute(
                    f"DELETE FROM {SYNC_STATE_TABLE} WHERE tenant_id = ?",
                    ("tenant-alpha",),
                )
                raise RuntimeError("simulated-power-loss")

        assert len(store.get_sync_state("tenant-alpha", "dev-01").pending_ops) == 1

        # Verify soft delete queues a delete op.
        assert store.delete_task("tenant-alpha", "dev-01", "task-001") is True
        assert store.delete_task("tenant-alpha", "dev-01", "task-001") is False
        assert store.list_tasks("tenant-alpha", "dev-01") == []
        assert len(store.list_tasks("tenant-alpha", "dev-01", include_deleted=True)) == 1

    # Reopen store and run WAL recovery check; confirm raw DB bytes never expose plaintext.
    with OfflineStore(db_file, cipher) as reopened:
        recovery = reopened.verify_and_recover()
        assert recovery["ok"] is True
        assert recovery["integrity"].lower() == "ok"

    raw_bytes = db_file.read_bytes()
    assert b"SecretTitle42" not in raw_bytes

    # Confirm exact table name exists with required columns.
    conn = sqlite3.connect(str(db_file))
    try:
        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({SYNC_STATE_TABLE})").fetchall()}
        assert {"device_id", "tenant_id", "last_seq", "pending_ops_jsonb", "updated_at"} <= cols
    finally:
        conn.close()


def test_offline_store_strict_tenant_and_device_idor_isolation(tmp_path: Path) -> None:
    db_file = tmp_path / "idor_store.sqlite3"
    cipher = LocalVaultCipher("idor-key-f39", iterations=15_000)

    verify_scope_access("tenant-a", "dev-1", "tenant-a", "dev-1")
    with pytest.raises(TenantIsolationError):
        verify_scope_access("tenant-b", "dev-1", "tenant-a", "dev-1")
    with pytest.raises(TenantIsolationError):
        verify_scope_access("tenant-a", "dev-2", "tenant-a", "dev-1")

    with OfflineStore(db_file, cipher) as store:
        store.upsert_task("tenant-a", "dev-1", "shared-id", {"secret": "tenant-a-only"})
        assert store.get_task("tenant-b", "dev-1", "shared-id") is None
        assert store.get_task("tenant-a", "dev-2", "shared-id") is None
        assert store.list_tasks("tenant-b", "dev-1") == []

        # Even if raw SQL rows were transplanted across tenants, AEAD AAD check rejects decryption.
        with store.transaction() as cur:
            row = cur.execute(
                "SELECT encrypted_payload, updated_at FROM supervideodownloader_desktop_tasks_f39 "
                "WHERE tenant_id = 'tenant-a' AND device_id = 'dev-1'"
            ).fetchone()
            cur.execute(
                "INSERT INTO supervideodownloader_desktop_tasks_f39 "
                "(task_id, tenant_id, device_id, seq, deleted, encrypted_payload, updated_at) "
                "VALUES ('shared-id', 'tenant-b', 'dev-1', 1, 0, ?, ?)",
                (row["encrypted_payload"], row["updated_at"]),
            )
        with pytest.raises(VaultIntegrityError):
            store.get_task("tenant-b", "dev-1", "shared-id")


# ---------------------------------------------------------------------------
# 2. 64-Segment Adaptive Speed Booster & SHA-256 Verifier
# ---------------------------------------------------------------------------
def test_adaptive_speed_booster_64_segments_and_tail_rebalance() -> None:
    planner = AdaptiveSpeedBoosterPlanner(max_segments=64, min_segment_bytes=262_144)
    total = 64 * 1_048_576 + 137
    plan = planner.plan(total, accept_ranges=True, measured_mbps=500.0)
    assert plan.segment_count == 64
    assert plan.segments[0].start_byte == 0
    assert plan.segments[-1].end_byte == total - 1
    assert sum(seg.length for seg in plan.segments) == total
    for prev, nxt in zip(plan.segments, plan.segments[1:], strict=False):
        assert prev.end_byte + 1 == nxt.start_byte

    # Non-range server collapses to 1 segment.
    single = planner.plan(total, accept_ranges=False)
    assert single.segment_count == 1
    assert single.segments[0].length == total

    # Bandwidth adaptation caps segments on slower links.
    slow_plan = planner.plan(total, measured_mbps=3.5)
    assert slow_plan.segment_count == 8
    med_plan = planner.plan(total, measured_mbps=20.0)
    assert med_plan.segment_count == 16
    fast_plan = planner.plan(total, measured_mbps=80.0)
    assert fast_plan.segment_count == 32

    # Tail rebalancing splits the slowest remaining segment cleanly without gaps.
    rebalanced = planner.rebalance_tail(slow_plan, slowest_index=2, bytes_completed=1024)
    assert rebalanced.segment_count == 9
    assert sum(seg.length for seg in rebalanced.segments) == total
    for prev, nxt in zip(rebalanced.segments, rebalanced.segments[1:], strict=False):
        assert prev.end_byte + 1 == nxt.start_byte


def test_sha256_integrity_verifier(tmp_path: Path) -> None:
    payload = b"SuperVideoDownloader-R13-F39-Payload" * 5000
    target = tmp_path / "video.mp4"
    target.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    verifier = SHA256IntegrityVerifier(chunk_size=4096)
    ok_res = verifier.verify_file(target, expected)
    assert ok_res.verified is True
    assert ok_res.bytes_hashed == len(payload)

    bad_res = verifier.verify_file(target, "0" * 64)
    assert bad_res.verified is False


# ---------------------------------------------------------------------------
# 3. Browser Extension Native-Messaging Framing
# ---------------------------------------------------------------------------
def test_native_messaging_length_prefixed_framing_and_bridge() -> None:
    bridge = NativeMessagingBridge()
    enqueue_frame = {
        "protocol_version": "1.0",
        "browser": "chrome",
        "message_id": "msg-100",
        "action": "enqueue_download",
        "url": "https://cdn.example.com/lecture.mp4",
        "headers": {"User-Agent": "SVD-Ext/1.0"},
        "referrer": "https://example.com/watch",
        "filename_hint": "lecture.mp4",
        "timestamp": _now_iso(),
    }
    framed = encode_native_message(enqueue_frame)
    (declared_len,) = struct.unpack("<I", framed[:4])
    assert declared_len == len(framed) - 4

    reply = decode_native_message(bridge.handle_framed_bytes(framed))
    assert reply["ok"] is True
    assert reply["status"] == "queued"

    status_frame = {
        "protocol_version": "1.0",
        "browser": "firefox",
        "message_id": "msg-100",
        "action": "query_status",
        "timestamp": _now_iso(),
    }
    status_reply = decode_native_message(bridge.handle_framed_bytes(encode_native_message(status_frame)))
    assert status_reply["ok"] is True
    assert status_reply["status"] == "queued"

    cancel_frame = {
        "protocol_version": "1.0",
        "browser": "firefox",
        "message_id": "msg-100",
        "action": "cancel_download",
        "timestamp": _now_iso(),
    }
    cancel_reply = decode_native_message(bridge.handle_framed_bytes(encode_native_message(cancel_frame)))
    assert cancel_reply["ok"] is True
    assert cancel_reply["status"] == "cancelled"

    ping_frame = {
        "protocol_version": "1.0",
        "browser": "edge",
        "message_id": "msg-ping",
        "action": "ping",
        "timestamp": _now_iso(),
    }
    ping_reply = decode_native_message(bridge.handle_framed_bytes(encode_native_message(ping_frame)))
    assert ping_reply["status"] == "alive"

    # Reject truncated and oversized frames.
    with pytest.raises(NativeMessagingError):
        decode_native_message(b"\x01\x00")
    with pytest.raises(NativeMessagingError):
        decode_native_message(struct.pack("<I", MAX_NATIVE_MESSAGE_BYTES + 1) + b"{}")
    with pytest.raises(NativeMessagingError):
        encode_native_message({"blob": "x" * (MAX_NATIVE_MESSAGE_BYTES + 10)})


# ---------------------------------------------------------------------------
# 4. OS Keychain, Tray DropZone, Hotkeys, Watched Folder, Notifications, TLS 1.3, Signed Updater
# ---------------------------------------------------------------------------
def test_os_keychain_tray_hotkeys_watched_folder_and_notifications(tmp_path: Path) -> None:
    cipher = LocalVaultCipher("os-keychain-secret", iterations=15_000)
    vault_file = tmp_path / "keychain.json"
    kc = OSKeychainStore(cipher, target_platform=OSPlatform.MACOS_14, storage_path=vault_file)
    assert kc.backend_info["hardware_backed"] is True
    assert "keychain" in kc.backend_info["backend"]

    res = kc.put_secret("tenant-a", "dev-mac", "svd-sync", "alice", "refresh-token-xyz")
    assert res["stored"] is True
    assert "refresh-token-xyz" not in vault_file.read_text(encoding="utf-8")
    assert kc.get_secret("tenant-a", "dev-mac", "svd-sync", "alice") == "refresh-token-xyz"
    assert kc.get_secret("tenant-b", "dev-mac", "svd-sync", "alice") is None
    assert kc.delete_secret("tenant-a", "dev-mac", "svd-sync", "alice") is True
    assert kc.get_secret("tenant-a", "dev-mac", "svd-sync", "alice") is None

    # Tray drop-zone
    tray = SystemTrayDropZone()
    tray.register_zone("main-tray", accept_urls=True, accept_files=False)
    drop = tray.handle_drop("main-tray", "https://example.com/clip.mp4")
    assert drop["kind"] == "url"
    assert len(tray.dropped_items) == 1
    with pytest.raises(ValueError):
        tray.handle_drop("main-tray", "/tmp/local.torrent")

    # Global hotkeys
    hotkeys = GlobalHotkeyRegistry()
    bound = hotkeys.register("Shift+Ctrl+D", "quick_download")
    assert bound["shortcut"] == "ctrl+shift+d"
    assert hotkeys.lookup("Ctrl+Shift+D") == "quick_download"
    with pytest.raises(ValueError):
        hotkeys.register("Ctrl+Shift+D", "other_action")

    # Watched folder scanner
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    (watch_dir / "ignore.txt").write_text("noop", encoding="utf-8")
    trigger = watch_dir / "linux-iso.torrent"
    trigger.write_bytes(b"d8:announce...")
    scanner = WatchedFolderScanner()
    first = scanner.scan(watch_dir)
    assert len(first) == 1
    assert first[0]["filename"] == "linux-iso.torrent"
    assert scanner.scan(watch_dir) == []
    trigger.write_bytes(b"d8:announce-updated...")
    second = scanner.scan(watch_dir)
    assert len(second) == 1

    # OS Notifications
    notifier = OSNotificationDispatcher(target_platform=OSPlatform.WINDOWS_11)
    note = notifier.send("Download Complete", "movie.mkv verified", urgency="normal")
    assert note["channel"] == "winrt-toast"
    assert len(notifier.history) == 1


def test_tls13_pin_validator_and_signed_updater_ed25519_and_hmac(tmp_path: Path) -> None:
    cert_der = b"synthetic-der-certificate-bytes-r13-f39"
    cert_pin = hashlib.sha256(cert_der).hexdigest()
    validator = TLS13PinValidator({cert_pin})

    assert validator.validate("TLSv1.3", cert_der)["valid"] is True
    assert validator.validate("TLSv1.3", cert_pin)["valid"] is True
    assert validator.validate("TLSv1.2", cert_pin)["valid"] is False
    assert validator.validate("TLSv1.3", "f" * 64)["valid"] is False

    ctx = validator.create_tls13_ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3

    # Artifact file for updater verification
    artifact = tmp_path / "svd-4.6.0.AppImage"
    artifact_bytes = b"ELF-signed-release-binary-v4.6.0"
    artifact.write_bytes(artifact_bytes)
    artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()

    # RFC 8032 Ed25519 signing & verification
    ed_seed = hashlib.sha256(b"release-signing-seed-v1").digest()
    ed_pub = ed25519_public_key_from_seed(ed_seed)
    hmac_secret = b"release-hmac-signing-key-v1"

    updater = SignedUpdaterVerifier(
        current_version="4.5.1",
        ed25519_public_keys={"ed-key-1": ed_pub},
        hmac_keys={"hmac-key-1": hmac_secret},
    )

    base_manifest = {
        "version": "4.6.0",
        "platform": "ubuntu-24.04",
        "channel": "stable",
        "artifact_url": "https://releases.supervideodownloader.dev/4.6.0/svd.AppImage",
        "sha256": artifact_sha,
        "size_bytes": len(artifact_bytes),
        "key_id": "ed-key-1",
        "signature_alg": "ed25519",
        "published_at": _now_iso(),
    }
    ed_sig = ed25519_sign(ed_seed, updater.canonical_manifest_bytes(base_manifest))
    assert ed25519_verify(ed_pub, updater.canonical_manifest_bytes(base_manifest), ed_sig) is True
    ed_manifest = {**base_manifest, "signature_hex": ed_sig.hex()}
    assert updater.verify_manifest(ed_manifest, artifact_path=artifact)["verified"] is True

    # Tampered Ed25519 manifest fails.
    tampered_ed = {**ed_manifest, "size_bytes": len(artifact_bytes) + 1}
    assert updater.verify_manifest(tampered_ed)["verified"] is False

    # HMAC-SHA256 manifest succeeds.
    hmac_manifest_unsigned = {
        **base_manifest,
        "key_id": "hmac-key-1",
        "signature_alg": "hmac-sha256",
    }
    hmac_sig = hmac.new(
        hmac_secret,
        updater.canonical_manifest_bytes(hmac_manifest_unsigned),
        hashlib.sha256,
    ).hexdigest()
    hmac_manifest = {**hmac_manifest_unsigned, "signature_hex": hmac_sig}
    assert updater.verify_manifest(hmac_manifest, artifact_path=artifact)["verified"] is True

    # Downgrade attack (version <= current_version) rejected.
    downgrade = {**hmac_manifest_unsigned, "version": "4.5.1"}
    downgrade["signature_hex"] = hmac.new(
        hmac_secret,
        updater.canonical_manifest_bytes(downgrade),
        hashlib.sha256,
    ).hexdigest()
    assert updater.verify_manifest(downgrade)["verified"] is False


# ---------------------------------------------------------------------------
# 5. Delta Reconciliation, Conflict Diffs, Circuit Breaker & <500ms Fallback
# ---------------------------------------------------------------------------
def test_reconcile_deltas_all_policies() -> None:
    ts = _now_iso()
    local_op = DeltaOperation(
        op_id="loc-1",
        seq=3,
        entity_id="task-9",
        op_type="upsert",
        fields={"title": "Local Title", "local_only": True, "same": 1},
        updated_at=ts,
        device_id="dev-1",
    )
    remote_op = DeltaOperation(
        op_id="rem-1",
        seq=4,
        entity_id="task-9",
        op_type="upsert",
        fields={"title": "Remote Title", "remote_only": True, "same": 1},
        updated_at=ts,
        device_id="dev-2",
    )

    manual = reconcile_deltas([local_op], [remote_op], policy=ConflictPolicy.MANUAL_DIFF)
    assert len(manual.conflicts) == 1
    diff = manual.conflicts[0]
    assert diff.resolved_winner == "manual_required"
    assert len(diff.field_diffs) == 1
    assert diff.field_diffs[0].field == "title"
    assert diff.field_diffs[0].requires_manual_resolution is True
    assert len(manual.unresolved_local_ops) == 1

    local_wins = reconcile_deltas([local_op], [remote_op], policy=ConflictPolicy.LOCAL_WINS)
    assert local_wins.merged_entities["task-9"]["title"] == "Local Title"
    assert local_wins.merged_entities["task-9"]["remote_only"] is True
    assert local_wins.conflicts[0].resolved_winner == "local"

    remote_wins = reconcile_deltas([local_op], [remote_op], policy=ConflictPolicy.REMOTE_WINS)
    assert remote_wins.merged_entities["task-9"]["title"] == "Remote Title"
    assert remote_wins.merged_entities["task-9"]["local_only"] is True
    assert remote_wins.conflicts[0].resolved_winner == "remote"

    # Delete vs upsert conflict.
    del_op = DeltaOperation(
        op_id="rem-del",
        seq=5,
        entity_id="task-9",
        op_type="delete",
        fields={},
        updated_at=ts,
        device_id="dev-2",
    )
    del_conflict = reconcile_deltas([local_op], [del_op], policy=ConflictPolicy.REMOTE_WINS)
    assert "task-9" in del_conflict.deleted_entity_ids
    assert del_conflict.conflicts[0].field_diffs[0].field == "__op_type__"


async def test_delta_sync_worker_live_reconnect_manual_resolution_and_degraded_fallback(
    tmp_path: Path,
) -> None:
    cipher = LocalVaultCipher("sync-worker-key", iterations=15_000)
    db_file = tmp_path / "sync.sqlite3"

    remote_ops_payload = [
        {
            "op_id": "rem-op-1",
            "seq": 5,
            "entity_id": "task-conflict",
            "op_type": "upsert",
            "fields": {"title": "Cloud Title", "quality": "4k"},
            "updated_at": _now_iso(),
            "device_id": "dev-cloud",
        },
        {
            "op_id": "rem-op-2",
            "seq": 6,
            "entity_id": "task-remote-new",
            "op_type": "upsert",
            "fields": {"title": "From Tablet"},
            "updated_at": _now_iso(),
            "device_id": "dev-cloud",
        },
    ]

    remote_app = web.Application()
    remote_ops_key: web.AppKey[list[dict[str, Any]]] = web.AppKey("remote_ops", list)
    remote_app[remote_ops_key] = remote_ops_payload

    async def handle_sync(request: web.Request) -> web.Response:
        await request.json()
        return web.json_response({"remote_ops": request.app[remote_ops_key], "server_seq": 6})

    async def handle_slow_timeout(request: web.Request) -> web.Response:
        await asyncio.sleep(0.6)
        return web.json_response({"remote_ops": [], "server_seq": 6})

    remote_app.router.add_post("/sync", handle_sync)
    remote_app.router.add_post("/slow", handle_slow_timeout)

    async with TestServer(remote_app) as server:
        with OfflineStore(db_file, cipher) as store:
            store.upsert_task(
                "tenant-a",
                "dev-1",
                "task-conflict",
                {"title": "Offline Desktop Title", "priority": "high"},
            )
            worker = DeltaSyncWorker(
                store,
                "tenant-a",
                "dev-1",
                remote_sync_url=str(server.make_url("/sync")),
                conflict_policy=ConflictPolicy.MANUAL_DIFF,
            )
            result = await worker.sync_once()
            assert result.status == "conflict_pending"
            assert result.last_seq == 6
            assert len(result.conflicts) == 1
            assert store.get_task("tenant-a", "dev-1", "task-remote-new") is not None

            # Resolve manual conflict via UI payload.
            assert worker.resolve_manual_conflict(
                "task-conflict",
                {"title": "Merged Final Title", "quality": "4k", "priority": "high"},
            ) is True
            resolved_task = store.get_task("tenant-a", "dev-1", "task-conflict")
            assert resolved_task is not None
            assert resolved_task.payload["title"] == "Merged Final Title"
            assert worker.pending_conflicts == {}

            # Slow/unreachable endpoint triggers <500ms degraded offline fallback & trips circuit.
            cb = SyncCircuitBreaker(failure_threshold=2, recovery_timeout_s=0.05)
            degraded_worker = DeltaSyncWorker(
                store,
                "tenant-a",
                "dev-1",
                remote_sync_url=str(server.make_url("/slow")),
                fallback_timeout_s=0.12,
                circuit_breaker=cb,
            )
            r1 = await degraded_worker.sync_once()
            assert r1.status == "degraded_offline"
            assert r1.degraded_fallback_ms < 500.0
            r2 = await degraded_worker.sync_once()
            assert r2.status == "degraded_offline"
            assert r2.circuit_state == CircuitState.OPEN.value
            # While open, fallback returns almost instantaneously (<50ms).
            r3 = await degraded_worker.sync_once()
            assert r3.status == "degraded_offline"
            assert r3.degraded_fallback_ms < 50.0

            # After recovery timeout, circuit transitions to HALF_OPEN.
            await asyncio.sleep(0.06)
            assert cb.state is CircuitState.HALF_OPEN

            # Air-gapped worker performs zero network calls.
            airgap_worker = DeltaSyncWorker(
                store,
                "tenant-a",
                "dev-1",
                remote_sync_url=str(server.make_url("/sync")),
                air_gapped=True,
            )
            ag_res = await airgap_worker.sync_once()
            assert ag_res.status == "air_gapped"
            assert ag_res.degraded_fallback_ms < 50.0


# ---------------------------------------------------------------------------
# 6. Typed Local IPC Router, Loopback HTTP Adapter, Air-Gap & Budget Telemetry
# ---------------------------------------------------------------------------
async def test_typed_local_ipc_router_http_adapter_airgap_and_budgets(tmp_path: Path) -> None:
    cipher = LocalVaultCipher("ipc-vault-key", iterations=15_000)
    db_file = tmp_path / "ipc_store.sqlite3"
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"hello-desktop-ipc")
    artifact_sha = hashlib.sha256(b"hello-desktop-ipc").hexdigest()
    watch_dir = tmp_path / "drops"
    watch_dir.mkdir()
    (watch_dir / "batch.svdlink").write_text("https://example.com/1.mp4", encoding="utf-8")

    cert_pin = hashlib.sha256(b"cert").hexdigest()
    hmac_key = b"updater-hmac-secret"
    updater = SignedUpdaterVerifier(current_version="4.5.1", hmac_keys={"k1": hmac_key})
    manifest = {
        "version": "4.7.0",
        "platform": "windows-11",
        "channel": "stable",
        "artifact_url": "https://releases.supervideodownloader.dev/4.7.0/svd.exe",
        "sha256": artifact_sha,
        "size_bytes": len(b"hello-desktop-ipc"),
        "key_id": "k1",
        "signature_alg": "hmac-sha256",
        "published_at": _now_iso(),
    }
    manifest["signature_hex"] = hmac.new(
        hmac_key,
        updater.canonical_manifest_bytes(manifest),
        hashlib.sha256,
    ).hexdigest()

    telemetry = DesktopTelemetryBudget()
    with OfflineStore(db_file, cipher) as store:
        keychain = OSKeychainStore(cipher, target_platform=OSPlatform.WINDOWS_11)
        sync_worker = DeltaSyncWorker(store, "tenant-alpha", "dev-win11-01", air_gapped=True)
        router = TypedLocalIPCRouter(
            tenant_id="tenant-alpha",
            device_id="dev-win11-01",
            store=store,
            keychain=keychain,
            tls_validator=TLS13PinValidator({cert_pin}),
            updater_verifier=updater,
            sync_worker=sync_worker,
            air_gap_policy=AirGapPolicy(enabled=True, cloud_sign_in_required=False),
            telemetry=telemetry,
        )

        # Verify all allowed methods through TypedLocalIPCRouter and loopback HTTP app.
        app = build_local_ipc_http_app(router)
        async with TestClient(TestServer(app)) as client:
            health_get = await client.get("/health")
            assert health_get.status == 200
            health_head = await client.head("/health")
            assert health_head.status == 200

            r_seg = await client.post("/ipc", json=_ipc_envelope("plan_segments", {"total_bytes": 64 * 1_048_576}))
            assert r_seg.status == 200
            seg_body = await r_seg.json()
            assert seg_body["ok"] is True
            assert seg_body["result"]["segment_count"] == 64

            r_sha = await client.post(
                "/ipc",
                json=_ipc_envelope("verify_sha256", {"file_path": str(artifact), "expected_sha256": artifact_sha}),
            )
            assert (await r_sha.json())["result"]["verified"] is True

            await client.post(
                "/ipc",
                json=_ipc_envelope("keychain_put", {"service": "proxy", "account": "u1", "secret": "s1"}),
            )
            r_kc = await client.post(
                "/ipc",
                json=_ipc_envelope("keychain_get", {"service": "proxy", "account": "u1"}),
            )
            assert (await r_kc.json())["result"]["secret"] == "s1"
            r_kc_del = await client.post(
                "/ipc",
                json=_ipc_envelope("keychain_delete", {"service": "proxy", "account": "u1"}),
            )
            assert (await r_kc_del.json())["result"]["deleted"] is True

            assert (
                await (
                    await client.post("/ipc", json=_ipc_envelope("tray_register_dropzone", {"zone_id": "z1"}))
                ).json()
            )["ok"] is True
            assert (
                await (
                    await client.post(
                        "/ipc",
                        json=_ipc_envelope("hotkey_register", {"shortcut": "Ctrl+Alt+S", "action": "show_window"}),
                    )
                ).json()
            )["ok"] is True
            r_watch = await client.post(
                "/ipc",
                json=_ipc_envelope("watch_folder_scan", {"folder": str(watch_dir)}),
            )
            assert (await r_watch.json())["result"]["count"] == 1
            r_note = await client.post(
                "/ipc",
                json=_ipc_envelope("notify_send", {"title": "Ready", "body": "Offline mode active"}),
            )
            assert (await r_note.json())["ok"] is True
            r_tls = await client.post(
                "/ipc",
                json=_ipc_envelope("tls_pin_validate", {"tls_version": "TLSv1.3", "peer_sha256": cert_pin}),
            )
            assert (await r_tls.json())["result"]["valid"] is True
            r_upd = await client.post(
                "/ipc",
                json=_ipc_envelope(
                    "updater_verify_manifest",
                    {"manifest": manifest, "artifact_path": str(artifact)},
                ),
            )
            assert (await r_upd.json())["result"]["verified"] is True

            # Task CRUD + Air-gap status + Telemetry budget (<1.5s cold launch, <180MB idle RAM)
            r_up = await client.post(
                "/ipc",
                json=_ipc_envelope("task_upsert", {"task_id": "t1", "task": {"url": "https://example.com/a.mp4"}}),
            )
            assert (await r_up.json())["ok"] is True
            r_list = await client.post("/ipc", json=_ipc_envelope("task_list", {}))
            assert (await r_list.json())["result"]["count"] == 1
            r_del = await client.post("/ipc", json=_ipc_envelope("task_delete", {"task_id": "t1"}))
            assert (await r_del.json())["result"]["deleted"] is True

            r_ag = await client.post("/ipc", json=_ipc_envelope("airgap_status", {}))
            ag_data = (await r_ag.json())["result"]
            assert ag_data["air_gapped"] is True
            assert ag_data["cloud_sign_in_required"] is False

            # Cloud-requiring sync is blocked in air-gapped mode.
            r_sync_blocked = await client.post(
                "/ipc",
                json=_ipc_envelope("sync_reconcile", {"require_cloud": True}),
            )
            assert r_sync_blocked.status == 403
            assert (await r_sync_blocked.json())["error_code"] == "ERR_AIR_GAPPED"

            # Local-only sync call returns air_gapped cleanly.
            r_sync_local = await client.post("/ipc", json=_ipc_envelope("sync_reconcile", {}))
            assert (await r_sync_local.json())["result"]["status"] == "air_gapped"

            # Cold-launch (<1.5s) & idle RAM (<180MB) telemetry budget checks.
            r_tel = await client.post("/ipc", json=_ipc_envelope("telemetry_snapshot", {}))
            tel = (await r_tel.json())["result"]
            assert tel["cold_launch_ms"] < 1500.0
            assert tel["within_cold_launch_budget"] is True
            assert tel["idle_ram_mb"] < 180.0
            assert tel["within_idle_ram_budget"] is True

            # Reject unknown method, bad URI, and cross-tenant IDOR calls.
            r_bad_method = await client.post("/ipc", json=_ipc_envelope("exec_shell", {}))
            assert r_bad_method.status == 403
            assert (await r_bad_method.json())["error_code"] == "ERR_METHOD_NOT_ALLOWED"

            r_bad_uri = await client.post(
                "/ipc",
                json={
                    "uri": "invoke://remote/evil/plan_segments",
                    "method": "plan_segments",
                    "request_id": "req-bad",
                    "tenant_id": "tenant-alpha",
                    "device_id": "dev-win11-01",
                    "payload": {},
                    "timestamp": _now_iso(),
                },
            )
            assert r_bad_uri.status == 400
            assert (await r_bad_uri.json())["error_code"] == "ERR_INVALID_URI"

            r_idor = await client.post(
                "/ipc",
                json=_ipc_envelope("task_list", {}, tenant_id="tenant-evil"),
            )
            assert r_idor.status == 403
            assert (await r_idor.json())["error_code"] == "ERR_TENANT_ISOLATION"

            # AirGapPolicy direct check.
            with pytest.raises(AirGapViolationError):
                AirGapPolicy(enabled=True).assert_cloud_allowed("cloud_sign_in")


# ---------------------------------------------------------------------------
# 7. JSON Schema 2020-12 Conformance (COL-22)
# ---------------------------------------------------------------------------
async def test_col22_json_schema_conformance(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(schema["$defs"]["ipc_invocation"]["properties"]["method"]["enum"]) == ALLOWED_IPC_METHODS

    # Validate ipc_invocation & ipc_response
    inv = _ipc_envelope("airgap_status", {})
    _validate_against_def(inv, "ipc_invocation", schema)

    cipher = LocalVaultCipher("schema-key", iterations=15_000)
    with OfflineStore(tmp_path / "schema.sqlite3", cipher) as store:
        router = TypedLocalIPCRouter(
            tenant_id="tenant-alpha",
            device_id="dev-win11-01",
            store=store,
            keychain=OSKeychainStore(cipher),
        )
        resp = await router.dispatch(inv)
        _validate_against_def(resp.to_dict(), "ipc_response", schema)

        # Validate native_messaging_frame
        nm_frame = {
            "protocol_version": "1.0",
            "browser": "chrome",
            "message_id": "nm-1",
            "action": "enqueue_download",
            "url": "https://example.com/file.mp4",
            "headers": {"Accept": "*/*"},
            "referrer": None,
            "filename_hint": "file.mp4",
            "timestamp": _now_iso(),
        }
        _validate_against_def(nm_frame, "native_messaging_frame", schema)

        # Validate signed_updater_manifest
        manifest = {
            "version": "4.6.0",
            "platform": "macos-14",
            "channel": "stable",
            "artifact_url": "https://releases.supervideodownloader.dev/4.6.0/svd.dmg",
            "sha256": "a" * 64,
            "size_bytes": 1024,
            "key_id": "ed-key-1",
            "signature_alg": "ed25519",
            "signature_hex": "b" * 128,
            "published_at": _now_iso(),
        }
        _validate_against_def(manifest, "signed_updater_manifest", schema)

        # Validate delta_sync_operation, delta_sync_conflict_diff, and delta_sync_result
        op = DeltaOperation(
            op_id="op-1",
            seq=1,
            entity_id="task-1",
            op_type="upsert",
            fields={"title": "Local"},
            updated_at=_now_iso(),
            device_id="dev-win11-01",
        )
        _validate_against_def(op.to_dict(), "delta_sync_operation", schema)

        store.upsert_task("tenant-alpha", "dev-win11-01", "task-1", {"title": "Local"})
        worker = DeltaSyncWorker(store, "tenant-alpha", "dev-win11-01")
        sync_res = await worker.sync_once(
            remote_ops_override=[
                DeltaOperation(
                    op_id="op-rem",
                    seq=2,
                    entity_id="task-1",
                    op_type="upsert",
                    fields={"title": "Remote"},
                    updated_at=_now_iso(),
                    device_id="dev-remote",
                )
            ]
        )
        _validate_against_def(sync_res.to_dict(), "delta_sync_result", schema)
        assert len(sync_res.conflicts) == 1
        _validate_against_def(sync_res.conflicts[0].to_dict(), "delta_sync_conflict_diff", schema)
