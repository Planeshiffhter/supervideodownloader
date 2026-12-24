import pytest
from core.prod_batch3.f53_malware_gate import PreTransferMalwareGateService
from core.prod_batch3.repositories import Batch3SqliteDatabase, DomainValidationError


@pytest.fixture
def db(tmp_path):
    db = Batch3SqliteDatabase(
        tmp_path / "fixture.db", signing_secret="s" * 32, encryption_key="e" * 32
    )
    yield db
    db.close()


def policy(db, **kwargs):
    return PreTransferMalwareGateService(db).create_policy(
        "a", "owner", policy_name="fixture", allowed_containers=["text"], **kwargs
    )[1]


def scan(db, p, payload=b"synthetic", filename="fixture.txt"):
    return PreTransferMalwareGateService(db).scan_file_bytes(
        "a",
        "owner",
        p["policy_id"],
        filename=filename,
        file_bytes=payload,
        expected_version=1,
    )


def test_heuristics_not_clearance(db):
    p = policy(db)
    result = scan(db, p)
    assert result["latest_verdict"]["verdict"] == "held_pending_scan"
    assert not result["latest_verdict"]["release_authorized"]


@pytest.mark.parametrize("payload", [b"", b"x" * (1024 * 1024 + 1)])
def test_invalid_payload(db, payload):
    p = policy(db)
    with pytest.raises(DomainValidationError):
        scan(db, p, payload)


def test_invalid_filename(db):
    p = policy(db)
    with pytest.raises(DomainValidationError):
        scan(db, p, filename="../fixture.txt")


def test_oversized_literal(db):
    with pytest.raises(DomainValidationError):
        policy(db, yara_patterns=["x" * 1025])


def test_scan_rollback(db, monkeypatch):
    p = policy(db)

    def fail(**kwargs):
        raise RuntimeError("forced outbox failure")

    monkeypatch.setattr(db, "emit_cloudevent", fail)
    with pytest.raises(RuntimeError):
        scan(db, p)
    assert (
        db.conn.execute("SELECT COUNT(*) FROM svd_b3_scan_verdicts").fetchone()[0] == 0
    )


def test_raw_replay_scope_and_conflict(db):
    from core.prod_batch3.repositories import ResourceNotFoundError

    p = policy(db)
    svc = PreTransferMalwareGateService(db)
    pid = p["policy_id"]
    params = dict(
        filename="fixture.txt",
        file_bytes=b"synthetic",
        expected_version=1,
        idempotency_key="one",
    )
    first = svc.scan_file_bytes("a", "owner", pid, **params)
    replay = svc.scan_file_bytes("a", "owner", pid, **params)
    assert (
        replay["replayed"]
        and replay["latest_verdict"] == first["latest_verdict"]
        and replay["total_scanned"] == 1
    )
    with pytest.raises(DomainValidationError):
        svc.scan_file_bytes("a", "owner", pid, **dict(params, file_bytes=b"changed"))
    with pytest.raises(ResourceNotFoundError):
        svc.get_policy("a", pid, actor_id="other")
    with pytest.raises(ResourceNotFoundError):
        svc.scan_file_bytes("a", "other", pid, **params)


def test_budget_exhaustion_never_releases(db, monkeypatch):
    import core.prod_batch3.f53_malware_gate as mod

    p = policy(db, max_scan_budget_ms=1)
    clock = iter([0.0, 0.1])
    monkeypatch.setattr(mod.time, "perf_counter", lambda: next(clock))
    result = scan(db, p)
    assert result["latest_verdict"]["verdict"] == "reject"
    assert "rule:budget_exhausted" in result["latest_verdict"]["matched_rules"]
    assert not result["latest_verdict"]["release_authorized"]
