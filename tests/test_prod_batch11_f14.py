"""Pytest suite for Production Batch 11 Feature R13-F14 (R24 Hybrid Lexical-Vector Search Adapter)."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from core.prod_batch11.f14_r24_hybrid_search import (
    F14_EVENT_TYPE,
    HybridSearchAdapterService,
)
from core.prod_batch11.repositories import (
    Batch11SharedRepository,
    Batch11SqliteDatabase,
    CircuitOpenError,
    DomainValidationError,
    OptimisticLockError,
    RateLimitExceededError,
    ResourceNotFoundError,
    TenantCircuitBreaker,
    TenantTokenBucketLimiter,
)

SIGNING_SECRET = "test-f14-signing-secret-key"


def _make_service(
    tmp_path: Path,
    *,
    rate_limiter: TenantTokenBucketLimiter | None = None,
    circuit_breaker: TenantCircuitBreaker | None = None,
) -> tuple[HybridSearchAdapterService, Batch11SqliteDatabase, Batch11SharedRepository]:
    db = Batch11SqliteDatabase(tmp_path / "batch11_f14.sqlite3")
    shared = Batch11SharedRepository(db, signing_secret=SIGNING_SECRET)
    service = HybridSearchAdapterService(
        db,
        signing_secret=SIGNING_SECRET,
        rate_limiter=rate_limiter,
        circuit_breaker=circuit_breaker,
    )
    return service, db, shared


def test_checkpoint_crud_lifecycle(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)

    created = service.create_checkpoint(
        "tenant-alpha",
        "actor-1",
        index_name="videos-main",
        rrf_k=60,
        vector_dims=4,
    )
    assert created["id"].startswith("chk_f14_")
    assert created["tenant_id"] == "tenant-alpha"
    assert created["index_name"] == "videos-main"
    assert created["rrf_k"] == 60
    assert created["vector_dims"] == 4
    assert created["synced_doc_count"] == 0
    assert created["status"] == "active"
    assert created["version"] == 1
    assert len(created["checkpoint_token"]) == 64
    assert len(created["audit_checksum"]) == 64
    assert created["created_at"].endswith("Z")
    assert created["updated_at"].endswith("Z")

    listed = service.list_checkpoints("tenant-alpha")
    assert len(listed) == 1
    assert listed[0]["id"] == created["id"]

    fetched = service.get_checkpoint("tenant-alpha", created["id"])
    assert fetched == created

    updated = service.update_checkpoint(
        "tenant-alpha",
        "actor-2",
        created["id"],
        expected_version=1,
        rrf_k=40,
        status="paused",
    )
    assert updated["version"] == 2
    assert updated["rrf_k"] == 40
    assert updated["status"] == "paused"
    assert updated["audit_checksum"] != created["audit_checksum"]

    deleted = service.delete_checkpoint(
        "tenant-alpha",
        "actor-2",
        created["id"],
        expected_version=2,
    )
    assert deleted["deleted"] is True
    assert deleted["id"] == created["id"]
    assert deleted["tenant_id"] == "tenant-alpha"
    assert deleted["deleted_doc_count"] == 0

    with pytest.raises(ResourceNotFoundError):
        service.get_checkpoint("tenant-alpha", created["id"])


def test_checkpoint_validation_errors(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)

    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="   ")
    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="idx", rrf_k=0)
    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="idx", rrf_k=1001)
    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="idx", vector_dims=1)
    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="idx", vector_dims=1537)

    chk = service.create_checkpoint("t1", "a1", index_name="idx-dup")
    with pytest.raises(DomainValidationError):
        service.create_checkpoint("t1", "a1", index_name="idx-dup")

    with pytest.raises(DomainValidationError):
        service.update_checkpoint(
            "t1", "a1", chk["id"], expected_version=1, status="invalid-status"
        )


def test_index_document_validation_and_token_rotation(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)
    chk = service.create_checkpoint("t1", "a1", index_name="media-idx", vector_dims=4)

    with pytest.raises(DomainValidationError):
        service.index_document(
            "t1",
            "a1",
            chk["id"],
            external_doc_id="d-bad-len",
            title="Bad dims",
            body_text="wrong length embedding",
            embedding=[0.1, 0.2, 0.3],
        )

    with pytest.raises(DomainValidationError):
        service.index_document(
            "t1",
            "a1",
            chk["id"],
            external_doc_id="d-nan",
            title="Bad float",
            body_text="nan embedding",
            embedding=[0.1, math.nan, 0.3, 0.4],
        )

    with pytest.raises(DomainValidationError):
        service.index_document(
            "t1",
            "a1",
            chk["id"],
            external_doc_id="d-inf",
            title="Bad float",
            body_text="inf embedding",
            embedding=[0.1, math.inf, 0.3, 0.4],
        )

    doc = service.index_document(
        "t1",
        "a1",
        chk["id"],
        external_doc_id="ext-100",
        title="FFmpeg transcode guide",
        body_text="How to transcode video streams quickly",
        embedding=[1.0, 0.0, 0.0, 0.0],
        metadata={"lang": "en"},
    )
    assert doc["id"].startswith("doc_f14_")
    assert doc["checkpoint_id"] == chk["id"]
    assert doc["tenant_id"] == "t1"
    assert doc["external_doc_id"] == "ext-100"
    assert doc["title"] == "FFmpeg transcode guide"
    assert len(doc["content_hash"]) == 64
    assert doc["created_at"].endswith("Z")

    chk_after = service.get_checkpoint("t1", chk["id"])
    assert chk_after["synced_doc_count"] == 1
    assert chk_after["checkpoint_token"] != chk["checkpoint_token"]

    with pytest.raises(DomainValidationError):
        service.hybrid_search(
            "t1",
            "a1",
            chk["id"],
            query_text="ffmpeg",
            query_embedding=[1.0, 0.0],
        )
    with pytest.raises(DomainValidationError):
        service.hybrid_search(
            "t1",
            "a1",
            chk["id"],
            query_text="ffmpeg",
            query_embedding=[1.0, 0.0, 0.0, 0.0],
            top_k=0,
        )


def test_deterministic_bm25_cosine_rrf_ranking(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)
    chk = service.create_checkpoint(
        "t-rank", "actor", index_name="hybrid-idx", rrf_k=60, vector_dims=4
    )

    service.index_document(
        "t-rank",
        "actor",
        chk["id"],
        external_doc_id="doc-both",
        title="Quantum video encoder",
        body_text="quantum video compression codec benchmark",
        embedding=[1.0, 0.0, 0.0, 0.0],
    )
    service.index_document(
        "t-rank",
        "actor",
        chk["id"],
        external_doc_id="doc-lex-only",
        title="Quantum codec notes",
        body_text="quantum notes about audio sync",
        embedding=[0.0, 1.0, 0.0, 0.0],
    )
    service.index_document(
        "t-rank",
        "actor",
        chk["id"],
        external_doc_id="doc-vec-only",
        title="Gardening tips",
        body_text="watering tomatoes in summer heat",
        embedding=[0.9, 0.1, 0.0, 0.0],
    )
    service.index_document(
        "t-rank",
        "actor",
        chk["id"],
        external_doc_id="doc-irrelevant",
        title="Tax filings",
        body_text="quarterly accounting spreadsheet summary",
        embedding=[0.0, 0.0, 0.0, 1.0],
    )

    res1 = service.hybrid_search(
        "t-rank",
        "actor",
        chk["id"],
        query_text="quantum video codec",
        query_embedding=[1.0, 0.0, 0.0, 0.0],
        top_k=4,
    )
    res2 = service.hybrid_search(
        "t-rank",
        "actor",
        chk["id"],
        query_text="quantum video codec",
        query_embedding=[1.0, 0.0, 0.0, 0.0],
        top_k=4,
    )

    assert res1["checkpoint_id"] == chk["id"]
    assert res1["tenant_id"] == "t-rank"
    assert res1["rrf_k"] == 60
    assert res1["total_candidates"] == 4
    assert len(res1["results"]) == 4

    order1 = [item["external_doc_id"] for item in res1["results"]]
    order2 = [item["external_doc_id"] for item in res2["results"]]
    assert order1 == order2
    assert order1[0] == "doc-both"
    assert order1[-1] == "doc-irrelevant"

    top = res1["results"][0]
    assert top["lex_rank"] == 1
    assert top["vec_rank"] == 1
    assert math.isclose(top["rrf_score"], 2.0 / (60 + 1), rel_tol=1e-9)
    assert top["bm25_score"] > 0.0
    assert math.isclose(top["vector_score"], 1.0, rel_tol=1e-9)


def test_strict_tenant_isolation(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)
    chk_a = service.create_checkpoint(
        "tenant-a", "a1", index_name="shared-name", vector_dims=4
    )
    chk_b = service.create_checkpoint(
        "tenant-b", "b1", index_name="shared-name", vector_dims=4
    )

    service.index_document(
        "tenant-a",
        "a1",
        chk_a["id"],
        external_doc_id="a-doc",
        title="Alpha secret video",
        body_text="exclusive alpha content",
        embedding=[1.0, 0.0, 0.0, 0.0],
    )
    service.index_document(
        "tenant-b",
        "b1",
        chk_b["id"],
        external_doc_id="b-doc",
        title="Beta secret video",
        body_text="exclusive beta content alpha",
        embedding=[1.0, 0.0, 0.0, 0.0],
    )

    search_a = service.hybrid_search(
        "tenant-a",
        "a1",
        chk_a["id"],
        query_text="alpha secret video",
        query_embedding=[1.0, 0.0, 0.0, 0.0],
        top_k=10,
    )
    ext_ids_a = [item["external_doc_id"] for item in search_a["results"]]
    assert ext_ids_a == ["a-doc"]
    assert "b-doc" not in ext_ids_a

    with pytest.raises(ResourceNotFoundError):
        service.get_checkpoint("tenant-a", chk_b["id"])
    with pytest.raises(ResourceNotFoundError):
        service.hybrid_search(
            "tenant-a",
            "a1",
            chk_b["id"],
            query_text="beta",
            query_embedding=[1.0, 0.0, 0.0, 0.0],
        )


def test_idempotency_replay_and_mismatch(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)

    chk1 = service.create_checkpoint(
        "t-idem",
        "a1",
        index_name="idem-idx",
        rrf_k=50,
        vector_dims=4,
        idempotency_key="key-chk-1",
    )
    chk2 = service.create_checkpoint(
        "t-idem",
        "a1",
        index_name="idem-idx",
        rrf_k=50,
        vector_dims=4,
        idempotency_key="key-chk-1",
    )
    assert chk1 == chk2

    with pytest.raises(DomainValidationError) as exc_info:
        service.create_checkpoint(
            "t-idem",
            "a1",
            index_name="idem-idx",
            rrf_k=99,
            vector_dims=4,
            idempotency_key="key-chk-1",
        )
    assert exc_info.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"

    doc1 = service.index_document(
        "t-idem",
        "a1",
        chk1["id"],
        external_doc_id="ext-idem",
        title="Idem doc",
        body_text="deduplicated document body",
        embedding=[0.5, 0.5, 0.0, 0.0],
        idempotency_key="key-doc-1",
    )
    doc2 = service.index_document(
        "t-idem",
        "a1",
        chk1["id"],
        external_doc_id="ext-idem",
        title="Idem doc",
        body_text="deduplicated document body",
        embedding=[0.5, 0.5, 0.0, 0.0],
        idempotency_key="key-doc-1",
    )
    assert doc1 == doc2
    assert service.get_checkpoint("t-idem", chk1["id"])["synced_doc_count"] == 1

    with pytest.raises(DomainValidationError) as doc_exc:
        service.index_document(
            "t-idem",
            "a1",
            chk1["id"],
            external_doc_id="ext-idem",
            title="Changed title",
            body_text="deduplicated document body",
            embedding=[0.5, 0.5, 0.0, 0.0],
            idempotency_key="key-doc-1",
        )
    assert doc_exc.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"


def test_optimistic_lock_conflict(tmp_path: Path) -> None:
    service, _db, _shared = _make_service(tmp_path)
    chk = service.create_checkpoint("t-lock", "a1", index_name="lock-idx")

    updated = service.update_checkpoint(
        "t-lock", "a1", chk["id"], expected_version=1, rrf_k=30
    )
    assert updated["version"] == 2

    with pytest.raises(OptimisticLockError) as upd_exc:
        service.update_checkpoint(
            "t-lock", "a1", chk["id"], expected_version=1, rrf_k=45
        )
    assert upd_exc.value.code == "OPTIMISTIC_LOCK_CONFLICT"
    assert upd_exc.value.current_version == 2

    with pytest.raises(OptimisticLockError) as del_exc:
        service.delete_checkpoint("t-lock", "a1", chk["id"], expected_version=1)
    assert del_exc.value.current_version == 2


def test_cascading_delete_removes_documents(tmp_path: Path) -> None:
    service, db, _shared = _make_service(tmp_path)
    chk = service.create_checkpoint(
        "t-del", "a1", index_name="cascade-idx", vector_dims=2
    )

    service.index_document(
        "t-del",
        "a1",
        chk["id"],
        external_doc_id="d1",
        title="One",
        body_text="first doc",
        embedding=[1.0, 0.0],
    )
    service.index_document(
        "t-del",
        "a1",
        chk["id"],
        external_doc_id="d2",
        title="Two",
        body_text="second doc",
        embedding=[0.0, 1.0],
    )

    deleted = service.delete_checkpoint("t-del", "a1", chk["id"], expected_version=1)
    assert deleted["deleted"] is True
    assert deleted["deleted_doc_count"] == 2

    with db.connect() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM svd_b11_f14_search_documents WHERE checkpoint_id = ?",
            (chk["id"],),
        ).fetchone()
    assert int(remaining["cnt"]) == 0


def test_rate_limiter_enforced_per_tenant(tmp_path: Path) -> None:
    now = [100.0]
    limiter = TenantTokenBucketLimiter(
        capacity=2.0,
        refill_per_second=0.0,
        clock=lambda: now[0],
    )
    service, _db, _shared = _make_service(tmp_path, rate_limiter=limiter)

    service.create_checkpoint("t-rl", "a1", index_name="rl-1")
    service.list_checkpoints("t-rl")

    with pytest.raises(RateLimitExceededError) as exc_info:
        service.list_checkpoints("t-rl")
    assert exc_info.value.code == "RATE_LIMIT_EXCEEDED"

    # Other tenant has an independent bucket.
    other = service.list_checkpoints("t-rl-other")
    assert other == []


def test_circuit_breaker_opens_after_5_failures_in_30s(tmp_path: Path) -> None:
    now = [1000.0]
    breaker = TenantCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_duration_seconds=30.0,
        clock=lambda: now[0],
    )
    service, _db, _shared = _make_service(tmp_path, circuit_breaker=breaker)

    for _ in range(4):
        assert service.record_upstream_failure("t-cb") is False
    # 5th failure within 30s opens the circuit.
    assert service.record_upstream_failure("t-cb") is True

    with pytest.raises(CircuitOpenError) as exc_info:
        service.list_checkpoints("t-cb")
    assert exc_info.value.code == "CIRCUIT_BREAKER_OPEN"

    # Unrelated tenant remains healthy.
    assert service.list_checkpoints("t-cb-healthy") == []

    # After 30s open duration, calls are permitted again.
    now[0] += 30.1
    assert service.list_checkpoints("t-cb") == []


def test_usage_ledger_and_cloudevents_outbox(tmp_path: Path) -> None:
    service, _db, shared = _make_service(tmp_path)
    chk = service.create_checkpoint(
        "t-obs", "actor-obs", index_name="obs-idx", vector_dims=2
    )
    service.index_document(
        "t-obs",
        "actor-obs",
        chk["id"],
        external_doc_id="obs-doc-1",
        title="Observability doc",
        body_text="usage ledger and cloudevents test",
        embedding=[1.0, 0.0],
    )
    service.hybrid_search(
        "t-obs",
        "actor-obs",
        chk["id"],
        query_text="observability",
        query_embedding=[1.0, 0.0],
        top_k=5,
    )

    usage_rows = shared.list_usage(tenant_id="t-obs", feature_code="R13-F14")
    ops = {row["operation"] for row in usage_rows}
    assert {"create_checkpoint", "index_document", "hybrid_search"} <= ops
    assert all(len(row["entry_hash"]) == 64 for row in usage_rows)

    events = shared.list_cloudevents(tenant_id="t-obs", event_type=F14_EVENT_TYPE)
    assert len(events) == 3
    actions = {evt["data"]["action"] for evt in events}
    assert actions == {"checkpoint.created", "document.indexed", "search.executed"}
    for evt in events:
        assert evt["specversion"] == "1.0"
        assert evt["type"] == F14_EVENT_TYPE
        assert len(evt["signature_hmac"]) == 64


def test_held_artifact_refused_and_legacy_result_hidden_atomically(tmp_path):
    import sqlite3
    from core.prod_batch10.repositories import Batch10SqliteDatabase

    svc, db, _ = _make_service(tmp_path)
    chk = svc.create_checkpoint("tenant", "operator", index_name="workspace")
    args = ("tenant", "operator", chk["id"])
    fields = dict(
        external_doc_id="fixture-name",
        title="fixture",
        body_text="fixture text",
        embedding=[1.0, 0, 0, 0],
        idempotency_key="legacy",
    )
    legacy = svc.index_document(*args, **fields)
    for changes in (
        {"external_doc_id": "f02_" + "a" * 24},
        {"external_doc_id": "f01_tx_" + "b" * 16},
        {"external_doc_id": "f01_tx_" + "b" * 16 + ".bin"},
        {"external_doc_id": ".f01_tx_" + "b" * 16 + ".pending"},
        {"metadata": {"source_kind": "transfer_artifact"}},
        {"metadata": {"fetch_id": "unknown", "release_status": "released"}},
    ):
        with pytest.raises(DomainValidationError) as held:
            svc.index_document(
                *args, **(fields | changes | {"idempotency_key": "held"})
            )
        assert held.value.code == "ARTIFACT_HELD"
    Batch10SqliteDatabase(
        db.db_path, signing_secret=SIGNING_SECRET, encryption_key="fixture"
    )
    with db.connect() as conn:
        conn.execute("""
          INSERT INTO supervideodownloader_core_f08_state_f08
          (id,tenant_id,scanner_name,audit_checksum,created_at,updated_at)
          VALUES ('fixture-scanner','tenant','fixture','fixture','2026-12-22','2026-12-22')
        """)
        conn.execute("""
          INSERT INTO svd_b10_f08_quarantine_records
          (record_id,scanner_id,tenant_id,artifact_name,artifact_sha256,verdict,receipt_hmac,created_at)
          VALUES ('fixture-record','fixture-scanner','tenant','fixture-name','fixture-sha',
                  'clean','fixture','2026-12-22')
        """)
    with pytest.raises(DomainValidationError) as replay:
        svc.index_document(*args, **fields)
    assert replay.value.code == "ARTIFACT_HELD"
    result = svc.hybrid_search(
        *args, query_text="fixture", query_embedding=[1, 0, 0, 0]
    )
    assert result["results"] == [] and result["total_candidates"] == 0
    other = svc.create_checkpoint("other", "operator", index_name="workspace")
    assert (
        svc.index_document("other", "operator", other["id"], **fields)["id"]
        != legacy["id"]
    )
    with db.connect() as conn:
        conn.execute("""
          CREATE TRIGGER fail_document_event BEFORE INSERT ON svd_b11_cloudevents_outbox
          BEGIN SELECT RAISE(ABORT,'fixture failure'); END
        """)
    safe = fields | {"external_doc_id": "safe-workspace", "idempotency_key": "retry"}
    with pytest.raises(sqlite3.IntegrityError):
        svc.index_document(*args, **safe)
    assert svc.get_checkpoint("tenant", chk["id"])["synced_doc_count"] == 1
    with db.connect() as conn:
        conn.execute("DROP TRIGGER fail_document_event")
    inserted = svc.index_document(*args, **safe)
    assert svc.index_document(*args, **safe) == inserted
    assert (
        svc.hybrid_search(*args, query_text="fixture", query_embedding=[1, 0, 0, 0])[
            "results"
        ][0]["id"]
        == inserted["id"]
    )
    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM svd_b11_usage_ledger WHERE tenant_id='tenant' AND operation='index_document'"
            ).fetchone()[0]
            == 2
        )


async def test_mounted_search_auth_and_declared_provenance(tmp_path, monkeypatch):
    from contextlib import closing
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    from app.services.prod_auth_guard import SqliteAuthRepository
    from core.prod_batch11.f14_runtime import configure_f14
    from core.prod_batch11.f14_routes import COLLECTION

    monkeypatch.setenv("SVD_SIGNING_SECRET", "s" * 32)
    monkeypatch.setenv("SVD_ENCRYPTION_KEY", "e" * 32)
    db = tmp_path / "mounted.db"
    with closing(SqliteAuthRepository(db)) as auth:
        _, operator = auth.issue_api_key(
            tenant_id="tenant", actor_id="operator", roles=["operator"]
        )
        _, viewer = auth.issue_api_key(
            tenant_id="tenant", actor_id="viewer", roles=["viewer"]
        )
        _, foreign = auth.issue_api_key(
            tenant_id="other", actor_id="viewer", roles=["viewer"]
        )
    headers = {
        "Authorization": f"Bearer {operator}",
        "Idempotency-Key": "fixture-index",
    }
    app = web.Application()
    configure_f14(app, db)
    async with TestClient(TestServer(app)) as client:
        body = {"index_name": "fixture", "vector_dims": 4}
        assert (await client.post(COLLECTION, json=body)).status == 401
        assert (
            await client.post(
                COLLECTION, json=body, headers={"Authorization": f"Bearer {viewer}"}
            )
        ).status == 403
        created = await client.post(COLLECTION, json=body, headers=headers)
        assert created.status == 201
        route = COLLECTION + "/" + (await created.json())["id"]
        doc = {
            "external_doc_id": "workspace",
            "title": "fixture",
            "body_text": "fixture text",
            "embedding": [1, 0, 0, 0],
            "source_kind": "transfer_artifact",
        }
        assert (
            await client.post(route + "/documents", json=doc, headers=headers)
        ).status == 409
        doc["source_kind"] = "workspace"
        assert (
            await client.post(route + "/documents", json=doc, headers=headers)
        ).status == 201
        query = {"query_text": "fixture", "query_embedding": [1, 0, 0, 0]}
        response = await client.post(
            route + "/search", json=query, headers={"Authorization": f"Bearer {viewer}"}
        )
        assert (
            response.status == 200 and response.headers["Cache-Control"] == "no-store"
        )
        assert len((await response.json())["results"]) == 1
        assert (
            await client.post(
                route + "/search",
                json=query,
                headers={"Authorization": f"Bearer {foreign}"},
            )
        ).status == 404


def test_known_transfer_digests_are_held_before_scan(tmp_path):
    import json
    from core.prod_batch9.repositories import Batch9SqliteDatabase

    svc, db, _ = _make_service(tmp_path)
    Batch9SqliteDatabase(
        db.db_path, signing_secret=SIGNING_SECRET, encryption_key="fixture"
    )
    chk = svc.create_checkpoint("tenant", "operator", index_name="workspace")
    args = ("tenant", "operator", chk["id"])
    first, second = "a" * 64, "b" * 64
    fields = dict(title="fixture", body_text="fixture", embedding=[1, 0, 0, 0])
    for index, digest in enumerate((first, second)):
        svc.index_document(
            *args,
            external_doc_id=digest.upper(),
            idempotency_key=f"legacy-{index}",
            **fields,
        )
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO supervideodownloader_core_f01_state_f01
            (id,tenant_id,target_url,dag_nodes_json,dag_edges_json,topo_order_json,status,payload_json,audit_checksum,created_at,updated_at)
            VALUES ('f01-fixture','tenant','https://example.com','[]','[]','[]','completed',?,'fixture','fixture','fixture')""",
            (json.dumps({"artifact_sha256": first}),),
        )
        conn.execute(
            """INSERT INTO supervideodownloader_core_f02_state_f02
            (id,tenant_id,source_url,dataset_name,total_bytes,chunk_size_bytes,expected_blake2b_256,status,payload_json,audit_checksum,created_at,updated_at)
            VALUES ('f02-fixture','tenant','https://example.com','fixture',1,1,'fixture','completed',?,'fixture','fixture','fixture')""",
            (json.dumps({"verified_artifact_sha256": second}),),
        )
    for index, digest in enumerate((first, second)):
        with pytest.raises(DomainValidationError) as held:
            svc.index_document(
                *args,
                external_doc_id=digest.upper(),
                idempotency_key=f"legacy-{index}",
                **fields,
            )
        assert held.value.code == "ARTIFACT_HELD"
    assert (
        svc.hybrid_search(*args, query_text="fixture", query_embedding=[1, 0, 0, 0])[
            "results"
        ]
        == []
    )
    other = svc.create_checkpoint("other", "operator", index_name="workspace")
    assert svc.index_document(
        "other", "operator", other["id"], external_doc_id=first.upper(), **fields
    )["id"]


def test_retention_identity_and_nested_provenance_never_enter_search(tmp_path):
    from contextlib import closing
    from core.prod_batch10.repositories import Batch10SqliteDatabase

    svc, db, _ = _make_service(tmp_path)
    checkpoint = svc.create_checkpoint("tenant", "operator", index_name="workspace")
    args = ("tenant", "operator", checkpoint["id"])
    fields = dict(title="fixture", body_text="fixture text", embedding=[1, 0, 0, 0])
    # Legacy stored scanner record alias was not a transfer ID.
    legacy = svc.index_document(
        *args,
        external_doc_id="archive/legacy-scan-record",
        **fields,
        idempotency_key="old",
    )
    Batch10SqliteDatabase(
        db.db_path, signing_secret=SIGNING_SECRET, encryption_key="fixture"
    )
    with closing(db.connect()) as conn, conn:
        conn.execute("""INSERT INTO supervideodownloader_core_f08_state_f08
          (id,tenant_id,scanner_name,audit_checksum,created_at,updated_at)
          VALUES ('scanner','tenant','fixture','fixture','2026-12-22','2026-12-22')""")
        conn.execute("""INSERT INTO svd_b10_f08_quarantine_records
          (record_id,scanner_id,tenant_id,artifact_name,artifact_sha256,verdict,receipt_hmac,created_at)
          VALUES ('legacy-scan-record','scanner','tenant','old-name','fixture-hash',
                  'clean','fixture','2026-12-22')""")
    for changes in (
        {"external_doc_id": "qr_" + "a" * 24 + ".held"},
        {"external_doc_id": "retained/.qr_" + "a" * 24 + ".pending"},
        {"external_doc_id": "private/f01_tx_" + "b" * 16 + ".bin"},
        {"external_doc_id": "archive/old-name"},
        {"external_doc_id": "legacy-scan-record"},
        {
            "external_doc_id": "nested",
            "metadata": {"details": [{"retention_record_id": "fixture"}]},
        },
    ):
        with pytest.raises(DomainValidationError) as held:
            svc.index_document(*args, **fields, **changes)
        assert held.value.code == "ARTIFACT_HELD"
    with pytest.raises(DomainValidationError):
        svc.index_document(
            *args,
            external_doc_id="archive/legacy-scan-record",
            **fields,
            idempotency_key="old",
        )
    result = svc.hybrid_search(
        *args, query_text="fixture", query_embedding=[1, 0, 0, 0]
    )
    assert result["total_candidates"] == 0 and result["results"] == []
    other = svc.create_checkpoint("other", "operator", index_name="workspace")
    assert (
        svc.index_document(
            "other",
            "operator",
            other["id"],
            external_doc_id="archive/legacy-scan-record",
            **fields,
        )["id"]
        != legacy["id"]
    )


def test_checkpoint_mutation_audit_rolls_back_and_replay_is_actor_bound(tmp_path):
    import sqlite3
    from contextlib import closing
    from concurrent.futures import ThreadPoolExecutor

    svc, db, _ = _make_service(tmp_path)
    create = dict(index_name="workspace", idempotency_key="create")
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER fail_checkpoint_event BEFORE INSERT ON svd_b11_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_checkpoint("tenant", "actor", **create)
    assert svc.list_checkpoints("tenant") == []
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER fail_checkpoint_event")
    with ThreadPoolExecutor(max_workers=2) as pool:
        one, two = list(
            pool.map(
                lambda _: svc.create_checkpoint("tenant", "actor", **create), range(2)
            )
        )
    assert one == two
    with pytest.raises(DomainValidationError):
        svc.create_checkpoint("tenant", "another", **create)
    with closing(db.connect()) as conn, conn:
        conn.execute("""CREATE TRIGGER fail_checkpoint_event BEFORE INSERT ON svd_b11_cloudevents_outbox
            BEGIN SELECT RAISE(ABORT,'fixture outage'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        svc.update_checkpoint(
            "tenant", "actor", one["id"], expected_version=1, rrf_k=50
        )
    with pytest.raises(sqlite3.IntegrityError):
        svc.delete_checkpoint("tenant", "actor", one["id"], expected_version=1)
    assert svc.get_checkpoint("tenant", one["id"]) == one
    with closing(db.connect()) as conn, conn:
        conn.execute("DROP TRIGGER fail_checkpoint_event")
    svc.delete_checkpoint("tenant", "actor", one["id"], expected_version=1)
    with pytest.raises(ResourceNotFoundError):
        svc.create_checkpoint("tenant", "actor", **create)


def test_extreme_finite_vectors_have_finite_scores_and_bad_legacy_vectors_are_hidden(
    tmp_path,
):
    from contextlib import closing

    svc, db, _ = _make_service(tmp_path)
    chk = svc.create_checkpoint("tenant", "actor", index_name="vectors")
    args = ("tenant", "actor", chk["id"])
    doc = svc.index_document(
        *args,
        external_doc_id="extreme",
        title="fixture",
        body_text="fixture",
        embedding=[1e308, -1e308, 1e-308, 0],
    )
    broken = svc.index_document(
        *args,
        external_doc_id="broken",
        title="fixture",
        body_text="fixture",
        embedding=[1, 0, 0, 0],
    )
    with closing(db.connect()) as conn, conn:
        conn.execute(
            "UPDATE svd_b11_f14_search_documents SET embedding_json='[1]' WHERE id=?",
            (broken["id"],),
        )
    result = svc.hybrid_search(
        *args, query_text="fixture", query_embedding=[1e308, -1e308, 1e-308, 0]
    )
    assert result["total_candidates"] == 1
    assert result["results"][0]["id"] == doc["id"] and result["results"][0][
        "vector_score"
    ] == pytest.approx(1)
