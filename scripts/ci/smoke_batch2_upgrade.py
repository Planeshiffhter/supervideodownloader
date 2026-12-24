"""Test a disposable prior Batch 2 schema plus existing F46/F47 rows."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from core.prod_batch2.f46_bt_webseed import BitTorrentWebSeedService
from core.prod_batch2.f47_oauth_archive import CreatorOAuthArchiveService
from core.prod_batch2.f48_live_ingest import (
    LiveStreamIngestService,
    build_mp4_moof_segment,
)
from core.prod_batch2.repositories import Batch2SqliteDatabase
from core.prod_platform.migrations import apply_all_migrations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--previous-schema", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="svd-b2-upgrade-") as temp:
        path = Path(temp) / "previous.db"
        now = "2026-12-24T00:00:00Z"
        with closing(sqlite3.connect(path)) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.executescript(args.previous_schema.read_text())
            conn.execute(
                """INSERT INTO svd_b2_bt_swarms (swarm_id,tenant_id,info_hash_sha256,tracker_url,webseed_url,piece_size_bytes,piece_hashes_json,bytes_total,status,created_at,updated_at)
                VALUES ('bt_old','tenant',?,'','',3,?,3,'review_pending',?,?)""",
                ("a" * 64, json.dumps([hashlib.sha256(b"abc").hexdigest()]), now, now),
            )
            conn.execute(
                "INSERT INTO svd_b2_f46_review_owners VALUES ('bt_old','tenant','owner',?,?)",
                ("a" * 64, "b" * 64),
            )
            # F46-era migration may not have F47 yet.
            had_f47 = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='svd_b2_f47_local_owners'"
                ).fetchone()
                is not None
            )
            if had_f47:
                conn.execute(
                    """INSERT INTO svd_b2_oauth_archives (archive_id,tenant_id,platform,channel_id,consent_scope,consent_granted,quota_remaining,status,created_at,updated_at)
                    VALUES ('arc_old','tenant','youtube','fixture','youtube.readonly',0,0,'local_review',?,?)""",
                    (now, now),
                )
                conn.execute(
                    "INSERT INTO svd_b2_f47_local_owners VALUES ('arc_old','tenant','owner',10,1)"
                )
                conn.execute(
                    "INSERT INTO svd_b2_f47_local_items VALUES ('arc_old','old','Fixture','[]',?)",
                    (now,),
                )
            conn.commit()
        apply_all_migrations(path)
        apply_all_migrations(path)
        with closing(
            Batch2SqliteDatabase(
                path, signing_secret="fixture", encryption_key="fixture"
            )
        ) as db:
            f46 = BitTorrentWebSeedService(db)
            f47 = CreatorOAuthArchiveService(db)
            f48 = LiveStreamIngestService(db)
            assert (
                f46.get_swarm("tenant", "bt_old", actor_id="owner")["status"]
                == "review_pending"
            )
            assert (
                f46.ingest_verified_piece(
                    "tenant",
                    "owner",
                    "bt_old",
                    piece_index=0,
                    source="peer",
                    piece_bytes=b"abc",
                    expected_version=1,
                )["status"]
                == "reviewed_held"
            )
            if had_f47:
                assert (
                    f47.list_local_items("tenant", "owner", "arc_old")[0]["item_id"]
                    == "old"
                )
                assert (
                    f47.import_local_metadata(
                        "tenant",
                        "owner",
                        "arc_old",
                        items=[{"item_id": "next", "title": "Fixture 2"}],
                        expected_version=1,
                        idempotency_key="next",
                    )["local_items"]
                    == 2
                )
            else:
                assert (
                    f47.create_archive(
                        "tenant",
                        "owner",
                        platform="youtube",
                        channel_id="fixture",
                        consent_scope="youtube.readonly",
                        consent_granted=True,
                    )[0]
                    == 201
                )
            _, doc = f48.create_ingest(
                "tenant",
                "owner",
                stream_name="fixture",
                source_url="https://fixture.example.test/live",
            )
            fragment = build_mp4_moof_segment(1, b"fixture")
            f48.append_moof_checkpoint(
                "tenant",
                "owner",
                doc["ingest_id"],
                payload_bytes=fragment,
                moof_sequence=1,
                expected_version=1,
            )
            assert (
                f48.inspect_retention("tenant", "owner", doc["ingest_id"])[
                    "retained_sha256"
                ]
                == hashlib.sha256(fragment).hexdigest()
            )
            assert db.conn.execute("PRAGMA foreign_key_check").fetchall() == []
        print(
            f"Prior Batch 2 schema (F47 present: {had_f47}) upgraded twice, existing F46/F47 rows preserved; all three local services work."
        )


if __name__ == "__main__":
    main()
