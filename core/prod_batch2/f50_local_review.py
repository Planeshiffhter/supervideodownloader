"""Private, bounded integrity evidence for locally submitted mirror fixtures."""

import hashlib
import json
import re
import secrets

from core.prod_batch2.repositories import (
    DomainValidationError,
    ResourceNotFoundError,
    utc_now_iso,
)

MAX_BYTES = 1024 * 1024


def invalid(message):
    return DomainValidationError(message, code="INVALID_MIRROR_REVIEW")


class LocalMirrorReview:
    def __init__(self, db):
        self.db = db

    def _row(self, tenant, actor, review_id):
        row = self.db.conn.execute(
            "SELECT * FROM svd_b2_f50_reviews WHERE review_id=? AND tenant_id=? AND actor_id=?",
            (review_id, tenant, actor),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Review not found.")
        return row

    def _report(self, row):
        candidates = json.loads(row["candidates_json"])
        checks = {
            item["candidate"]: dict(item)
            for item in self.db.conn.execute(
                "SELECT candidate, observed_sha256, observed_size, matched FROM svd_b2_f50_checks WHERE review_id=?",
                (row["review_id"],),
            )
        }
        return {
            "review_id": row["review_id"],
            "expected_sha256": row["expected_sha256"],
            "expected_size": row["expected_size"],
            "candidates": candidates,
            "checks": [checks[name] for name in candidates if name in checks],
            "first_matching_fixture": next(
                (name for name in candidates if checks.get(name, {}).get("matched")),
                None,
            ),
            "live_health_verified": False,
            "release_authorized": False,
        }

    def create(self, tenant, actor, *, candidates, expected_sha256, expected_size):
        if (
            not isinstance(candidates, list)
            or not 2 <= len(candidates) <= 16
            or any(
                not isinstance(x, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", x)
                for x in candidates
            )
            or len(set(candidates)) != len(candidates)
            or not isinstance(expected_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
            or type(expected_size) is not int
            or not 1 <= expected_size <= MAX_BYTES
        ):
            raise invalid("Invalid candidate labels or expected digest and size.")
        with self.db.transaction():
            review_id = "mr_" + secrets.token_hex(16)
            self.db.conn.execute(
                "INSERT INTO svd_b2_f50_reviews VALUES (?,?,?,?,?,?,?)",
                (
                    review_id,
                    tenant,
                    actor,
                    expected_sha256,
                    expected_size,
                    json.dumps(candidates),
                    utc_now_iso(),
                ),
            )
            return self._report(self._row(tenant, actor, review_id))

    def get(self, tenant, actor, review_id):
        with self.db.transaction():
            return self._report(self._row(tenant, actor, review_id))

    def check(self, tenant, actor, review_id, candidate, payload):
        if not isinstance(payload, bytes) or len(payload) > MAX_BYTES:
            raise invalid("Fixture exceeds 1 MiB.")
        digest = hashlib.sha256(payload).hexdigest()
        with self.db.transaction():
            row = self._row(tenant, actor, review_id)
            if candidate not in json.loads(row["candidates_json"]):
                raise invalid("Unknown candidate.")
            matched = (
                digest == row["expected_sha256"]
                and len(payload) == row["expected_size"]
            )
            old = self.db.conn.execute(
                "SELECT observed_sha256, observed_size FROM svd_b2_f50_checks WHERE review_id=? AND candidate=?",
                (review_id, candidate),
            ).fetchone()
            if old is not None and (
                old["observed_sha256"] != digest or old["observed_size"] != len(payload)
            ):
                raise DomainValidationError(
                    "Conflicting fixture; start a new review.", code="FIXTURE_CONFLICT"
                )
            if old is None:
                self.db.conn.execute(
                    "INSERT INTO svd_b2_f50_checks VALUES (?,?,?,?,?)",
                    (review_id, candidate, digest, len(payload), int(matched)),
                )
            result = self._report(row)
            result["replayed"] = old is not None
            return result
