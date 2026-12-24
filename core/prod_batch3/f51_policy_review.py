"""Review a declared workload region against fixed operator configuration.

This never certifies a physical location, changes network routing, or grants
permission to access any resource. Missing/malformed configuration fails closed.
"""

import hashlib
import json
import re
import secrets

from core.prod_batch3.repositories import (
    DomainValidationError,
    ResourceNotFoundError,
    utc_now_iso,
)

_REGION = re.compile(r"[a-z]{2}-[a-z0-9-]{2,24}")


class RegionPolicy:
    def __init__(self, configured_region, allowed_regions):
        if (
            not isinstance(configured_region, str)
            or not _REGION.fullmatch(configured_region)
            or not isinstance(allowed_regions, list)
            or not 1 <= len(allowed_regions) <= 16
            or any(
                not isinstance(x, str) or not _REGION.fullmatch(x)
                for x in allowed_regions
            )
            or len(set(allowed_regions)) != len(allowed_regions)
        ):
            raise DomainValidationError(
                "Explicit operator region policy required.",
                code="REGION_POLICY_REQUIRED",
            )
        self.region = configured_region
        self.allowed = frozenset(allowed_regions)
        self.sha256 = hashlib.sha256(
            json.dumps(
                [configured_region, sorted(self.allowed)], separators=(",", ":")
            ).encode()
        ).hexdigest()

    def matches(self, declared_region):
        if not isinstance(declared_region, str) or not _REGION.fullmatch(
            declared_region
        ):
            raise DomainValidationError(
                "Invalid declared region.", code="INVALID_REGION"
            )
        return declared_region == self.region and self.region in self.allowed


class PolicyReview:
    def __init__(self, db, policy):
        self.db = db
        self.policy = policy

    def _report(self, row):
        current = row["policy_sha256"] == self.policy.sha256
        return {
            "review_id": row["review_id"],
            "declared_region": row["declared_region"],
            "configured_region": row["configured_region"],
            "policy_matches": bool(row["matches_policy"]) and current,
            "current_policy": current,
            "physical_location_verified": False,
            "transport_authorized": False,
        }

    def create(self, tenant, actor, *, declared_region, request_key):
        if not isinstance(request_key, str) or not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,80}", request_key
        ):
            raise DomainValidationError(
                "Invalid review idempotency key.", code="INVALID_KEY"
            )
        matched = self.policy.matches(declared_region)
        with self.db.transaction():
            row = self.db.conn.execute(
                "SELECT * FROM svd_b3_f51_policy_reviews WHERE tenant_id=? AND actor_id=? AND request_key=?",
                (tenant, actor, request_key),
            ).fetchone()
            if row is not None:
                if (
                    row["declared_region"] != declared_region
                    or row["policy_sha256"] != self.policy.sha256
                ):
                    raise DomainValidationError(
                        "Review key conflicts with current request or policy.",
                        code="REVIEW_CONFLICT",
                    )
                return 200, self._report(row)
            rid = "rp_" + secrets.token_hex(16)
            self.db.conn.execute(
                "INSERT INTO svd_b3_f51_policy_reviews VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    rid,
                    tenant,
                    actor,
                    request_key,
                    declared_region,
                    self.policy.sha256,
                    self.policy.region,
                    int(matched),
                    utc_now_iso(),
                ),
            )
            return 201, self.get(tenant, actor, rid)

    def get(self, tenant, actor, review_id):
        row = self.db.conn.execute(
            "SELECT * FROM svd_b3_f51_policy_reviews WHERE tenant_id=? AND actor_id=? AND review_id=?",
            (tenant, actor, review_id),
        ).fetchone()
        if row is None:
            raise ResourceNotFoundError("Policy review not found.")
        return self._report(row)
