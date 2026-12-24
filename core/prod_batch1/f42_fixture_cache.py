"""Bounded synthetic-only in-memory range cache diagnostic, never serves artifacts."""

from collections import OrderedDict
from time import perf_counter_ns

from core.prod_batch1.f42_nvme_prefetch import (
    predict_next_playhead_ranges,
    validate_range,
)
from core.prod_batch1.repositories import DomainValidationError, sha256_hex

FIXTURE = bytes(range(256)) * 256


class FixtureRangeCache:
    """Exercise exact range bytes, per-owner keys and byte-budget LRU on fixed synthetic data."""

    def __init__(self, capacity=8192):
        if type(capacity) is not int or not 1 <= capacity <= 65536:
            raise DomainValidationError("Invalid diagnostic capacity.")
        self.capacity = capacity
        self.used = 0
        self.entries = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def read(self, tenant, actor, start, end):
        validate_range(start, end, len(FIXTURE))
        key = (tenant, actor, start, end)
        if key in self.entries:
            data = self.entries.pop(key)
            self.entries[key] = data
            self.hits += 1
            return data, True
        data = FIXTURE[start : end + 1]
        self.misses += 1
        if len(data) <= self.capacity:
            while self.used + len(data) > self.capacity:
                _, evicted = self.entries.popitem(last=False)
                self.used -= len(evicted)
                self.evictions += 1
            self.entries[key] = data
            self.used += len(data)
        return data, False


def diagnostic():
    cache = FixtureRangeCache()
    hit_ns = []
    for start, end in [
        (0, 4095),
        *predict_next_playhead_ranges(
            byte_start=0, byte_end=4095, asset_size=len(FIXTURE)
        ),
        (4096, 8191),
        (8192, 12287),
        (4096, 8191),
    ]:
        began = perf_counter_ns()
        data, hit = cache.read("synthetic", "operator", start, end)
        if data != FIXTURE[start : end + 1]:
            raise RuntimeError("Fixture mismatch.")
        if hit:
            hit_ns.append(perf_counter_ns() - began)
    ordered = sorted(hit_ns)
    # Nearest-rank p95 for this tiny synthetic sample, explicitly not an NVMe SLA.
    p95 = ordered[(95 * len(ordered) + 99) // 100 - 1] / 1_000_000 if ordered else None
    return {
        "source": "built_in_synthetic_fixture",
        "fixture_sha256": sha256_hex(FIXTURE),
        "hits": cache.hits,
        "misses": cache.misses,
        "evictions": cache.evictions,
        "resident_bytes": cache.used,
        "sample_count": len(ordered),
        "sample_p95_ms": p95,
        "nvme_verified": False,
        "sla_verified": False,
        "payload_released": False,
    }
