"""[SES-3] CloudEvents 1.0 emitter with W3C Trace Context and SHA-256 payload digest.

Emits structured ``com.aether.r13.*`` events (including
``com.aether.r13.final_platform_integration_p8_aether_edge_geo_su.v1``),
propagates W3C ``traceparent`` / ``tracestate`` headers across P8 sibling
repositories, and measures SDK/event hop overhead against the < 25ms SLA.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import aiohttp

CLOUDEVENTS_SPEC_VERSION = "1.0"
DEFAULT_EVENT_SOURCE = "/aether/r13/supervideodownloader/p8-bridge"
PRIMARY_EVENT_TYPE = "com.aether.r13.final_platform_integration_p8_aether_edge_geo_su.v1"
EVENT_TYPE_PREFIX = "com.aether.r13."
MAX_EVENT_HOP_OVERHEAD_MS = 25.0

_TRACEPARENT_RE = re.compile(
    r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16


def compute_payload_sha256(payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a JSON-serializable event payload."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class W3CTraceContext:
    """W3C Trace Context carrier for cross-repo traceparent/tracestate propagation."""

    trace_id: str
    span_id: str
    trace_flags: str = "01"
    tracestate: str = ""

    @property
    def traceparent(self) -> str:
        """Format W3C traceparent header value."""
        return f"00-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    def to_headers(self) -> dict[str, str]:
        """Serialize trace context into HTTP propagation headers."""
        headers = {"traceparent": self.traceparent}
        if self.tracestate:
            headers["tracestate"] = self.tracestate
        return headers

    def child_span(self, repo_id: str = "r13") -> W3CTraceContext:
        """Create a child span preserving trace_id and updating tracestate."""
        next_span = secrets.token_hex(8)
        entry = f"aether_repo={repo_id.strip().lower()}"
        if self.tracestate:
            parts = [
                part.strip()
                for part in self.tracestate.split(",")
                if part.strip() and not part.strip().startswith("aether_repo=")
            ]
            next_state = ",".join([entry, *parts])
        else:
            next_state = entry
        return W3CTraceContext(
            trace_id=self.trace_id,
            span_id=next_span,
            trace_flags=self.trace_flags,
            tracestate=next_state,
        )

    @classmethod
    def create(
        cls,
        *,
        repo_id: str = "r13",
        tracestate: str | None = None,
    ) -> W3CTraceContext:
        """Generate a fresh sampled W3C trace context."""
        state = (
            tracestate.strip()
            if tracestate is not None and tracestate.strip()
            else f"aether_repo={repo_id.strip().lower()}"
        )
        return cls(
            trace_id=secrets.token_hex(16),
            span_id=secrets.token_hex(8),
            trace_flags="01",
            tracestate=state,
        )

    @classmethod
    def from_headers(
        cls,
        headers: Mapping[str, str] | None,
        *,
        fallback_repo: str = "r13",
    ) -> W3CTraceContext:
        """Extract W3C traceparent/tracestate from headers, creating one if absent or invalid."""
        if headers is None:
            return cls.create(repo_id=fallback_repo)

        lowered = {k.lower(): v for k, v in headers.items()}
        raw_tp = lowered.get("traceparent", "").strip().lower()
        raw_ts = lowered.get("tracestate", "").strip()
        match = _TRACEPARENT_RE.match(raw_tp)
        if match is None:
            return cls.create(repo_id=fallback_repo, tracestate=raw_ts or None)

        trace_id, span_id, flags = match.groups()
        if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
            return cls.create(repo_id=fallback_repo, tracestate=raw_ts or None)

        return cls(
            trace_id=trace_id,
            span_id=span_id,
            trace_flags=flags,
            tracestate=raw_ts,
        )


@dataclass(slots=True)
class CloudEvent:
    """CloudEvents 1.0 envelope for Aether R13 cross-repo telemetry."""

    specversion: str
    id: str
    source: str
    type: str
    time: str
    datacontenttype: str
    traceparent: str
    tracestate: str
    datasha256: str
    tenantid: str
    platformid: str
    hopoverheadms: float
    data: dict[str, Any]
    subject: str | None = None

    def verify_digest(self) -> bool:
        """Verify that data matches the recorded SHA-256 digest."""
        return compute_payload_sha256(self.data) == self.datasha256

    def to_dict(self) -> dict[str, Any]:
        """Serialize to CloudEvents 1.0 structured JSON dictionary."""
        payload: dict[str, Any] = {
            "specversion": self.specversion,
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "time": self.time,
            "datacontenttype": self.datacontenttype,
            "traceparent": self.traceparent,
            "datasha256": self.datasha256,
            "tenantid": self.tenantid,
            "platformid": self.platformid,
            "hopoverheadms": round(self.hopoverheadms, 4),
            "data": dict(self.data),
        }
        if self.subject is not None:
            payload["subject"] = self.subject
        if self.tracestate:
            payload["tracestate"] = self.tracestate
        return payload

    def to_http_headers(self) -> dict[str, str]:
        """Serialize CloudEvents 1.0 binary-mode HTTP headers with W3C trace context."""
        headers = {
            "ce-specversion": self.specversion,
            "ce-id": self.id,
            "ce-source": self.source,
            "ce-type": self.type,
            "ce-time": self.time,
            "ce-datasha256": self.datasha256,
            "ce-tenantid": self.tenantid,
            "ce-platformid": self.platformid,
            "content-type": self.datacontenttype,
            "traceparent": self.traceparent,
        }
        if self.subject is not None:
            headers["ce-subject"] = self.subject
        if self.tracestate:
            headers["tracestate"] = self.tracestate
        return headers


class CloudEventsEmitter:
    """Builds, hashes, records, and dispatches CloudEvents 1.0 envelopes."""

    def __init__(
        self,
        *,
        source: str = DEFAULT_EVENT_SOURCE,
        max_hop_overhead_ms: float = MAX_EVENT_HOP_OVERHEAD_MS,
        sink: Callable[[CloudEvent], Awaitable[None] | None] | None = None,
        http_endpoint: str | None = None,
        http_timeout_s: float = 0.2,
    ) -> None:
        self.source = source
        self.max_hop_overhead_ms = max_hop_overhead_ms
        self._sink = sink
        self._http_endpoint = http_endpoint
        self._http_timeout_s = http_timeout_s
        self._emitted: list[CloudEvent] = []
        self._hop_latencies_ms: list[float] = []

    @property
    def emitted_events(self) -> list[CloudEvent]:
        """Return a shallow copy of emitted CloudEvents."""
        return list(self._emitted)

    def clear(self) -> None:
        """Clear recorded events and latency samples."""
        self._emitted.clear()
        self._hop_latencies_ms.clear()

    def build_event(
        self,
        *,
        data: Mapping[str, Any],
        tenant_id: str,
        event_type: str = PRIMARY_EVENT_TYPE,
        subject: str | None = None,
        trace_context: W3CTraceContext | None = None,
        platform_id: str = "P8",
    ) -> CloudEvent:
        """Construct a signed-digest CloudEvents 1.0 envelope."""
        start = time.perf_counter()
        if not event_type.startswith(EVENT_TYPE_PREFIX):
            raise ValueError(
                f"CloudEvent type must start with '{EVENT_TYPE_PREFIX}', got '{event_type}'"
            )
        cleaned_tenant = tenant_id.strip()
        if not cleaned_tenant:
            raise ValueError("tenant_id must be a non-empty string")

        ctx = trace_context if trace_context is not None else W3CTraceContext.create(repo_id="r13")
        payload_copy = dict(data)
        digest = compute_payload_sha256(payload_copy)
        overhead_ms = (time.perf_counter() - start) * 1000.0

        return CloudEvent(
            specversion=CLOUDEVENTS_SPEC_VERSION,
            id=str(uuid.uuid4()),
            source=self.source,
            type=event_type,
            time=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            datacontenttype="application/json",
            subject=subject,
            traceparent=ctx.traceparent,
            tracestate=ctx.tracestate,
            datasha256=digest,
            tenantid=cleaned_tenant,
            platformid=platform_id,
            hopoverheadms=overhead_ms,
            data=payload_copy,
        )

    async def emit(
        self,
        *,
        data: Mapping[str, Any],
        tenant_id: str,
        event_type: str = PRIMARY_EVENT_TYPE,
        subject: str | None = None,
        trace_context: W3CTraceContext | None = None,
        platform_id: str = "P8",
        session: aiohttp.ClientSession | None = None,
    ) -> CloudEvent:
        """Build and emit a CloudEvent, measuring total SDK/event hop overhead."""
        start = time.perf_counter()
        event = self.build_event(
            data=data,
            tenant_id=tenant_id,
            event_type=event_type,
            subject=subject,
            trace_context=trace_context,
            platform_id=platform_id,
        )

        if self._sink is not None:
            sink_result = self._sink(event)
            if inspect.isawaitable(sink_result):
                await sink_result

        if self._http_endpoint is not None:
            headers = {
                "Content-Type": "application/cloudevents+json",
                "traceparent": event.traceparent,
            }
            if event.tracestate:
                headers["tracestate"] = event.tracestate
            timeout = aiohttp.ClientTimeout(total=self._http_timeout_s)
            if session is not None:
                async with session.post(
                    self._http_endpoint,
                    json=event.to_dict(),
                    headers=headers,
                    timeout=timeout,
                ) as response:
                    await response.read()
            else:
                async with aiohttp.ClientSession(timeout=timeout) as owned_session:
                    async with owned_session.post(
                        self._http_endpoint,
                        json=event.to_dict(),
                        headers=headers,
                    ) as response:
                        await response.read()

        total_overhead_ms = (time.perf_counter() - start) * 1000.0
        event.hopoverheadms = total_overhead_ms
        self._emitted.append(event)
        self._hop_latencies_ms.append(total_overhead_ms)
        return event

    def metrics(self) -> dict[str, Any]:
        """Return hop overhead statistics against the < 25ms budget."""
        count = len(self._hop_latencies_ms)
        if count == 0:
            return {
                "count": 0,
                "avg_hop_overhead_ms": 0.0,
                "max_hop_overhead_ms": 0.0,
                "budget_ms": self.max_hop_overhead_ms,
                "within_budget": True,
            }
        max_ms = max(self._hop_latencies_ms)
        avg_ms = sum(self._hop_latencies_ms) / count
        return {
            "count": count,
            "avg_hop_overhead_ms": round(avg_ms, 4),
            "max_hop_overhead_ms": round(max_ms, 4),
            "budget_ms": self.max_hop_overhead_ms,
            "within_budget": max_ms < self.max_hop_overhead_ms,
        }


__all__ = [
    "CLOUDEVENTS_SPEC_VERSION",
    "CloudEvent",
    "CloudEventsEmitter",
    "DEFAULT_EVENT_SOURCE",
    "EVENT_TYPE_PREFIX",
    "MAX_EVENT_HOP_OVERHEAD_MS",
    "PRIMARY_EVENT_TYPE",
    "W3CTraceContext",
    "compute_payload_sha256",
]
