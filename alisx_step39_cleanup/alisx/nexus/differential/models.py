from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TimingProfile:
    observed_ms: float | None = None
    source: str = "unknown"
    bucket: str = "unknown"


@dataclass
class CacheProfile:
    cache_control: str | None = None
    etag: str | None = None
    age: str | None = None
    vary: str | None = None
    x_cache: str | None = None
    cf_cache_status: str | None = None
    surrogate_key: str | None = None
    ttl_hint: str | None = None
    cacheable: bool = False


@dataclass
class ResponseFingerprint:
    status_code: int
    body_hash: str
    semantic_body_hash: str
    header_fingerprint: dict[str, str]
    cookie_fingerprint: dict[str, str]
    redirect_chain: list[str]
    timing_profile: TimingProfile
    cache_profile: CacheProfile
    object_mentions: list[str] = field(default_factory=list)
    privilege_markers: list[str] = field(default_factory=list)
    error_signature: str | None = None
    body_length: int = 0
    content_type: str | None = None
    raw_summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class DifferentialFinding:
    signal_type: str
    confidence: float
    severity_hint: str
    evidence: dict[str, Any]
    replay_required: bool = True
    baseline_endpoint: str | None = None
    mutated_endpoint: str | None = None
    account_context: dict[str, Any] = field(default_factory=dict)


@dataclass
class DifferentialRunResult:
    generated_at: float
    compared_pairs: int
    fingerprinted_responses: int
    total_findings: int
    findings: list[DifferentialFinding]
    top_signal_types: dict[str, int]
    notes: list[str] = field(default_factory=list)
