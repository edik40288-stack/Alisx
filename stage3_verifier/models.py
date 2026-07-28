from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Literal
import json
import time

Severity = Literal["critical", "high", "medium", "low", "info"]
VerificationStatus = Literal["confirmed", "false_positive", "uncertain", "error"]


@dataclass
class RequestSpec:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    query: dict[str, Any] = field(default_factory=dict)
    json_body: Any | None = None
    data: Any | None = None
    raw_body: str | bytes | None = None
    timeout_seconds: float = 30.0
    label: str = "request"
    source: str = "unknown"
    expected_status: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "RequestSpec":
        if not value:
            raise ValueError("RequestSpec cannot be built from an empty object")
        method = str(value.get("method") or value.get("http_method") or "GET").upper()
        url = str(value.get("url") or value.get("target_url") or value.get("raw_url") or "")
        if not url:
            raise ValueError("RequestSpec.url is required")
        body = value.get("json_body", value.get("json"))
        raw_body = value.get("raw_body", value.get("body"))
        data = value.get("data", value.get("form"))
        return cls(
            method=method,
            url=url,
            headers=dict(value.get("headers") or {}),
            cookies=dict(value.get("cookies") or {}),
            query=dict(value.get("query") or value.get("params") or {}),
            json_body=body,
            data=data,
            raw_body=raw_body,
            timeout_seconds=float(value.get("timeout_seconds") or value.get("timeout") or 30.0),
            label=str(value.get("label") or value.get("name") or "request"),
            source=str(value.get("source") or "unknown"),
            expected_status=value.get("expected_status"),
            metadata=dict(value.get("metadata") or {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResponseRecord:
    status: int
    headers: dict[str, str]
    body_text: str
    duration_ms: float
    url: str
    method: str
    error: str | None = None
    timestamp: float = field(default_factory=time.time)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400 and self.error is None

    def json(self) -> Any | None:
        try:
            return json.loads(self.body_text)
        except Exception:
            return None

    def body_preview(self, limit: int = 2000) -> str:
        if len(self.body_text) <= limit:
            return self.body_text
        return self.body_text[:limit] + "…<truncated>"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationAttempt:
    attempt_number: int
    responses: list[ResponseRecord]
    success: bool
    duration_ms: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["responses"] = [r.to_dict() for r in self.responses]
        return d


@dataclass
class VerificationResult:
    finding_id: str
    status: VerificationStatus
    confirmed: bool
    reproducible: bool
    reproduction_count: int
    total_attempts: int
    success_rate: float
    anomaly_type: str
    reason: str
    race_condition: bool = False
    time_based: bool = False
    xss_confirmed: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeterminismResult:
    stable: bool
    unstable: bool
    failed: bool
    success_count: int
    total_attempts: int
    success_rate: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImpactAssessment:
    severity: Severity
    impact_type: str
    description: str
    recommendation: str
    cwe_id: str | None = None
    sensitivity: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ConfirmedBug:
    finding_id: str
    title: str
    severity: Severity
    endpoint: str
    chain: list[RequestSpec]
    verification: VerificationResult
    impact: ImpactAssessment
    poc: dict[str, str]
    recommendation: str
    cwe_id: str | None = None
    source_finding: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["chain"] = [r.to_dict() for r in self.chain]
        d["verification"] = self.verification.to_dict()
        d["impact"] = self.impact.to_dict()
        return d


@dataclass
class FalsePositive:
    finding_id: str
    original_anomaly: str
    reason: str
    attempted_reproductions: int
    successful_reproductions: int
    source_finding: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UncertainFinding:
    finding_id: str
    reason: str
    source_finding: dict[str, Any] = field(default_factory=dict)
    attempted_reproductions: int = 0
    successful_reproductions: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
