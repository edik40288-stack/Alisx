from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


def stable_hash(value: Any, length: int = 16) -> str:
    raw = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:length]


@dataclass(frozen=True)
class RuntimeSignal:
    signal_id: str
    family: str
    source: str
    description: str
    confidence: float = 0.5
    severity_hint: str = "info"
    evidence: dict[str, Any] = field(default_factory=dict)
    related_endpoint: str | None = None
    related_role: str | None = None
    next_action: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BrowserRuntimeResult:
    generated_at: float
    layer: str
    capture_count: int
    hook_bundle: dict[str, Any]
    hidden_endpoints: list[RuntimeSignal]
    websocket_workflows: list[RuntimeSignal]
    postmessage_trust_edges: list[RuntimeSignal]
    storage_diffs: list[RuntimeSignal]
    dom_xss_signals: list[RuntimeSignal]
    csp_findings: list[RuntimeSignal]
    frontend_routes: list[RuntimeSignal]
    frontend_auth_checks: list[RuntimeSignal]
    service_worker_signals: list[RuntimeSignal]
    source_map_signals: list[RuntimeSignal]
    live_instrumentation: dict[str, Any] = field(default_factory=dict)
    live_runtime_events: list[dict[str, Any]] = field(default_factory=list)
    client_guard_signals: list[RuntimeSignal] = field(default_factory=list)
    token_leak_signals: list[RuntimeSignal] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    next_best_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_signal(family: str, source: str, description: str, *, confidence: float = 0.5, severity_hint: str = "info", evidence: dict[str, Any] | None = None, related_endpoint: str | None = None, related_role: str | None = None, next_action: str | None = None) -> RuntimeSignal:
    evidence = evidence or {}
    return RuntimeSignal(
        signal_id=f"brt_{stable_hash({'family': family, 'source': source, 'description': description, 'endpoint': related_endpoint, 'evidence': evidence})}",
        family=family,
        source=source,
        description=description,
        confidence=max(0.0, min(1.0, float(confidence))),
        severity_hint=severity_hint,
        evidence=evidence,
        related_endpoint=related_endpoint,
        related_role=related_role,
        next_action=next_action,
    )


def empty_result() -> BrowserRuntimeResult:
    return BrowserRuntimeResult(
        generated_at=time.time(),
        layer="browser_runtime",
        capture_count=0,
        hook_bundle={},
        hidden_endpoints=[],
        websocket_workflows=[],
        postmessage_trust_edges=[],
        storage_diffs=[],
        dom_xss_signals=[],
        csp_findings=[],
        frontend_routes=[],
        frontend_auth_checks=[],
        service_worker_signals=[],
        source_map_signals=[],
        live_instrumentation={},
        live_runtime_events=[],
        client_guard_signals=[],
        token_leak_signals=[],
        summary={"signals": 0},
        next_best_actions=["Collect browser runtime snapshots using the canonical Browser Runtime hook bundle before relying on client-side findings."],
    )
