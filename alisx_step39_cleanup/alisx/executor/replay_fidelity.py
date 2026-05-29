from __future__ import annotations

"""Replay Fidelity Layer.

Replay is an evidence prerequisite, not a final decision source.  This module
owns captured-request normalization, adapter selection and replay stability
measurement.  It never emits CONFIRMED/REFUTED; final vulnerability decisions
belong to DecisionEngine.
"""

import hashlib
import json
import re
from urllib.parse import urlparse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from alisx.core.decision_contract import FinalStatus
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.browser_executor import BrowserReplayExecutor
from alisx.executor.graphql_executor import GraphQLReplayExecutor
from alisx.executor.http_executor import HttpReplayExecutor
from alisx.core.env_policy import lab_max_power_enabled, lab_force_live_for_url
from alisx.executor.replay_kpi import PRODUCTION_REPLAY_STABILITY_THRESHOLD, classify_replay_failure


class ReplayMode(str, Enum):
    BROWSER_NATIVE = "browser-native"
    FETCH_IN_PAGE = "fetch-in-page"
    RAW_HTTP = "raw-http"
    GRAPHQL_AWARE = "graphql-aware"


class ReplayStatus(str, Enum):
    EXECUTED = "EXECUTED"
    DRY_RUN = "DRY_RUN"
    BLOCKED_BY_SCOPE = "BLOCKED_BY_SCOPE"
    BLOCKED_BY_SAFETY = "BLOCKED_BY_SAFETY"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


@dataclass(frozen=True)
class ReplaySnapshot:
    """Canonical replayable shape for one captured request."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies_ref: str = ""
    body: Any = None
    content_type: str = ""
    csrf: str = ""
    graphql_query: str = ""
    graphql_variables: dict[str, Any] = field(default_factory=dict)
    operation_name: str = ""
    browser_state: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_capture(cls, request: dict[str, Any]) -> "ReplaySnapshot":
        headers = _headers(request)
        payload = request.get("json") if request.get("json") is not None else request.get("body")
        gql_payload = request.get("graphql") or (payload if isinstance(payload, dict) else {}) or {}
        if isinstance(gql_payload, str):
            gql_payload = {"query": gql_payload}
        graphql_query = str(request.get("graphql_query") or request.get("query") or gql_payload.get("query") or "")
        operation_name = str(
            request.get("operationName")
            or request.get("graphql_operation_name")
            or gql_payload.get("operationName")
            or _infer_graphql_operation_name(graphql_query)
            or ""
        )
        variables = request.get("graphql_variables") or request.get("variables") or gql_payload.get("variables") or {}
        content_type = str(request.get("content_type") or _header_value(headers, "content-type") or _infer_content_type(request, graphql_query))
        csrf = str(
            request.get("csrf")
            or request.get("csrf_token")
            or _header_value(headers, "x-csrf-token")
            or _header_value(headers, "x-xsrf-token")
            or ""
        )
        return cls(
            method=str(request.get("method") or "GET").upper(),
            url=str(request.get("url") or request.get("endpoint") or ""),
            headers=headers,
            cookies_ref=str(request.get("cookies_ref") or request.get("cookie_jar_ref") or request.get("session_ref") or ""),
            body=payload,
            content_type=content_type,
            csrf=csrf,
            graphql_query=graphql_query,
            graphql_variables=variables if isinstance(variables, dict) else {},
            operation_name=operation_name,
            browser_state=dict(request.get("browser_state") or request.get("storage_state") or {}),
            metadata={
                "request_id": request.get("id") or request.get("request_id"),
                "source": request.get("source") or "capture",
                "has_body": payload is not None,
                "has_graphql_query": bool(graphql_query),
                "operation_name_repaired": bool(operation_name and not (request.get("operationName") or (isinstance(gql_payload, dict) and gql_payload.get("operationName")))),
            },
        )

    def to_request(self) -> dict[str, Any]:
        request: dict[str, Any] = {
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "cookies_ref": self.cookies_ref,
            "content_type": self.content_type,
            "csrf": self.csrf,
            "browser_state": dict(self.browser_state),
        }
        if self.body is not None:
            if isinstance(self.body, (dict, list)):
                request["json"] = self.body
            else:
                request["body"] = self.body
        if self.graphql_query:
            request["json"] = {
                "operationName": self.operation_name or None,
                "query": self.graphql_query,
                "variables": dict(self.graphql_variables),
            }
            request["operationName"] = self.operation_name
            request["graphql_query"] = self.graphql_query
            request["variables"] = dict(self.graphql_variables)
        return request

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "cookies_ref": self.cookies_ref,
            "body_present": self.body is not None,
            "content_type": self.content_type,
            "csrf_present": bool(self.csrf),
            "graphql_query": self.graphql_query,
            "graphql_variables": dict(self.graphql_variables),
            "operationName": self.operation_name,
            "browser_state_present": bool(self.browser_state),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ReplayAttemptResult:
    mode: ReplayMode
    success: bool
    reason: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "success": self.success,
            "reason": self.reason,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ReplayResult:
    status: ReplayStatus
    response_hash: str
    stable: bool
    adapter: str
    reason: str = ""
    replay_signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "response_hash": self.response_hash,
            "stable": self.stable,
            "adapter": self.adapter,
            "reason": self.reason,
            "replay_signature": self.replay_signature,
        }


@dataclass(frozen=True)
class ReplayFidelityReport:
    request_id: str
    stability: float
    stable_attempts: int
    total_attempts: int
    candidate_stage: str
    status: FinalStatus
    reasons: list[str]
    attempts: list[ReplayAttemptResult]
    graphql_envelope: dict[str, Any] | None = None
    failure_taxonomy: dict[str, int] = field(default_factory=dict)
    mode_stability: dict[str, bool] = field(default_factory=dict)
    replay_signature: str = ""
    snapshot: ReplaySnapshot | None = None
    replay_result: ReplayResult | None = None

    @property
    def passed_quality_gate(self) -> bool:
        return self.stability >= 0.80

    @property
    def production_ready(self) -> bool:
        return self.stability >= PRODUCTION_REPLAY_STABILITY_THRESHOLD

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "stability": self.stability,
            "stable_attempts": self.stable_attempts,
            "total_attempts": self.total_attempts,
            "candidate_stage": self.candidate_stage,
            "status": self.status.value,
            "reasons": list(self.reasons),
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "graphql_envelope": self.graphql_envelope,
            "failure_taxonomy": dict(self.failure_taxonomy),
            "mode_stability": dict(self.mode_stability),
            "replay_signature": self.replay_signature,
            "snapshot": self.snapshot.to_dict() if self.snapshot else None,
            "replay_result": self.replay_result.to_dict() if self.replay_result else None,
            "quality_gate": "PASS" if self.passed_quality_gate else "REPLAY_WEAK",
            "production_gate": "PASS" if self.production_ready else "REPLAY_NOT_PRODUCTION_STABLE",
            "production_threshold": PRODUCTION_REPLAY_STABILITY_THRESHOLD,
        }


class ReplayFidelityLayer:
    """Canonical replay quality owner before final decision."""

    def __init__(self, safety_gate: SafetyGate | None = None) -> None:
        self.safety_gate = safety_gate or SafetyGate()
        self.browser = BrowserReplayExecutor()
        self.http = HttpReplayExecutor()
        self.graphql = GraphQLReplayExecutor()

    def evaluate(self, request: dict[str, Any], *, engine: str = "replay_fidelity") -> ReplayFidelityReport:
        snapshot = ReplaySnapshot.from_capture(request)
        replay_request = {**request, **snapshot.to_request()}
        request_id = str(request.get("id") or request.get("request_id") or snapshot.url or "unknown")
        safety = self.safety_gate.evaluate(replay_request, engine=engine)
        if not safety.allowed:
            result = ReplayResult(_replay_status_from_final(safety.status), "", False, "safety_gate", safety.reason, _replay_signature(replay_request))
            return ReplayFidelityReport(
                request_id=request_id,
                stability=0.0,
                stable_attempts=0,
                total_attempts=0,
                candidate_stage="BLOCKED",
                status=safety.status,
                reasons=[safety.reason],
                attempts=[],
                graphql_envelope=None,
                failure_taxonomy={classify_replay_failure(safety.reason).value: 1},
                mode_stability={},
                replay_signature=result.replay_signature,
                snapshot=snapshot,
                replay_result=result,
            )

        raw_results: list[dict[str, Any]] = []
        graphql_envelope = None
        explicit_dry_run = bool(replay_request.get("dry_run") or replay_request.get("offline"))
        live_required = _live_replay_required(replay_request)
        fixture_replay = _is_documentation_fixture_route(replay_request) and not live_required
        # Explicit pipeline dry-run/offline is authoritative. LAB_MAX_POWER may
        # force live only when the request itself did not ask for dry-run.
        if explicit_dry_run:
            dry_run = True
            replay_request["fixture_replay"] = True
        elif fixture_replay or not lab_force_live_for_url(snapshot.url):
            dry_run = not live_required
        else:
            dry_run = False

        if fixture_replay:
            replay_request["fixture_replay"] = True
        if _looks_like_graphql(replay_request):
            gql = self.graphql.graphql_aware_replay(replay_request, dry_run=dry_run).to_dict()
            raw_results.append(gql)
            graphql_envelope = gql.get("envelope")
        else:
            raw_results.append(self.http.raw_http_replay(replay_request, dry_run=dry_run).to_dict())

        if _requires_browser_native(replay_request):
            raw_results.append(self.browser.browser_native_replay(replay_request, dry_run=dry_run).to_dict())
        if _requires_fetch_in_page(replay_request):
            raw_results.append(self.browser.fetch_in_page_replay(replay_request, dry_run=dry_run).to_dict())

        attempts = [
            ReplayAttemptResult(
                mode=ReplayMode(result["mode"]),
                success=bool(result["success"]),
                reason=str(result["reason"]),
                metadata={k: v for k, v in result.items() if k not in {"mode", "success", "reason"}},
            )
            for result in raw_results
        ]
        stable = sum(1 for attempt in attempts if attempt.success)
        total = len(attempts)
        stability = stable / total if total else 0.0
        reasons = [attempt.reason for attempt in attempts if not attempt.success]
        if stability < 0.80:
            reasons.append("REPLAY_WEAK")
        if stability < PRODUCTION_REPLAY_STABILITY_THRESHOLD:
            reasons.append("REPLAY_NOT_PRODUCTION_STABLE")
        failure_taxonomy: dict[str, int] = {}
        for reason in reasons:
            category = classify_replay_failure(reason).value
            failure_taxonomy[category] = failure_taxonomy.get(category, 0) + 1
        mode_stability = {attempt.mode.value: attempt.success for attempt in attempts}
        replay_signature = _replay_signature(replay_request)
        adapter = _adapter_from_attempts(attempts)
        response_hash = _response_hash(raw_results, replay_signature)
        replay_status = ReplayStatus.EXECUTED if any(r.get("live_executed") for r in raw_results) else (ReplayStatus.DRY_RUN if stable else ReplayStatus.INCONCLUSIVE)
        result = ReplayResult(replay_status, response_hash, stability >= 0.80, adapter, ";".join(reasons), replay_signature)
        return ReplayFidelityReport(
            request_id=request_id,
            stability=stability,
            stable_attempts=stable,
            total_attempts=total,
            candidate_stage="REPLAY_VALIDATED_CANDIDATE" if stability >= 0.80 else "REPLAYABLE_CANDIDATE",
            status=FinalStatus.INCONCLUSIVE,
            reasons=reasons,
            attempts=attempts,
            graphql_envelope=graphql_envelope,
            failure_taxonomy=failure_taxonomy,
            mode_stability=mode_stability,
            replay_signature=replay_signature,
            snapshot=snapshot,
            replay_result=result,
        )


def _is_documentation_fixture_route(request: dict[str, Any]) -> bool:
    """Return true for inert documentation/test fixture routes.

    ``example.com`` is reserved by RFC 2606 for examples. Treating it as a
    network target in LAB_MAX_POWER creates false regression failures and can
    hide real target readiness. Real target runs still reject example.com in the
    canonicalizer/final verifier; this helper only keeps replay-fidelity unit
    tests deterministic when no live replay was explicitly requested.
    """
    url = str(request.get("url") or request.get("endpoint") or "")
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        host = ""
    return host in {"example.com", "www.example.com"}


def _live_replay_required(request: dict[str, Any]) -> bool:
    return bool(
        request.get("live_replay")
        or request.get("force_live")
        or request.get("require_live_replay")
        or request.get("live_execution_required")
    )


def _requires_browser_native(request: dict[str, Any]) -> bool:
    modes = {str(m).lower() for m in request.get("replay_modes", []) or []}
    return bool(
        "browser-native" in modes
        or request.get("browser_context")
        or request.get("browser_fetch")
        or request.get("cdp_target")
        or request.get("browser_native_required")
        or request.get("browser_state_required")
    )


def _requires_fetch_in_page(request: dict[str, Any]) -> bool:
    modes = {str(m).lower() for m in request.get("replay_modes", []) or []}
    return bool(
        "fetch-in-page" in modes
        or request.get("page")
        or request.get("browser_page")
        or request.get("fetch_in_page_required")
    )


def _looks_like_graphql(request: dict[str, Any]) -> bool:
    url = str(request.get("url") or request.get("endpoint") or "").lower()
    payload = request.get("json") or request.get("body") or request.get("graphql") or {}
    if "graphql" in url:
        return True
    if isinstance(payload, dict) and ("query" in payload or "operationName" in payload):
        return True
    return bool(request.get("graphql_query") or request.get("operationName"))


def _replay_signature(request: dict[str, Any]) -> str:
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or request.get("endpoint") or "")
    payload = request.get("json") or request.get("body") or request.get("graphql") or {}
    if isinstance(payload, dict):
        payload_keys = ",".join(sorted(str(k) for k in payload.keys()))
    else:
        payload_keys = type(payload).__name__
    content_type = request.get("content_type") or _header_value(_headers(request), "content-type") or ""
    cookies_ref = request.get("cookies_ref") or request.get("cookie_jar_ref") or request.get("session_ref") or ""
    return f"{method} {url} body_keys={payload_keys} content_type={content_type} cookies_ref={cookies_ref}"


def _headers(request: dict[str, Any]) -> dict[str, str]:
    return {str(k): str(v) for k, v in dict(request.get("headers") or request.get("request_headers") or {}).items()}


def _header_value(headers: dict[str, str], key: str) -> str:
    wanted = key.lower()
    for k, v in headers.items():
        if k.lower() == wanted:
            return str(v)
    return ""


def _infer_content_type(request: dict[str, Any], graphql_query: str = "") -> str:
    if graphql_query or request.get("json") is not None:
        return "application/json"
    if request.get("body") is not None:
        return "application/octet-stream"
    return ""


def _infer_graphql_operation_name(query: str) -> str:
    if not query:
        return ""
    match = re.search(r"\b(query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)", query)
    return match.group(2) if match else ""


def _response_hash(raw_results: list[dict[str, Any]], fallback: str) -> str:
    for result in raw_results:
        body_hash = result.get("body_sha256") or result.get("response_hash")
        if body_hash:
            return str(body_hash)
        http = result.get("http_result") or {}
        if isinstance(http, dict) and http.get("body_sha256"):
            return str(http["body_sha256"])
    return hashlib.sha256(json.dumps(raw_results or fallback, sort_keys=True, default=str).encode()).hexdigest()


def _adapter_from_attempts(attempts: list[ReplayAttemptResult]) -> str:
    if not attempts:
        return "none"
    if len(attempts) == 1:
        return attempts[0].mode.value.replace("-aware", "_replay").replace("-", "_")
    return "+".join(attempt.mode.value for attempt in attempts)


def _replay_status_from_final(status: FinalStatus) -> ReplayStatus:
    if status == FinalStatus.BLOCKED_BY_SCOPE:
        return ReplayStatus.BLOCKED_BY_SCOPE
    if status == FinalStatus.BLOCKED_BY_SAFETY:
        return ReplayStatus.BLOCKED_BY_SAFETY
    if status == FinalStatus.ERROR:
        return ReplayStatus.ERROR
    return ReplayStatus.INCONCLUSIVE
