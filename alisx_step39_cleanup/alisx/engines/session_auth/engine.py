from __future__ import annotations

"""Session/Auth verifier engine for ALISX.

The engine plans safe session-boundary probes and routes every executable check
through UnifiedExecutor. It never emits final CONFIRMED/REFUTED verdicts; the
DecisionEngine is the only final authority. Raw tokens/cookies are redacted from
probe metadata, evidence and reports.
"""

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from alisx.core.decision_contract import (
    EvidenceRef,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    stable_id,
)
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification
from alisx.core.env_policy import lab_max_power_enabled
from alisx.core.runtime_matrix import classify_request
from alisx.verification.depth_evaluator import enrich_decision_signals

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_HINTS = re.compile(
    r"\b(session|auth|logout|login|oauth|callback|token|refresh|cookie|csrf|mfa|2fa|validate|me|profile|password|reset-password|forgot-password)\b",
    re.I,
)
PASSWORD_RESET_HINTS = re.compile(r"\b(password/reset|reset-password|forgot-password|password|mfa/reset|2fa/reset)\b", re.I)
TOKEN_HEADER_RE = re.compile(r"\b(authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token|csrf|xsrf|token|refresh|id[-_]?token|access[-_]?token)\b", re.I)
TOKEN_VALUE_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+|([?&]?(?:token|code|state|session|csrf|xsrf|access_token|refresh_token)=)[^&#\s]+")


class SessionAuthProbeType(str, Enum):
    NO_COOKIES = "NO_COOKIES"
    ATTACKER_COOKIES = "ATTACKER_COOKIES"
    VICTIM_COOKIES = "VICTIM_COOKIES"
    OWN_ACCOUNT_STALE_AFTER_LOGOUT = "OWN_ACCOUNT_STALE_AFTER_LOGOUT"
    REFRESH_TOKEN_REUSE = "REFRESH_TOKEN_REUSE"
    MISSING_TOKEN = "MISSING_TOKEN"
    SESSION_VALIDATE_CROSS_USER_ID = "SESSION_VALIDATE_CROSS_USER_ID"
    MIXED_IDENTITY = "MIXED_IDENTITY"
    OAUTH_STATE_PASSIVE = "OAUTH_STATE_PASSIVE"
    COOKIE_SCOPE_DOMAIN_PASSIVE = "COOKIE_SCOPE_DOMAIN_PASSIVE"
    MFA_BOUNDARY_READINESS = "MFA_BOUNDARY_READINESS"
    OWN_ACCOUNT_PASSWORD_RESET_PASSIVE = "OWN_ACCOUNT_PASSWORD_RESET_PASSIVE"


@dataclass(frozen=True)
class SessionAuthProbe:
    probe_id: str
    probe_type: SessionAuthProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    safety_classification: str = SafetyClassification.SAFE_READ.value
    passive_only: bool = False
    own_account_only: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": redact_sensitive(copy.deepcopy(self.request)),
            "expected_policy": self.expected_policy,
            "safety_classification": self.safety_classification,
            "passive_only": self.passive_only,
            "own_account_only": self.own_account_only,
            "metadata": redact_sensitive(dict(self.metadata)),
        }


@dataclass(frozen=True)
class SessionAuthRunResult:
    probes: list[SessionAuthProbe]
    attempts: list[VerificationAttempt]
    decisions: list[VerificationDecision]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "probes": [probe.to_dict() for probe in self.probes],
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "decisions": [decision.to_dict() for decision in self.decisions],
            "metrics": dict(self.metrics),
        }


class SessionAuthEngine:
    """Plans safe auth/session probes and executes them through UnifiedExecutor."""

    def __init__(
        self,
        *,
        executor: UnifiedExecutor | None = None,
        decision_engine: DecisionEngine | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.executor = executor or UnifiedExecutor()
        self.decision_engine = decision_engine or DecisionEngine()
        self.evidence_store = evidence_store

    def plan(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        identity_profiles: Iterable[dict[str, Any]] | None = None,
    ) -> list[SessionAuthProbe]:
        reqs = [dict(item) for item in requests or [] if isinstance(item, dict)]
        surface = [dict(item) for item in surface_map or [] if isinstance(item, dict)]
        controlled_roles = _controlled_roles(identity_profiles)
        probes: list[SessionAuthProbe] = []
        probes.extend(self._plan_from_requests(reqs, controlled_roles=controlled_roles))
        probes.extend(self._plan_from_surface(surface, reqs))
        probes.extend(self._plan_from_graph(dict(state_capability_graph or {}), reqs))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        requests: Iterable[dict[str, Any]] | None = None,
        surface_map: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        identity_profiles: Iterable[dict[str, Any]] | None = None,
    ) -> SessionAuthRunResult:
        probes = self.plan(
            requests=requests,
            surface_map=surface_map,
            state_capability_graph=state_capability_graph,
            identity_profiles=identity_profiles,
        )
        attempts: list[VerificationAttempt] = []
        decisions: list[VerificationDecision] = []
        for probe in probes:
            attempt = self.verify_probe(probe)
            attempts.append(attempt)
            decisions.append(self.decision_engine.decide(
                probe.candidate,
                [attempt],
                observation=attempt.details.get("observation", {}),
                expected_policy=probe.expected_policy,
                impact=probe.candidate.impact,
            ))
        return SessionAuthRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.session_auth.engine.SessionAuthEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "raw_tokens_in_reports": False,
                "password_reset_scope": "own_accounts_only",
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: SessionAuthProbe) -> VerificationAttempt:
        execution_request = copy.deepcopy(probe.request)
        if probe.probe_type == SessionAuthProbeType.NO_COOKIES:
            execution_request = _without_cookie_headers(execution_request)
        elif probe.probe_type == SessionAuthProbeType.MISSING_TOKEN:
            execution_request = _without_auth_tokens(execution_request)
        elif probe.passive_only and not lab_max_power_enabled():
            execution_request["method"] = "OPTIONS" if str(execution_request.get("method") or "GET").upper() not in SAFE_METHODS else execution_request.get("method", "GET")
            execution_request["metadata_only"] = True

        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": execution_request, "engine": "session_auth.engine"},
            engine="session_auth.engine",
            mode=_mode_for_probe(probe),
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from_execution(probe, execution)
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"session_auth_{probe.probe_id}",
            engine="alisx.engines.session_auth.engine.SessionAuthEngine",
            executed_check=executed,
            status=execution.final_status_hint,
            evidence_refs=evidence_refs,
            reproducibility=reproducibility,
            safety_classification=probe.safety_classification,
            details={
                "probe": probe.to_dict(),
                "execution": redact_sensitive(execution.to_dict()),
                "observation": observation,
                "decision_authority": "DecisionEngine",
                "engine_can_confirm": False,
                "raw_tokens_in_reports": False,
            },
        )

    def _plan_from_requests(self, reqs: list[dict[str, Any]], *, controlled_roles: set[str] | None = None) -> list[SessionAuthProbe]:
        probes: list[SessionAuthProbe] = []
        for req in reqs:
            url = str(req.get("url") or req.get("endpoint") or "")
            method = str(req.get("method") or "GET").upper()
            blob = f"{url} {req.get('body') or req.get('json') or ''}"
            if not url or not SESSION_HINTS.search(blob):
                continue
            if controlled_roles is not None and not _request_is_controlled(req, controlled_roles):
                continue
            base = copy.deepcopy(req)
            base.setdefault("method", method)
            if method not in SAFE_METHODS and not _looks_safe_graphql_query(req):
                if PASSWORD_RESET_HINTS.search(blob) and _own_account_request(req):
                    probes.append(self._make_probe(SessionAuthProbeType.OWN_ACCOUNT_PASSWORD_RESET_PASSIVE, base, passive_only=True, own_account_only=True))
                continue
            probes.append(self._make_probe(SessionAuthProbeType.NO_COOKIES, base))
            probes.append(self._make_probe(SessionAuthProbeType.MISSING_TOKEN, base))
            if _has_role(req, "attacker"):
                probes.append(self._make_probe(SessionAuthProbeType.ATTACKER_COOKIES, base))
            if _has_role(req, "victim"):
                probes.append(self._make_probe(SessionAuthProbeType.VICTIM_COOKIES, base))
            if "logout" in blob.lower() and _own_account_request(req):
                probes.append(self._make_probe(SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT, base, own_account_only=True, expected_policy="invalidate"))
            if "refresh" in blob.lower() and "token" in blob.lower() and _own_account_request(req):
                probes.append(self._make_probe(SessionAuthProbeType.REFRESH_TOKEN_REUSE, base, own_account_only=True, expected_policy="deny_reuse"))
            if _validate_endpoint(blob) and _has_user_id(blob):
                probes.append(self._make_probe(SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID, base))
                probes.append(self._make_probe(SessionAuthProbeType.MIXED_IDENTITY, base))
            if "oauth" in blob.lower() or "callback" in blob.lower():
                probes.append(self._make_probe(SessionAuthProbeType.OAUTH_STATE_PASSIVE, base, passive_only=True, expected_policy="presence_check"))
            if "mfa" in blob.lower() or "2fa" in blob.lower():
                probes.append(self._make_probe(SessionAuthProbeType.MFA_BOUNDARY_READINESS, base))
        return probes

    def _plan_from_surface(self, surface: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[SessionAuthProbe]:
        by_url = {str(req.get("url") or req.get("endpoint")): req for req in reqs}
        probes: list[SessionAuthProbe] = []
        for endpoint in surface:
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            if not url or not SESSION_HINTS.search(url):
                continue
            template = dict(by_url.get(url) or {"method": endpoint.get("method") or "GET", "url": url})
            probes.append(self._make_probe(SessionAuthProbeType.COOKIE_SCOPE_DOMAIN_PASSIVE, template, passive_only=True, expected_policy="metadata_check"))
        return probes

    def _plan_from_graph(self, graph: dict[str, Any], reqs: list[dict[str, Any]]) -> list[SessionAuthProbe]:
        probes: list[SessionAuthProbe] = []
        caps = graph.get("capabilities") if isinstance(graph, dict) else []
        for cap in caps or []:
            label = str(cap.get("label") or cap.get("capability_id") or "")
            if "mfa" not in label.lower() and "session" not in label.lower() and "validate" not in label.lower():
                continue
            for endpoint in cap.get("endpoints") or []:
                req = _request_for_url(reqs, str(endpoint)) or {"method": "GET", "url": str(endpoint)}
                probes.append(self._make_probe(SessionAuthProbeType.MFA_BOUNDARY_READINESS if "mfa" in label.lower() else SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID, dict(req)))
        return probes

    def _make_probe(
        self,
        probe_type: SessionAuthProbeType,
        request: dict[str, Any],
        *,
        passive_only: bool = False,
        own_account_only: bool = False,
        expected_policy: str = "deny_or_sanitize",
    ) -> SessionAuthProbe:
        sanitized_req = redact_sensitive(copy.deepcopy(request))
        safety = classify_request(sanitized_req.get("method", "GET"), sanitized_req.get("url") or sanitized_req.get("endpoint") or "", sanitized_req.get("body") or sanitized_req.get("json"))
        candidate = FindingCandidate(
            candidate_id=stable_id({"probe_type": probe_type.value, "url": sanitized_req.get("url") or sanitized_req.get("endpoint"), "role": sanitized_req.get("role")}, prefix="sess"),
            title=f"{probe_type.value} session/auth boundary probe",
            source="session_auth_engine.planner",
            target={"url": sanitized_req.get("url") or sanitized_req.get("endpoint"), "method": sanitized_req.get("method", "GET"), "role": sanitized_req.get("role", "unknown")},
            hypothesis="Session/auth boundary must deny unauthorized, stale, mixed-identity or pre-MFA access.",
            impact=_impact_for_probe(probe_type),
            safety_classification=safety.value,
            metadata={"probe_type": probe_type.value, "passive_only": passive_only, "own_account_only": own_account_only},
        )
        return SessionAuthProbe(
            probe_id=stable_id(candidate.to_dict(), prefix="probe"),
            probe_type=probe_type,
            candidate=candidate,
            request=sanitized_req,
            expected_policy=expected_policy,
            safety_classification=safety.value,
            passive_only=passive_only,
            own_account_only=own_account_only,
        )

    def _evidence_refs(self, probe: SessionAuthProbe, execution: Any) -> list[EvidenceRef]:
        if execution.status != ExecutorStatus.EXECUTED or self.evidence_store is None:
            return []
        adapter = _adapter_result(execution)
        body = redact_sensitive(adapter.get("body") or adapter.get("response_body") or execution.output.get("body") or execution.output.get("response_body") or "")
        record = self.evidence_store.add_record(
            request_metadata=redact_sensitive({
                "method": probe.request.get("method", "GET"),
                "url": probe.request.get("url") or probe.request.get("endpoint"),
                "headers": probe.request.get("headers") or probe.request.get("request_headers") or {},
            }),
            response_metadata=redact_sensitive({
                "status": adapter.get("status_code") or adapter.get("response_status") or execution.output.get("status_code"),
                "headers": adapter.get("headers") or adapter.get("response_headers") or {},
            }),
            response_body=body,
            replay_attempt_ids=[f"session_auth_{probe.probe_id}"],
            role_information={"role": probe.request.get("role", "unknown"), "probe_type": probe.probe_type.value},
            owner_markers=[],
            private_markers=_private_session_markers(body),
            capability_markers=[probe.probe_type.value.lower()],
            source="session_auth_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="session_auth_probe", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]


def redact_sensitive(value: Any) -> Any:
    """Redact raw tokens/cookies recursively before artifacts can reach reports."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, val in value.items():
            if TOKEN_HEADER_RE.search(str(key)):
                out[key] = "<redacted>"
            else:
                out[key] = redact_sensitive(val)
        return out
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        return TOKEN_VALUE_RE.sub(lambda m: (m.group(1) or m.group(2) or "") + "<redacted>", value)
    return value


def _controlled_roles(identity_profiles: Iterable[dict[str, Any]] | None) -> set[str] | None:
    profiles = [dict(item) for item in identity_profiles or [] if isinstance(item, dict)]
    if not profiles:
        return None
    roles = {str(p.get("role") or p.get("actor") or p.get("identity_profile") or "").lower() for p in profiles if p.get("controlled", True) is not False}
    return {role for role in roles if role}


def _request_is_controlled(req: dict[str, Any], controlled_roles: set[str]) -> bool:
    role = str(req.get("role") or req.get("owner_role") or req.get("actor") or "").lower()
    if role in {"", "anonymous", "public"}:
        return True
    if req.get("controlled_account") is False or req.get("third_party_account") is True:
        return False
    return role in controlled_roles or bool(req.get("own_account"))


def _mode_for_probe(probe: SessionAuthProbe) -> ExecutionMode:
    url = str(probe.request.get("url") or probe.request.get("endpoint") or "").lower()
    if probe.passive_only and not lab_max_power_enabled():
        return ExecutionMode.RAW_HTTP
    if url.startswith("ws://") or url.startswith("wss://"):
        return ExecutionMode.WEBSOCKET_METADATA
    if "graphql" in url or probe.request.get("operationName") or probe.request.get("graphql_query"):
        return ExecutionMode.GRAPHQL_REPLAY
    if probe.request.get("browser_context") or probe.request.get("cdp_target"):
        return ExecutionMode.BROWSER_NATIVE
    return ExecutionMode.RAW_HTTP


def _without_cookie_headers(req: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(req)
    headers = dict(out.get("headers") or out.get("request_headers") or {})
    headers = {k: v for k, v in headers.items() if "cookie" not in str(k).lower()}
    out["headers"] = headers
    out["request_headers"] = headers
    return out


def _without_auth_tokens(req: dict[str, Any]) -> dict[str, Any]:
    out = _without_cookie_headers(req)
    headers = dict(out.get("headers") or {})
    headers = {k: v for k, v in headers.items() if not TOKEN_HEADER_RE.search(str(k))}
    out["headers"] = headers
    out["request_headers"] = headers
    return out


def _adapter_result(execution: Any) -> dict[str, Any]:
    output = getattr(execution, "output", {}) or {}
    adapter = output.get("adapter_result") if isinstance(output, dict) else None
    return adapter if isinstance(adapter, dict) else {}


def _observation_from_execution(probe: SessionAuthProbe, execution: Any) -> dict[str, Any]:
    adapter = _adapter_result(execution)
    body = str(adapter.get("body") or adapter.get("response_body") or execution.output.get("body") if isinstance(execution.output, dict) else "")
    status_code = int(adapter.get("status_code") or adapter.get("response_status") or 0) if str(adapter.get("status_code") or adapter.get("response_status") or "0").isdigit() else 0
    accepted = getattr(execution, "status", None) == ExecutorStatus.EXECUTED and status_code in {200, 201, 202, 204, 206}
    marker = _identity_confusion_marker(body) or _private_session_markers(body)
    observation = {
        "status_code": status_code,
        "identity_confusion": accepted and bool(marker) and probe.probe_type in {SessionAuthProbeType.ATTACKER_COOKIES, SessionAuthProbeType.VICTIM_COOKIES, SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID},
        "unauthorized_session_accepted": accepted and probe.probe_type in {SessionAuthProbeType.NO_COOKIES, SessionAuthProbeType.MISSING_TOKEN, SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT},
        "stale_token_accepted_after_invalidation": accepted and probe.probe_type == SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT,
        "refresh_token_reuse_accepted": accepted and probe.probe_type == SessionAuthProbeType.REFRESH_TOKEN_REUSE,
        "cross_session_oauth_state_code_accepted": accepted and probe.probe_type == SessionAuthProbeType.OAUTH_STATE_PASSIVE and "state" in body.lower(),
        "post_mfa_endpoint_accessible_before_mfa": accepted and probe.probe_type == SessionAuthProbeType.MFA_BOUNDARY_READINESS,
        "actual_unauthorized_access": accepted and probe.probe_type in {SessionAuthProbeType.NO_COOKIES, SessionAuthProbeType.MISSING_TOKEN, SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT, SessionAuthProbeType.REFRESH_TOKEN_REUSE, SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID, SessionAuthProbeType.MIXED_IDENTITY},
        "owner_marker_observed": bool(marker),
        "private_marker_observed": bool(marker),
        "capability_marker_observed": accepted and probe.probe_type == SessionAuthProbeType.MFA_BOUNDARY_READINESS,
        "missing_owner_marker": not bool(marker),
        "repeatability": 2 if accepted and bool(marker) else 1,
        "raw_tokens_in_reports": False,
    }
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        capability=probe.probe_type.value,
        expected_policy=probe.expected_policy,
    )


def _private_session_markers(body: Any) -> list[str]:
    text = str(body or "").lower()
    markers = []
    for marker in ("email", "user_id", "account_id", "session_id", "mfa", "refresh_token", "access_token"):
        if marker in text:
            markers.append(marker)
    return markers


def _identity_confusion_marker(body: Any) -> bool:
    text = str(body or "").lower()
    return any(term in text for term in ("victim", "attacker", "user_id", "account_id", "session_id", "subject", "sub"))


def _has_role(req: dict[str, Any], role: str) -> bool:
    return str(req.get("role") or req.get("owner_role") or "").lower() == role


def _own_account_request(req: dict[str, Any]) -> bool:
    role = str(req.get("role") or req.get("owner_role") or "").lower()
    return bool(req.get("own_account") or role in {"attacker", "victim", "self", "own"})


def _looks_safe_graphql_query(req: dict[str, Any]) -> bool:
    payload = req.get("json") or req.get("body") or {}
    query = payload.get("query") if isinstance(payload, dict) else str(payload)
    return "query" in str(query).lower() and "mutation" not in str(query).lower()


def _validate_endpoint(blob: str) -> bool:
    return any(term in blob.lower() for term in ("validate", "session", "me", "whoami", "profile"))


def _has_user_id(blob: str) -> bool:
    return bool(re.search(r"\b(user_id|userId|account_id|accountId|profile_id|profileId|session_id|sessionId)\b", blob))


def _request_for_url(reqs: list[dict[str, Any]], url: str) -> dict[str, Any] | None:
    for req in reqs:
        if str(req.get("url") or req.get("endpoint")) == url:
            return req
    return None


def _impact_for_probe(probe_type: SessionAuthProbeType) -> str:
    impacts = {
        SessionAuthProbeType.OWN_ACCOUNT_STALE_AFTER_LOGOUT: "Stale session/token acceptance can preserve access after intended invalidation.",
        SessionAuthProbeType.SESSION_VALIDATE_CROSS_USER_ID: "Session validation confusion can expose or accept cross-user identity boundaries.",
        SessionAuthProbeType.MIXED_IDENTITY: "Mixed identity handling can bind one subject to another controlled account context.",
        SessionAuthProbeType.REFRESH_TOKEN_REUSE: "Refresh token reuse after invalidation can preserve access beyond intended session lifecycle.",
        SessionAuthProbeType.OAUTH_STATE_PASSIVE: "OAuth state/code boundary weakness can enable login/session confusion if executable evidence confirms acceptance.",
        SessionAuthProbeType.MFA_BOUNDARY_READINESS: "Pre-MFA access to protected endpoints can bypass authentication assurance.",
        SessionAuthProbeType.OWN_ACCOUNT_PASSWORD_RESET_PASSIVE: "Password reset flow weaknesses on owned accounts can weaken account recovery security.",
    }
    return impacts.get(probe_type, "Session/auth boundary violation may enable unauthorized authenticated access if confirmed by evidence.")


def _dedupe_probes(probes: list[SessionAuthProbe]) -> list[SessionAuthProbe]:
    seen: set[str] = set()
    out: list[SessionAuthProbe] = []
    for probe in probes:
        key = stable_id({"type": probe.probe_type.value, "request": probe.request, "passive": probe.passive_only}, prefix="sessdedupe")
        if key in seen:
            continue
        seen.add(key)
        out.append(probe)
    return out
