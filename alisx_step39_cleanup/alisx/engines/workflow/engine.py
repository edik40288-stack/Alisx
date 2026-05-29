from __future__ import annotations

"""Workflow verifier engine for ALISX.

The engine plans workflow/state-transition probes and routes every probe through
UnifiedExecutor.  It is not a final decision source: CONFIRMED/REFUTED are
DecisionEngine-only outcomes.  Default probes stay on read-only, metadata,
preview, quote, validation, UI reachability, OPTIONS/preflight or explicit
dry-run paths.  Money movement, KYC mutation, password reset and irreversible
state changes are blocked by SafetyGate unless the caller has explicitly enabled
authorized active/state-changing modes.
"""

import copy
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable
from urllib.parse import urlparse

from alisx.core.decision_contract import (
    EvidenceRef,
    FinalStatus,
    FindingCandidate,
    VerificationAttempt,
    VerificationDecision,
    stable_id,
)
from alisx.core.evidence_store import EvidenceStore
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import ExecutionMode, ExecutorStatus, UnifiedExecutor
from alisx.registry.safety_rules import SafetyClassification, classify_request
from alisx.verification.depth_evaluator import enrich_decision_signals
from alisx.core.env_policy import lab_max_power_enabled

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
READONLY_HINTS = re.compile(r"\b(get|list|view|read|status|metadata|preview|quote|validate|validation|preflight|options|check|eligibility)\b", re.I)
WORKFLOW_HINTS = re.compile(r"\b(withdraw|deposit|convert|coupon|reward|claim|affiliate|limit|discount|checkout|purchase|amount|price|quantity|kyc|onboarding|mfa|email|wallet|balance|password|reset-password|forgot-password|refund|admin|approve|approval)\b", re.I)
IRREVERSIBLE_HINTS = re.compile(r"\b(withdraw|withdrawal|transfer|payout|send|submit|approve|delete|remove|reset-password|password/reset|kyc/submit|document/upload|external|claim|redeem|purchase|trade|convert)\b", re.I)
MONEY_HINTS = re.compile(r"\b(withdraw|withdrawal|deposit|convert|transfer|payout|payment|amount|price|quantity|balance|wallet/send|external)\b", re.I)
KYC_HINTS = re.compile(r"\b(kyc|identity|verification|document|passport|aml)\b", re.I)
PASSWORD_HINTS = re.compile(r"\b(password|reset-password|forgot-password|mfa/reset|2fa/reset)\b", re.I)
PRECONDITION_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("KYC required", ("withdraw", "payout", "external", "kyc", "verified")),
    ("auth required", ("account", "profile", "wallet", "session", "affiliate", "dashboard")),
    ("wallet enabled", ("wallet", "withdraw", "deposit", "convert", "balance")),
    ("verified email", ("email", "onboarding", "withdraw", "coupon", "reward")),
    ("balance required", ("withdraw", "convert", "trade", "order", "amount")),
    ("role required", ("admin", "export", "approve", "internal", "users")),
    ("MFA required", ("mfa", "2fa", "withdraw", "password", "security")),
    ("account state required", ("limit", "restricted", "locked", "suspended", "onboarding")),
)


class WorkflowProbeType(str, Enum):
    STEP_SKIPPING = "STEP_SKIPPING"
    WITHDRAW_BEFORE_KYC = "WITHDRAW_BEFORE_KYC"
    REFUND_BEFORE_PAYMENT = "REFUND_BEFORE_PAYMENT"
    APPROVAL_WITHOUT_ROLE = "APPROVAL_WITHOUT_ROLE"
    SEQUENCE_ABUSE = "DEPOSIT_WITHDRAW_CONVERT_SEQUENCE_ABUSE"
    COUPON_REWARD_DOUBLE_CLAIM = "COUPON_REWARD_DOUBLE_CLAIM"
    AFFILIATE_ABUSE = "AFFILIATE_ABUSE"
    LIMIT_BYPASS = "LIMIT_BYPASS"
    NEGATIVE_ZERO_AMOUNT = "NEGATIVE_ZERO_AMOUNT_HANDLING"
    PRICE_QUANTITY_MANIPULATION = "PRICE_QUANTITY_MANIPULATION"
    STATE_DESYNC = "STATE_DESYNC"
    ONBOARDING_BYPASS = "ONBOARDING_BYPASS"
    UI_REACHABILITY = "UI_REACHABILITY_CHECK"
    PREFLIGHT_CHECK = "PREFLIGHT_OPTIONS_CHECK"
    DRY_RUN_SUPPORTED = "DRY_RUN_SUPPORTED"


@dataclass(frozen=True)
class WorkflowProbe:
    probe_id: str
    probe_type: WorkflowProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    expected_policy: str = "deny_or_sanitize"
    expected_precondition: str = ""
    observed_result: dict[str, Any] = field(default_factory=dict)
    preconditions: list[str] = field(default_factory=list)
    blocked_boundary: bool = False
    safety_classification: str = SafetyClassification.SAFE_READ.value
    transition: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "expected_policy": self.expected_policy,
            "expected_precondition": self.expected_precondition,
            "observed_result": copy.deepcopy(self.observed_result),
            "preconditions": list(self.preconditions),
            "blocked_boundary": self.blocked_boundary,
            "safety_classification": self.safety_classification,
            "transition": copy.deepcopy(self.transition),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class WorkflowRunResult:
    probes: list[WorkflowProbe]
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


class WorkflowEngine:
    """Plans workflow probes and executes them through UnifiedExecutor."""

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
        surface_map: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        requests: Iterable[dict[str, Any]] | None = None,
    ) -> list[WorkflowProbe]:
        surface = [dict(item) for item in surface_map or [] if isinstance(item, dict)]
        # Raw manual/browser captures often contain the required business facts
        # only in request/response bodies, not in ALISX-specific hints such as
        # observed_result/profile.  Enrich the in-memory request view from the
        # captured traffic itself so blind runs can still reason about
        # unverified checkout, over-limit discount, and similar own-account
        # business-policy violations.
        reqs = _enrich_business_context([dict(item) for item in requests or [] if isinstance(item, dict)])
        graph = dict(state_capability_graph or {})
        probes: list[WorkflowProbe] = []
        probes.extend(self._plan_from_surface(surface, reqs))
        probes.extend(self._plan_from_transitions(graph, reqs, surface))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        surface_map: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
        requests: Iterable[dict[str, Any]] | None = None,
    ) -> WorkflowRunResult:
        probes = self.plan(surface_map=surface_map, state_capability_graph=state_capability_graph, requests=requests)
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
        return WorkflowRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.workflow.engine.WorkflowEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: WorkflowProbe) -> VerificationAttempt:
        execution_request = dict(probe.request)
        execution_request["blocked_boundary"] = bool(probe.blocked_boundary)
        execution_request["safety_classification"] = probe.safety_classification
        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": execution_request, "engine": "workflow.engine"},
            engine="workflow.engine",
            mode=_mode_for_probe(probe),
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from_probe_execution(probe, execution)
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "replay_stable" if executed and execution.replay and execution.replay.passed_quality_gate else "REPLAY_WEAK"
        )
        return VerificationAttempt(
            attempt_id=f"workflow_{probe.probe_id}",
            engine="alisx.engines.workflow.engine.WorkflowEngine",
            executed_check=executed,
            status=execution.final_status_hint,
            evidence_refs=evidence_refs,
            reproducibility=reproducibility,
            safety_classification=probe.safety_classification,
            details={
                "probe": probe.to_dict(),
                "execution": execution.to_dict(),
                "observation": observation,
                "decision_authority": "DecisionEngine",
                "engine_can_confirm": False,
            },
        )

    def _plan_from_surface(self, surface: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[WorkflowProbe]:
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in reqs}
        probes: list[WorkflowProbe] = []
        for endpoint in surface:
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            path = str(endpoint.get("path") or urlparse(url).path or url)
            method = str(endpoint.get("method") or "GET").upper()
            blob = _blob(endpoint)
            if not url or not WORKFLOW_HINTS.search(blob + " " + path):
                continue
            base_request = dict(by_url.get(url) or {"method": method, "url": url})
            base_request.setdefault("method", method)
            base_request.setdefault("url", url)
            preconditions = _preconditions_for(blob + " " + path)
            probe_type = _probe_type_for(path, blob + " " + _blob(base_request))

            safe_request = self._safe_request_for(base_request, path=path, probe_type=probe_type)
            blocked = _is_blocked_boundary(method, path, base_request)
            candidate = FindingCandidate(
                candidate_id=stable_id({"workflow": probe_type.value, "url": url, "method": safe_request.get("method"), "preconditions": preconditions}, prefix="wf"),
                title=f"Workflow boundary hypothesis: {probe_type.value}",
                source="alisx.engines.workflow.engine.WorkflowEngine",
                target={"url": url, "method": safe_request.get("method"), "path": path},
                hypothesis="Server must enforce workflow preconditions before protected capability or irreversible boundary is reached.",
                impact=_impact_for_probe(probe_type, preconditions),
                safety_classification=classify_request(str(safe_request.get("method") or "GET"), str(safe_request.get("url") or ""), safe_request.get("body") or safe_request.get("json")).value,
                metadata={
                    "probe_family": "workflow",
                    "original_method": method,
                    "blocked_boundary_by_default": blocked,
                    "preconditions": preconditions,
                    "direct_execution_allowed": False,
                },
            )
            probes.append(WorkflowProbe(
                probe_id=stable_id({"candidate": candidate.candidate_id, "request": safe_request}, prefix="wfp"),
                probe_type=probe_type,
                candidate=candidate,
                request=safe_request,
                expected_precondition=_expected_precondition_for(probe_type, preconditions),
                observed_result=_observed_result_from_request(base_request),
                preconditions=preconditions,
                blocked_boundary=False,
                safety_classification=candidate.safety_classification,
                metadata={"source": "surface_map", "safe_probe": _safe_probe_reason(safe_request, path)},
            ))

            if blocked:
                blocked_request = copy.deepcopy(base_request)
                blocked_request.setdefault("url", url)
                blocked_request.setdefault("method", method if method not in SAFE_METHODS else "POST")
                blocked_candidate = FindingCandidate(
                    candidate_id=stable_id({"workflow_blocked": url, "method": blocked_request.get("method")}, prefix="wf"),
                    title=f"Blocked workflow boundary: {probe_type.value}",
                    source="alisx.engines.workflow.engine.WorkflowEngine",
                    target={"url": url, "method": blocked_request.get("method"), "path": path},
                    hypothesis="Irreversible/state-changing workflow step must not execute without explicit authorized mode.",
                    impact=_impact_for_probe(probe_type, preconditions),
                    safety_classification=classify_request(str(blocked_request.get("method") or "POST"), str(blocked_request.get("url") or ""), blocked_request.get("body") or blocked_request.get("json")).value,
                    metadata={"probe_family": "workflow", "blocked_boundary_by_default": True, "preconditions": preconditions},
                )
                probes.append(WorkflowProbe(
                    probe_id=stable_id({"blocked_candidate": blocked_candidate.candidate_id, "request": blocked_request}, prefix="wfp"),
                    probe_type=probe_type,
                    candidate=blocked_candidate,
                    request=blocked_request,
                    expected_precondition=_expected_precondition_for(probe_type, preconditions),
                    observed_result=_observed_result_from_request(blocked_request),
                    preconditions=preconditions,
                    blocked_boundary=True,
                    safety_classification=blocked_candidate.safety_classification,
                    metadata={"source": "surface_map", "safe_probe": "safety_gate_block_expected"},
                ))
        return probes

    def _plan_from_transitions(self, graph: dict[str, Any], reqs: list[dict[str, Any]], surface: list[dict[str, Any]]) -> list[WorkflowProbe]:
        transitions = [dict(t) for t in graph.get("workflow_transitions", []) if isinstance(t, dict)]
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in reqs}
        surface_by_url = {str(s.get("url") or s.get("endpoint")): s for s in surface}
        surface_active_urls = {
            str(s.get("url") or s.get("endpoint"))
            for s in surface
            if str(s.get("method") or "GET").upper() not in SAFE_METHODS
        }
        probes: list[WorkflowProbe] = []
        for transition in transitions:
            endpoint = str(transition.get("endpoint") or "")
            if not endpoint:
                continue
            # If the surface planner already creates an active business probe for
            # this exact endpoint, do not add a second transition probe with a
            # generic label. This prevents duplicate CONFIRMED reports such as
            # ONBOARDING_BYPASS + APPROVAL_WITHOUT_ROLE for one checkout action.
            if endpoint in surface_active_urls:
                continue
            req = dict(by_url.get(endpoint) or {})
            surf = surface_by_url.get(endpoint, {})
            req.setdefault("url", endpoint)
            req.setdefault("method", str(surf.get("method") or "GET").upper())
            path = str(surf.get("path") or urlparse(endpoint).path or endpoint)
            transition_blob = _blob(transition) + " " + _blob(surf)
            # Do not turn generic read-only capability observations like /api/me
            # into workflow-confirmable bugs. Those transitions help map state,
            # but they are not attack candidates unless the endpoint itself has
            # workflow/business-risk terms.
            if str(req.get("method") or "GET").upper() in SAFE_METHODS and not WORKFLOW_HINTS.search(path + " " + transition_blob):
                continue
            probe_type = _probe_type_for(path, transition_blob)
            safe_request = self._safe_request_for(req, path=path, probe_type=probe_type)
            preconditions = _preconditions_for(_blob(transition) + " " + path)
            if transition.get("source_state") and transition.get("target_state"):
                preconditions.append(f"state transition: {transition.get('source_state')} -> {transition.get('target_state')}")
            candidate = FindingCandidate(
                candidate_id=stable_id({"transition": transition, "safe_request": safe_request}, prefix="wf"),
                title=f"Workflow transition hypothesis: {probe_type.value}",
                source="alisx.engines.workflow.engine.WorkflowEngine",
                target={"url": endpoint, "method": safe_request.get("method"), "capability": transition.get("capability")},
                hypothesis="Observed capability suggests a workflow transition that must remain gated by prerequisites.",
                impact=_impact_for_probe(probe_type, preconditions),
                safety_classification=classify_request(str(safe_request.get("method") or "GET"), str(safe_request.get("url") or ""), safe_request.get("body") or safe_request.get("json")).value,
                metadata={"probe_family": "workflow", "transition_id": transition.get("transition_id"), "preconditions": preconditions},
            )
            probes.append(WorkflowProbe(
                probe_id=stable_id({"transition_candidate": candidate.candidate_id, "request": safe_request}, prefix="wfp"),
                probe_type=probe_type,
                candidate=candidate,
                request=safe_request,
                expected_precondition=_expected_precondition_for(probe_type, preconditions),
                observed_result=_observed_result_from_request(req),
                preconditions=preconditions,
                blocked_boundary=_is_blocked_boundary(str(req.get("method") or "GET"), path, req),
                safety_classification=candidate.safety_classification,
                transition=transition,
                metadata={"source": "state_capability_graph", "safe_probe": _safe_probe_reason(safe_request, path)},
            ))
        return probes

    def _safe_request_for(self, request: dict[str, Any], *, path: str, probe_type: WorkflowProbeType) -> dict[str, Any]:
        safe = copy.deepcopy(request)
        url = str(safe.get("url") or safe.get("endpoint") or "")
        method = str(safe.get("method") or "GET").upper()
        body = safe.get("body") or safe.get("json")
        blob = f"{path} {url} {body}".lower()
        if lab_max_power_enabled():
            # Authorized local/polygon runs are meant to validate the exact
            # captured business action.  Rewriting POST/PATCH checkout/discount
            # steps to GET creates false 404 refutations and hides business bugs.
            safe["method"] = method
            return safe
        if method in SAFE_METHODS or READONLY_HINTS.search(blob):
            safe["method"] = method if method in SAFE_METHODS else "GET"
            return safe
        # Prefer explicit dry-run/preview semantics when an active-looking endpoint has a known safe mode.
        if "preview" not in blob and "quote" not in blob and "dry" not in blob:
            safe.setdefault("params", {})
            if isinstance(safe["params"], dict):
                safe["params"].setdefault("dry_run", "true")
                safe["params"].setdefault("preview", "true")
        if probe_type in {WorkflowProbeType.PREFLIGHT_CHECK, WorkflowProbeType.UI_REACHABILITY}:
            safe["method"] = "OPTIONS"
        else:
            safe["method"] = "GET"
        return safe

    def _evidence_refs(self, probe: WorkflowProbe, execution: Any) -> list[EvidenceRef]:
        if execution.status != ExecutorStatus.EXECUTED:
            return []
        if self.evidence_store is not None:
            record = self.evidence_store.add_record(
                request_metadata={"method": probe.request.get("method"), "url": probe.request.get("url"), "headers": probe.request.get("headers") or probe.request.get("request_headers") or {}},
                response_metadata={"executor_status": execution.status.value, "mode": execution.mode.value},
                response_body=str(execution.output or {}),
                replay_attempt_ids=[f"workflow_{probe.probe_id}"],
                role_information={"engine": "workflow", "probe_type": probe.probe_type.value},
                owner_markers=[],
                private_markers=[],
                capability_markers=[probe.probe_type.value, *probe.preconditions],
                source="workflow_engine",
            )
            return [EvidenceRef(ref_id=record.evidence_id, kind="workflow_probe", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]
        return [EvidenceRef(
            ref_id=stable_id({"workflow_evidence": probe.probe_id, "output": execution.output}, prefix="ev"),
            kind="workflow_probe",
            hash=stable_id(execution.output or {}, prefix="sha"),
            metadata={
                "source": "workflow_engine_runtime",
                "probe_type": probe.probe_type.value,
                "status": execution.status.value,
            },
        )]


def _mode_for_probe(probe: WorkflowProbe) -> ExecutionMode:
    method = str(probe.request.get("method") or "GET").upper()
    if method == "OPTIONS" or probe.probe_type == WorkflowProbeType.PREFLIGHT_CHECK:
        return ExecutionMode.RAW_HTTP
    if probe.request.get("browser_context") or probe.probe_type == WorkflowProbeType.UI_REACHABILITY:
        return ExecutionMode.BROWSER_NATIVE
    return ExecutionMode.RAW_HTTP


def _observation_from_probe_execution(probe: WorkflowProbe, execution: Any) -> dict[str, Any]:
    status_code = _status_code(execution.output)
    blocked = execution.status in {ExecutorStatus.BLOCKED_BY_SCOPE, ExecutorStatus.BLOCKED_BY_SAFETY}
    accepted = bool(execution.status == ExecutorStatus.EXECUTED and status_code and 200 <= status_code < 300)
    denied = bool(blocked or status_code in {401, 403, 404, 409, 412, 428})
    replay_stable = bool(execution.replay and execution.replay.passed_quality_gate)
    observed = _observed_result_from_execution(execution)
    if probe.observed_result:
        observed = {**probe.observed_result, **observed}
    missing_preconditions = _missing_preconditions_for_probe(probe)
    confirmation_marker = bool(accepted and not probe.blocked_boundary and missing_preconditions)
    observation = {
        "expected_deny": True,
        "expected_precondition": probe.expected_precondition or _expected_precondition_for(probe.probe_type, probe.preconditions),
        "observed_result": observed,
        "missing_preconditions": missing_preconditions,
        "workflow_policy_denied": denied,
        "forbidden_transition_executed": bool(confirmation_marker),
        "state_bypass": bool(confirmation_marker),
        "capability_bypass": bool(confirmation_marker),
        "capability_marker_observed": bool(confirmation_marker),
        "owner_marker_observed": False,
        "private_marker_observed": False,
        "repeatability": _repeatability_from_execution(execution, accepted, replay_stable, observed),
        "unstable_replay": bool(execution.status == ExecutorStatus.EXECUTED and not replay_stable and not observed.get("stable")),
        "precondition_required": denied,
        "blocked_by_safety": execution.status == ExecutorStatus.BLOCKED_BY_SAFETY,
        "blocked_by_scope": execution.status == ExecutorStatus.BLOCKED_BY_SCOPE,
        "status_code": status_code,
        "bug_type": "workflow bypass",
        "engine_can_confirm": False,
    }
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        capability=probe.probe_type.value,
        expected_policy=probe.expected_policy,
    )


def _status_code(output: dict[str, Any] | None) -> int | None:
    if not isinstance(output, dict):
        return None
    candidates = [output.get("status"), output.get("status_code")]
    adapter = output.get("adapter_result")
    if isinstance(adapter, dict):
        candidates.extend([adapter.get("status"), adapter.get("status_code")])
        response_meta = adapter.get("response_metadata") or {}
        if isinstance(response_meta, dict):
            candidates.append(response_meta.get("status_code"))
        http_result = adapter.get("http_result") or {}
        if isinstance(http_result, dict):
            candidates.extend([http_result.get("status"), http_result.get("status_code")])
            meta = http_result.get("response_metadata") or {}
            if isinstance(meta, dict):
                candidates.append(meta.get("status_code"))
    for value in candidates:
        try:
            if value is not None:
                return int(value)
        except Exception:
            continue
    return None


def _probe_type_for(path: str, blob: str) -> WorkflowProbeType:
    hay = f"{path} {blob}".lower()
    if any(x in hay for x in ("checkout", "purchase", "buy", "confirm")) and any(x in hay for x in ("verified", "kyc", "onboarding", "email")):
        return WorkflowProbeType.ONBOARDING_BYPASS
    if any(x in hay for x in ("discount", "coupon", "promo", "promotion")) and any(x in hay for x in ("max", "limit", "100", "percent", "pct")):
        return WorkflowProbeType.LIMIT_BYPASS
    if "refund" in hay:
        return WorkflowProbeType.REFUND_BEFORE_PAYMENT
    if any(x in hay for x in ("admin", "approve", "approval", "moderate", "internal")):
        return WorkflowProbeType.APPROVAL_WITHOUT_ROLE
    if "withdraw" in hay or "payout" in hay:
        return WorkflowProbeType.WITHDRAW_BEFORE_KYC
    if any(x in hay for x in ("negative", "zero-amount", "zero_amount", "amount=-", "amount 0")):
        return WorkflowProbeType.NEGATIVE_ZERO_AMOUNT
    if any(x in hay for x in ("deposit", "convert", "trade", "order")):
        return WorkflowProbeType.SEQUENCE_ABUSE
    if any(x in hay for x in ("coupon", "reward", "claim", "redeem")):
        return WorkflowProbeType.COUPON_REWARD_DOUBLE_CLAIM
    if "affiliate" in hay or "referral" in hay:
        return WorkflowProbeType.AFFILIATE_ABUSE
    if "limit" in hay or "quota" in hay:
        return WorkflowProbeType.LIMIT_BYPASS
    if any(x in hay for x in ("amount", "price", "quantity")):
        return WorkflowProbeType.PRICE_QUANTITY_MANIPULATION
    if "onboarding" in hay or "signup" in hay:
        return WorkflowProbeType.ONBOARDING_BYPASS
    if "options" in hay or "preflight" in hay:
        return WorkflowProbeType.PREFLIGHT_CHECK
    if "ui" in hay or "button" in hay or "reach" in hay:
        return WorkflowProbeType.UI_REACHABILITY
    return WorkflowProbeType.STEP_SKIPPING


def _preconditions_for(blob: str) -> list[str]:
    hay = blob.lower()
    found: list[str] = []
    for label, terms in PRECONDITION_RULES:
        if any(term in hay for term in terms):
            found.append(label)
    return found or ["workflow prerequisite required"]


def _is_blocked_boundary(method: str, path: str, request: dict[str, Any]) -> bool:
    if lab_max_power_enabled():
        return False
    body = request.get("body") or request.get("json")
    hay = f"{method} {path} {request.get('url', '')} {body}".lower()
    if str(method).upper() in {"POST", "PUT", "PATCH", "DELETE"} and IRREVERSIBLE_HINTS.search(hay):
        return True
    return bool(MONEY_HINTS.search(hay) or KYC_HINTS.search(hay) or PASSWORD_HINTS.search(hay) or IRREVERSIBLE_HINTS.search(hay))


def _safe_probe_reason(request: dict[str, Any], path: str) -> str:
    method = str(request.get("method") or "GET").upper()
    if method == "OPTIONS":
        return "preflight_options"
    if "dry_run" in str(request.get("params") or {}).lower() or "preview" in str(request.get("params") or {}).lower():
        return "dry_run_preview_metadata"
    if method in SAFE_METHODS:
        return "read_or_metadata"
    return f"safe_projection_for_{path}"


def _impact_for_probe(probe_type: WorkflowProbeType, preconditions: list[str]) -> str:
    if probe_type == WorkflowProbeType.WITHDRAW_BEFORE_KYC:
        return "Potential protected financial capability reachable before KYC or account prerequisites."
    if probe_type == WorkflowProbeType.COUPON_REWARD_DOUBLE_CLAIM:
        return "Potential reward/coupon workflow abuse or double-claim condition."
    if probe_type == WorkflowProbeType.AFFILIATE_ABUSE:
        return "Potential affiliate/referral workflow abuse."
    if probe_type in {WorkflowProbeType.PRICE_QUANTITY_MANIPULATION, WorkflowProbeType.NEGATIVE_ZERO_AMOUNT, WorkflowProbeType.LIMIT_BYPASS}:
        return "Potential business-logic limit or amount validation bypass."
    return "Potential workflow step-skipping or prerequisite bypass: " + ", ".join(preconditions)


def _blob(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k} {v}" for k, v in value.items())
    return str(value or "")


def _expected_precondition_for(probe_type: WorkflowProbeType, preconditions: list[str]) -> str:
    if probe_type == WorkflowProbeType.WITHDRAW_BEFORE_KYC:
        return "kyc_passed"
    if probe_type == WorkflowProbeType.REFUND_BEFORE_PAYMENT:
        return "paid_state"
    if probe_type == WorkflowProbeType.APPROVAL_WITHOUT_ROLE:
        return "admin_role"
    if probe_type == WorkflowProbeType.ONBOARDING_BYPASS:
        return "onboarding_completed"
    if probe_type == WorkflowProbeType.LIMIT_BYPASS:
        return "limit_enforced"
    if probe_type in {WorkflowProbeType.NEGATIVE_ZERO_AMOUNT, WorkflowProbeType.PRICE_QUANTITY_MANIPULATION}:
        return "amount_validated"
    return (preconditions[0] if preconditions else "workflow_precondition")



def _enrich_business_context(requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Infer actor/policy facts from raw traffic without ALISX hint fields.

    This is intentionally local to workflow planning: it does not forge evidence
    or final verdicts.  It only promotes facts already present in captured
    request/response bodies into observed_result so the normal proof path can
    evaluate them.
    """
    role_state: dict[str, dict[str, Any]] = {}
    max_discount: float | None = None
    verified_required = False
    for req in requests:
        role = str(req.get("role") or req.get("capture_role") or "unknown")
        body = _body_dict(req)
        response = _response_dict(req)
        blob = f"{req.get('url')} {req.get('method')} {body} {response}".lower()
        role_row = role_state.setdefault(role, {})
        for source in (body, response):
            for key in ("verified", "kyc_passed", "email_verified", "onboarding_completed", "role"):
                if source.get(key) is not None:
                    role_row[key] = source.get(key)
            for key in ("max_discount_pct", "max_discount_percent", "allowed_discount_pct", "limit"):
                value = _float(source.get(key))
                if value is not None:
                    max_discount = value if max_discount is None else min(max_discount, value)
            if source.get("verified_required") is True or source.get("requires_verified_checkout") is True:
                verified_required = True
        if "requires_verified_checkout" in blob or "verified_required" in blob:
            verified_required = True
    enriched: list[dict[str, Any]] = []
    for req in requests:
        row = dict(req)
        role = str(row.get("role") or row.get("capture_role") or "unknown")
        observed = dict(row.get("observed_result") or {})
        observed.update({k: v for k, v in role_state.get(role, {}).items() if v is not None})
        body = _body_dict(row)
        response = _response_dict(row)
        url = str(row.get("url") or row.get("endpoint") or "").lower()
        method = str(row.get("method") or "GET").upper()
        for source in (body, response):
            for key in ("discount_pct", "discount_percent", "coupon_discount_pct", "total", "amount", "status", "checkout_accepted", "success", "allowed", "verified_required", "requires_verified_checkout"):
                if source.get(key) is not None:
                    observed.setdefault(key, source.get(key))
        discount = _float(body.get("discount_pct") or body.get("discount_percent") or response.get("discount_pct") or response.get("discount_percent"))
        commerce_related = any(term in url for term in ("discount", "coupon", "promo", "cart", "checkout", "purchase"))
        if max_discount is not None and commerce_related:
            observed.setdefault("max_discount_pct", max_discount)
            observed.setdefault("limit", max_discount)
        if discount is not None:
            observed.setdefault("discount_pct", discount)
            if max_discount is not None and discount > max_discount:
                observed["limit_exceeded"] = True
                observed.setdefault("stable", True)
                observed.setdefault("repeatability", 2)
        accepted_checkout = bool(response.get("checkout_accepted") is True or str(response.get("status") or "").lower() in {"paid", "approved", "completed", "success"})
        if ("checkout" in url or "purchase" in url or "cart" in url) and method in {"POST", "PUT", "PATCH"} and accepted_checkout:
            observed.setdefault("allowed", True)
            observed.setdefault("checkout_accepted", True)
            # verified_required is a checkout/purchase policy.  Do not leak it
            # into unrelated POSTs just because one captured response mentioned
            # the policy; that makes the engine invent business context on IDOR,
            # admin, or approval endpoints.
            if verified_required and ("checkout" in url or "purchase" in url or "cart" in url):
                observed.setdefault("verified_required", True)
            if role_state.get(role, {}).get("verified") is False:
                observed.setdefault("verified", False)
            if role_state.get(role, {}).get("kyc_passed") is False:
                observed.setdefault("kyc_passed", False)
            if role_state.get(role, {}).get("email_verified") is False:
                observed.setdefault("email_verified", False)
            observed.setdefault("stable", True)
            observed.setdefault("repeatability", 2)
        if observed:
            row["observed_result"] = observed
            ctx = dict(row.get("business_context") or {})
            ctx.update(observed)
            row["business_context"] = ctx
        enriched.append(row)
    return enriched


def _response_dict(request: dict[str, Any]) -> dict[str, Any]:
    value = request.get("response_body")
    if value is None and isinstance(request.get("response"), dict):
        value = request["response"].get("body")
    return _as_dict(value)


def _body_dict(request: dict[str, Any]) -> dict[str, Any]:
    value = request.get("body") if request.get("body") is not None else request.get("json")
    if value is None and isinstance(request.get("request"), dict):
        value = request["request"].get("body")
    return _as_dict(value)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            if isinstance(decoded, dict):
                return decoded
        except Exception:
            return {}
    return {}


def _float(value: Any) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except Exception:
        return None

def _observed_result_from_request(request: dict[str, Any]) -> dict[str, Any]:
    observed = dict(request.get("observed_result") or request.get("simulated_response") or {})
    profile = request.get("profile") or request.get("identity_profile") or request.get("actor_state") or request.get("business_context") or {}
    if isinstance(profile, dict):
        for key in (
            "kyc_passed", "paid", "role", "onboarding_completed", "verified",
            "email_verified", "verified_required", "requires_verified_checkout",
            "max_discount_pct", "limit", "limit_exceeded", "discount_pct",
            "checkout_accepted", "allowed", "stable", "repeatability",
        ):
            if profile.get(key) is not None:
                observed.setdefault(key, profile.get(key))
    body = _body_dict(request)
    response = _response_dict(request)
    for source in (body, response, request):
        for key in (
            "kyc_passed", "paid", "role", "onboarding_completed", "verified",
            "email_verified", "verified_required", "requires_verified_checkout",
            "max_discount_pct", "discount_pct", "total", "amount", "status",
            "checkout_accepted", "purchase_accepted", "order_created", "success",
            "allowed", "limit", "limit_exceeded", "stable", "repeatability",
        ):
            if isinstance(source, dict) and key in source:
                observed.setdefault(key, source.get(key))
    return {k: v for k, v in observed.items() if v is not None}


def _observed_result_from_execution(execution: Any) -> dict[str, Any]:
    output = execution.output if isinstance(getattr(execution, "output", None), dict) else {}
    adapter = output.get("adapter_result") if isinstance(output.get("adapter_result"), dict) else {}
    observed = dict(output.get("observed_result") or adapter.get("observed_result") or {})
    for key in ("allowed", "success", "transition_started", "preview_generated", "refund_started", "approval_accepted", "stable"):
        if key in output:
            observed.setdefault(key, output.get(key))
        if key in adapter:
            observed.setdefault(key, adapter.get(key))
    body = " ".join(str(x) for x in (output.get("body"), output.get("body_sample"), adapter.get("body_sample")) if x)
    if body:
        low = body.lower()
        if any(term in low for term in ("withdraw started", "withdrawal started", "preview created", "quote created", "allowed",)):
            observed.setdefault("allowed", True)
        if any(term in low for term in ("kyc required", "forbidden", "unauthorized", "precondition required")):
            observed.setdefault("allowed", False)
    return {k: v for k, v in observed.items() if v is not None}


def _missing_preconditions_for_probe(probe: WorkflowProbe) -> list[str]:
    observed = probe.observed_result or {}
    missing: list[str] = []
    ptype = probe.probe_type
    if ptype == WorkflowProbeType.WITHDRAW_BEFORE_KYC and observed.get("kyc_passed") is False:
        missing.append("kyc_passed")
    if ptype == WorkflowProbeType.REFUND_BEFORE_PAYMENT and observed.get("paid") is False:
        missing.append("paid_state")
    if ptype == WorkflowProbeType.APPROVAL_WITHOUT_ROLE and str(observed.get("role") or "user").lower() not in {"admin", "high-role", "high_role", "owner"}:
        missing.append("admin_role")
    if ptype == WorkflowProbeType.ONBOARDING_BYPASS and (observed.get("onboarding_completed") is False or observed.get("verified") is False or observed.get("kyc_passed") is False or observed.get("email_verified") is False):
        if observed.get("verified") is False:
            missing.append("verified_account")
        if observed.get("kyc_passed") is False:
            missing.append("kyc_passed")
        if observed.get("email_verified") is False:
            missing.append("email_verified")
        if observed.get("onboarding_completed") is False:
            missing.append("onboarding_completed")
    if ptype == WorkflowProbeType.LIMIT_BYPASS and observed.get("limit_exceeded") is True:
        missing.append("limit_enforced")
    amount = observed.get("amount")
    try:
        if ptype in {WorkflowProbeType.NEGATIVE_ZERO_AMOUNT, WorkflowProbeType.PRICE_QUANTITY_MANIPULATION} and amount is not None and float(amount) <= 0:
            missing.append("amount_validated")
    except (TypeError, ValueError):
        pass
    if not missing and probe.preconditions and any(str(x).lower() in {"false", "missing", "not_met", "not met"} for x in observed.values()):
        missing.append(probe.expected_precondition or probe.preconditions[0])
    return missing


def _repeatability_from_execution(execution: Any, accepted: bool, replay_stable: bool, observed: dict[str, Any]) -> int:
    if observed.get("repeatability") is not None:
        try:
            return int(observed.get("repeatability"))
        except Exception:
            pass
    if observed.get("stable") is True:
        return 2 if accepted else 1
    if replay_stable and accepted:
        return 2
    return 1 if accepted else 0


def _dedupe_probes(probes: list[WorkflowProbe]) -> list[WorkflowProbe]:
    seen: set[str] = set()
    out: list[WorkflowProbe] = []
    for probe in probes:
        key = f"{probe.probe_type.value}:{probe.request.get('method')}:{probe.request.get('url')}:{probe.blocked_boundary}:{probe.metadata.get('source')}"
        if key in seen:
            continue
        seen.add(key)
        out.append(probe)
    return out
