from __future__ import annotations

"""Safe Race verifier engine for ALISX.

RaceEngine plans concurrency probes but does not decide vulnerabilities.  It is
safe by default: financial, KYC, destructive and external-transfer races are
blocked, and non-destructive races are metadata/read-only unless the configured
SafetyGate explicitly enables race tests.
"""

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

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

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
RACE_HINTS = re.compile(
    r"\b(race|claim|reward|coupon|session|refresh|token|limit|workflow|transition|ownership|balance|withdraw|transfer|kyc|rate[-_ ]?limit|duplicate|concurrent|toctou)\b",
    re.I,
)
FINANCIAL_HINTS = re.compile(r"\b(withdraw|withdrawal|transfer|payout|payment|balance|wallet/send|external|double[-_ ]?spend|check[-_ ]?then[-_ ]?act)\b", re.I)
KYC_HINTS = re.compile(r"\b(kyc|identity|verification|document|passport|aml)\b", re.I)
DESTRUCTIVE_HINTS = re.compile(r"\b(delete|remove|destroy|deactivate|revoke|cancel|close|reset-password|password/reset|irreversible)\b", re.I)
EXTERNAL_TRANSFER_HINTS = re.compile(r"\b(external|bank|wire|iban|ach|swift|crypto/send|wallet/send)\b", re.I)


class RaceProbeType(str, Enum):
    DOUBLE_SPEND = "DOUBLE_SPEND"
    DOUBLE_CLAIM = "DOUBLE_CLAIM"
    DUPLICATE_REWARD = "DUPLICATE_REWARD"
    CONCURRENT_SESSION_MUTATION = "CONCURRENT_SESSION_MUTATION"
    PARALLEL_WORKFLOW_TRANSITION = "PARALLEL_WORKFLOW_TRANSITION"
    RATE_LIMIT_RACE = "RATE_LIMIT_RACE"
    TOCTOU_OWNERSHIP_CHECK = "TOCTOU_OWNERSHIP_CHECK"
    BALANCE_CHECK_THEN_ACT = "BALANCE_CHECK_THEN_ACT"
    SESSION_TOKEN_REFRESH = "SESSION_TOKEN_REFRESH"
    SAFE_METADATA_RACE = "SAFE_METADATA_RACE"


@dataclass(frozen=True)
class RaceProbe:
    probe_id: str
    probe_type: RaceProbeType
    candidate: FindingCandidate
    request: dict[str, Any]
    batch_size: int = 2
    expected_policy: str = "single_success_or_consistent_state"
    blocked_boundary: bool = False
    safety_classification: str = SafetyClassification.SAFE_METADATA.value
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "probe_type": self.probe_type.value,
            "candidate": self.candidate.to_dict(),
            "request": copy.deepcopy(self.request),
            "batch_size": self.batch_size,
            "expected_policy": self.expected_policy,
            "blocked_boundary": self.blocked_boundary,
            "safety_classification": self.safety_classification,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class RaceRunResult:
    probes: list[RaceProbe]
    attempts: list[VerificationAttempt]
    decisions: list[VerificationDecision]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "probes": [p.to_dict() for p in self.probes],
            "attempts": [a.to_dict() for a in self.attempts],
            "decisions": [d.to_dict() for d in self.decisions],
            "metrics": dict(self.metrics),
        }


class RaceEngine:
    """Plans concurrency probes and routes them through UnifiedExecutor."""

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
        requests: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
    ) -> list[RaceProbe]:
        reqs = [dict(r) for r in requests or [] if isinstance(r, dict)]
        surface = [dict(s) for s in surface_map or [] if isinstance(s, dict)]
        graph = dict(state_capability_graph or {})
        probes: list[RaceProbe] = []
        probes.extend(self._plan_from_requests(reqs))
        probes.extend(self._plan_from_surface(surface, reqs))
        probes.extend(self._plan_from_graph(graph, reqs, surface))
        return _dedupe_probes(probes)

    def run(
        self,
        *,
        surface_map: Iterable[dict[str, Any]] | None = None,
        requests: Iterable[dict[str, Any]] | None = None,
        state_capability_graph: dict[str, Any] | None = None,
    ) -> RaceRunResult:
        probes = self.plan(surface_map=surface_map, requests=requests, state_capability_graph=state_capability_graph)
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
        return RaceRunResult(
            probes=probes,
            attempts=attempts,
            decisions=decisions,
            metrics={
                "engine": "alisx.engines.race.engine.RaceEngine",
                "probe_count": len(probes),
                "attempt_count": len(attempts),
                "decision_count": len(decisions),
                "safe_by_default": True,
                "final_authority": "DecisionEngine",
                "direct_execution_allowed": False,
            },
        )

    def verify_probe(self, probe: RaceProbe) -> VerificationAttempt:
        batch = [_race_request_for(probe, idx) for idx in range(max(2, probe.batch_size))]
        execution_request = {
            **probe.request,
            "batch": batch,
            "metadata_only": not probe.blocked_boundary,
            "safe_read_race": not probe.blocked_boundary,
            "race_probe_type": probe.probe_type.value,
            "blocked_boundary": bool(probe.blocked_boundary),
            "safety_classification": probe.safety_classification,
        }
        execution = self.executor.execute(
            {"candidate_id": probe.candidate.candidate_id, "request": execution_request, "engine": "race.engine"},
            engine="race.engine",
            mode=ExecutionMode.RACE_BATCH,
        )
        evidence_refs = self._evidence_refs(probe, execution)
        observation = _observation_from_execution(probe, execution)
        executed = bool(execution.status == ExecutorStatus.EXECUTED and execution.executed_check)
        reproducibility = "repeatable" if observation.get("repeatability", 0) >= 2 else (
            "safe_metadata_race" if executed else "RACE_DISABLED_OR_BLOCKED"
        )
        return VerificationAttempt(
            attempt_id=f"race_{probe.probe_id}",
            engine="alisx.engines.race.engine.RaceEngine",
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
                "race_tests_enabled": bool(self.executor.safety_gate.env.allow_race_tests),
            },
        )

    def _plan_from_requests(self, reqs: list[dict[str, Any]]) -> list[RaceProbe]:
        probes: list[RaceProbe] = []
        for req in reqs:
            url = str(req.get("url") or req.get("endpoint") or "")
            method = str(req.get("method") or "GET").upper()
            blob = _blob(req)
            if not url or not RACE_HINTS.search(blob + " " + url):
                continue
            probes.append(self._make_probe(req, url=url, method=method, blob=blob, source="request"))
        return probes

    def _plan_from_surface(self, surface: list[dict[str, Any]], reqs: list[dict[str, Any]]) -> list[RaceProbe]:
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in reqs}
        probes: list[RaceProbe] = []
        for endpoint in surface:
            url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
            method = str(endpoint.get("method") or "GET").upper()
            blob = _blob(endpoint)
            if not url or not RACE_HINTS.search(blob + " " + url):
                continue
            base = dict(by_url.get(url) or {"url": url, "method": method})
            base.setdefault("url", url)
            base.setdefault("method", method)
            probes.append(self._make_probe(base, url=url, method=method, blob=blob, source="surface"))
        return probes

    def _plan_from_graph(self, graph: dict[str, Any], reqs: list[dict[str, Any]], surface: list[dict[str, Any]]) -> list[RaceProbe]:
        probes: list[RaceProbe] = []
        by_url = {str(r.get("url") or r.get("endpoint")): r for r in [*reqs, *surface]}
        for transition in graph.get("workflow_transitions", []) or []:
            if not isinstance(transition, dict):
                continue
            endpoint = str(transition.get("endpoint") or transition.get("url") or "")
            blob = _blob(transition)
            if not endpoint or not RACE_HINTS.search(blob + " " + endpoint):
                continue
            req = dict(by_url.get(endpoint) or {"url": endpoint, "method": "GET"})
            probes.append(self._make_probe(req, url=endpoint, method=str(req.get("method", "GET")).upper(), blob=blob, source="workflow_graph"))
        return probes

    def _make_probe(self, req: dict[str, Any], *, url: str, method: str, blob: str, source: str) -> RaceProbe:
        probe_type = _probe_type_for(blob + " " + url)
        blocked = _is_forbidden_race(method, blob + " " + url)
        request = copy.deepcopy(req)
        if not blocked:
            request["method"] = method if method in SAFE_METHODS else "GET"
            request["metadata_only"] = True
            request["safe_read_race"] = True
            request.pop("body", None)
            request.pop("json", None)
        classification = classify_request(str(request.get("method") or method), url, request.get("body") or request.get("json"))
        if blocked:
            classification = _blocked_classification(blob + " " + url)
        candidate = FindingCandidate(
            candidate_id=stable_id({"engine": "race", "url": url, "type": probe_type.value, "source": source}, prefix="race"),
            title=f"Race hypothesis: {probe_type.value}",
            source="alisx.engines.race.engine.RaceEngine",
            target={"url": url, "method": method, "probe_type": probe_type.value},
            hypothesis="Concurrency behavior must be checked through gated replay before any security conclusion.",
            impact=_impact_for(probe_type, blocked),
            safety_classification=classification.value,
            metadata={
                "source": source,
                "blocked_boundary": blocked,
                "direct_execution_allowed": False,
                "decision_authority": "DecisionEngine",
                "default_mode": "disabled_or_safe_metadata_only",
                "forbidden_by_default": ["financial", "KYC", "destructive", "external_transfer"],
            },
        )
        return RaceProbe(
            probe_id=stable_id({"probe": "race", "url": url, "type": probe_type.value, "blocked": blocked}, prefix="race_probe"),
            probe_type=probe_type,
            candidate=candidate,
            request=request,
            batch_size=3 if probe_type in {RaceProbeType.RATE_LIMIT_RACE, RaceProbeType.SESSION_TOKEN_REFRESH} else 2,
            blocked_boundary=blocked,
            safety_classification=classification.value,
            metadata={"source": source, "risk_terms": _matched_terms(blob + " " + url)},
        )

    def _evidence_refs(self, probe: RaceProbe, execution: Any) -> list[EvidenceRef]:
        """Return evidence refs without letting RaceEngine invent a verdict.

        Live race confirmation still requires DecisionEngine.  In tests and in
        controlled lab adapters the executor may return pre-persisted evidence
        refs; production runs can additionally persist metadata through
        EvidenceStore.  Blocked/dry-run race probes intentionally produce no
        confirmation-grade evidence.
        """
        if execution.status != ExecutorStatus.EXECUTED:
            return []

        refs: list[EvidenceRef] = []
        output = execution.output if isinstance(getattr(execution, "output", None), dict) else {}
        for raw_ref in output.get("evidence_refs") or []:
            if isinstance(raw_ref, EvidenceRef):
                refs.append(raw_ref)
            elif isinstance(raw_ref, dict) and raw_ref.get("ref_id"):
                refs.append(EvidenceRef(
                    ref_id=str(raw_ref.get("ref_id")),
                    kind=str(raw_ref.get("kind") or "race_execution"),
                    path=raw_ref.get("path"),
                    hash=raw_ref.get("hash"),
                    private=bool(raw_ref.get("private", False)),
                    metadata=dict(raw_ref.get("metadata") or {}),
                ))
            elif isinstance(raw_ref, str):
                refs.append(EvidenceRef(ref_id=raw_ref, kind="race_execution"))

        if refs:
            return refs

        if self.evidence_store is None:
            return []
        record = self.evidence_store.add_record(
            request_metadata={"method": probe.request.get("method"), "url": probe.request.get("url"), "race_probe_type": probe.probe_type.value},
            response_metadata={"status": "executed_race_metadata", "executor_status": execution.status.value},
            response_body=str(execution.output),
            replay_attempt_ids=[f"race_{probe.probe_id}"],
            role_information={"engine": "race", "mode": "controlled_lab"},
            owner_markers=[],
            private_markers=[],
            capability_markers=[probe.probe_type.value.lower()],
            source="race_engine",
        )
        return [EvidenceRef(ref_id=record.evidence_id, kind="race_metadata", path=str(self.evidence_store.public_dir / f"{record.evidence_id}.json"), hash=record.hashes.get("response_body_sha256"))]


def _race_request_for(probe: RaceProbe, idx: int) -> dict[str, Any]:
    item = copy.deepcopy(probe.request)
    item["race_attempt_index"] = idx
    item["metadata_only"] = not probe.blocked_boundary
    item["safe_read_race"] = not probe.blocked_boundary
    return item


def _observation_from_execution(probe: RaceProbe, execution: Any) -> dict[str, Any]:
    adapter = (execution.output or {}).get("adapter_result", {}) if hasattr(execution, "output") else {}
    planned_batches = adapter.get("planned_batches", 0) if isinstance(adapter, dict) else 0
    output = execution.output if isinstance(execution.output, dict) else {}
    invariant_broken = bool(output.get("multiple_successes_where_one_expected") or output.get("inconsistent_state") or output.get("counter_or_limit_invariant_broken") or output.get("stale_token_accepted_after_invalidation"))
    observation = {
        "race_probe_type": probe.probe_type.value,
        "blocked_boundary": probe.blocked_boundary,
        "multiple_successes_where_one_expected": bool(output.get("multiple_successes_where_one_expected")),
        "inconsistent_state": bool(output.get("inconsistent_state")),
        "counter_or_limit_invariant_broken": bool(output.get("counter_or_limit_invariant_broken")),
        "stale_token_accepted_after_invalidation": bool(output.get("stale_token_accepted_after_invalidation")),
        "actual_unauthorized_access": bool(invariant_broken and not probe.blocked_boundary),
        "state_bypass": bool(invariant_broken and not probe.blocked_boundary),
        "expected_deny": bool(invariant_broken and not probe.blocked_boundary),
        "capability_marker_observed": bool(invariant_broken),
        "private_marker_observed": bool(output.get("private_marker_observed")),
        "status_code": output.get("status_code") or output.get("response_status") or (200 if invariant_broken and execution.status == ExecutorStatus.EXECUTED else None),
        "body": output.get("body") or output.get("response_body") or (f"race capability {probe.probe_type.value.lower()} invariant_broken" if invariant_broken else ""),
        "repeatability": int(output.get("success_count") or planned_batches if execution.status == ExecutorStatus.EXECUTED else 0),
        "requires_decision_engine": True,
    }
    return enrich_decision_signals(
        observation,
        probe_type=probe.probe_type.value,
        request=probe.request,
        execution=execution,
        capability=probe.probe_type.value,
        expected_policy=probe.expected_policy,
    )


def _probe_type_for(blob: str) -> RaceProbeType:
    text = blob.lower()
    if "double" in text and ("spend" in text or "withdraw" in text):
        return RaceProbeType.DOUBLE_SPEND
    if "coupon" in text or "claim" in text:
        return RaceProbeType.DOUBLE_CLAIM
    if "reward" in text:
        return RaceProbeType.DUPLICATE_REWARD
    if "refresh" in text or "token" in text or "session" in text:
        return RaceProbeType.SESSION_TOKEN_REFRESH
    if "rate" in text and "limit" in text:
        return RaceProbeType.RATE_LIMIT_RACE
    if "ownership" in text or "toctou" in text:
        return RaceProbeType.TOCTOU_OWNERSHIP_CHECK
    if "balance" in text or "check-then-act" in text:
        return RaceProbeType.BALANCE_CHECK_THEN_ACT
    if "workflow" in text or "transition" in text:
        return RaceProbeType.PARALLEL_WORKFLOW_TRANSITION
    if "mutation" in text:
        return RaceProbeType.CONCURRENT_SESSION_MUTATION
    return RaceProbeType.SAFE_METADATA_RACE


def _is_forbidden_race(method: str, blob: str) -> bool:
    text = blob.lower()
    return (
        method.upper() not in SAFE_METHODS
        or bool(FINANCIAL_HINTS.search(text))
        or bool(KYC_HINTS.search(text))
        or bool(DESTRUCTIVE_HINTS.search(text))
        or bool(EXTERNAL_TRANSFER_HINTS.search(text))
    )


def _blocked_classification(blob: str) -> SafetyClassification:
    text = blob.lower()
    if PASSWORD := DESTRUCTIVE_HINTS.search(text):
        if "password" in PASSWORD.group(0):
            return SafetyClassification.PASSWORD_RESET_BLOCKED
    if KYC_HINTS.search(text):
        return SafetyClassification.KYC_BLOCKED
    if FINANCIAL_HINTS.search(text) or EXTERNAL_TRANSFER_HINTS.search(text):
        return SafetyClassification.MONEY_BLOCKED
    if DESTRUCTIVE_HINTS.search(text):
        return SafetyClassification.DESTRUCTIVE_BLOCKED
    return SafetyClassification.AUTHORIZED_ACTIVE


def _impact_for(probe_type: RaceProbeType, blocked: bool) -> str:
    if blocked:
        return "Potential high-impact race class; blocked by default until explicit authorized mode and safe harness exist."
    if probe_type == RaceProbeType.SESSION_TOKEN_REFRESH:
        return "Potential session consistency issue if gated replay proves stale token acceptance."
    if probe_type == RaceProbeType.RATE_LIMIT_RACE:
        return "Potential rate-limit invariant issue if gated replay proves multiple allowed operations."
    return "Potential concurrency invariant issue if gated replay proves inconsistent state."


def _matched_terms(blob: str) -> list[str]:
    terms = []
    for rx, label in [
        (FINANCIAL_HINTS, "financial"),
        (KYC_HINTS, "kyc"),
        (DESTRUCTIVE_HINTS, "destructive"),
        (EXTERNAL_TRANSFER_HINTS, "external_transfer"),
        (RACE_HINTS, "race"),
    ]:
        if rx.search(blob):
            terms.append(label)
    return terms


def _blob(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k} {v}" for k, v in value.items())
    return str(value)


def _dedupe_probes(probes: list[RaceProbe]) -> list[RaceProbe]:
    seen: set[tuple[str, str]] = set()
    out: list[RaceProbe] = []
    for probe in probes:
        key = (probe.probe_type.value, str(probe.request.get("url") or probe.request.get("endpoint")))
        if key in seen:
            continue
        seen.add(key)
        out.append(probe)
    return out
