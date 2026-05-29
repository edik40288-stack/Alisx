from __future__ import annotations

"""Verification Orchestrator for ALISX.

This module is the single scheduler/brain for verifier engines.  Engines still
plan and execute probes through UnifiedExecutor, but this layer owns engine
registry, priority ordering, budgets, deduplication, decision aggregation and
cross-engine metrics.  It deliberately does not replace DecisionEngine: final
CONFIRMED/REFUTED decisions are still produced only by DecisionEngine.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from alisx.core.verification_stage import is_reportable_confirmed, classify_decision, VerificationStage
from alisx.core.decision_contract import FinalStatus, FindingCandidate, VerificationAttempt, VerificationDecision
from alisx.executor.safety_gate import SafetyGate
from alisx.decisions.decision_engine import DecisionEngine
from alisx.executor.unified_executor import UnifiedExecutor
from alisx.executor.replay_kpi import replay_kpis_from_attempts


EngineFactory = Callable[[UnifiedExecutor, DecisionEngine, Any], Any]
EngineRunner = Callable[[Any, dict[str, Any]], Any]


@dataclass(frozen=True)
class EngineSpec:
    name: str
    factory: EngineFactory
    runner: EngineRunner
    priority: int = 50
    safe_by_default: bool = True
    max_requests: int | None = None
    max_candidates_per_class: int | None = None


@dataclass(frozen=True)
class VerificationBudget:
    max_requests_per_engine: int = 100
    max_runtime_seconds: float = 60.0
    max_concurrency: int = 1
    max_candidates_per_class: int = 50

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_requests_per_engine": self.max_requests_per_engine,
            "max_runtime_seconds": self.max_runtime_seconds,
            "max_concurrency": self.max_concurrency,
            "max_candidates_per_class": self.max_candidates_per_class,
        }


@dataclass
class OrchestrationResult:
    engine_results: dict[str, Any] = field(default_factory=dict)
    probes: list[Any] = field(default_factory=list)
    attempts: list[VerificationAttempt] = field(default_factory=list)
    decisions: list[VerificationDecision] = field(default_factory=list)
    aggregated_decisions: list[VerificationDecision] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_results": {k: _safe_to_dict(v) for k, v in self.engine_results.items()},
            "probes": [_safe_to_dict(p) for p in self.probes],
            "attempts": [a.to_dict() for a in self.attempts],
            "decisions": [d.to_dict() for d in self.decisions],
            "aggregated_decisions": [d.to_dict() for d in self.aggregated_decisions],
            "metrics": dict(self.metrics),
            "errors": list(self.errors),
        }


class VerificationOrchestrator:
    """Single verification scheduler for ALISX engines.

    Priority rules: safe, low-noise, owner-linked and executable engines/candidates
    are scheduled first.  Budget rules are applied before an engine sees runtime
    artifacts, so no engine can consume unbounded requests.
    """

    def __init__(
        self,
        *,
        engine_specs: Iterable[EngineSpec] | None = None,
        budget: VerificationBudget | None = None,
        executor: UnifiedExecutor | None = None,
        decision_engine: DecisionEngine | None = None,
        evidence_store: Any = None,
        safety_gate: SafetyGate | None = None,
    ) -> None:
        self.budget = budget or VerificationBudget()
        self.safety_gate = safety_gate or SafetyGate()
        self.executor = executor or UnifiedExecutor(self.safety_gate)
        self.decision_engine = decision_engine or DecisionEngine()
        self.evidence_store = evidence_store
        self._registry: dict[str, EngineSpec] = {}
        for spec in engine_specs or default_engine_specs():
            self.register(spec)

    def register(self, spec: EngineSpec) -> None:
        if spec.name in self._registry:
            raise ValueError(f"Duplicate engine registered: {spec.name}")
        self._registry[spec.name] = spec

    @property
    def registry(self) -> dict[str, EngineSpec]:
        return dict(self._registry)

    def run(self, context: Mapping[str, Any] | None = None) -> OrchestrationResult:
        started = time.monotonic()
        ctx = dict(context or {})
        result = OrchestrationResult()
        result.metrics.update({
            "engine_registry_count": len(self._registry),
            "budget": self.budget.to_dict(),
            "max_concurrency": self.budget.max_concurrency,
            "external_mini_verifier_required": False,
            "decision_authority": "alisx.decisions.decision_engine.DecisionEngine",
        })

        for spec in self._ordered_specs():
            if time.monotonic() - started > self.budget.max_runtime_seconds:
                result.errors.append("max_runtime_exceeded")
                break
            try:
                engine = spec.factory(self.executor, self.decision_engine, self.evidence_store)
                engine_context = self._budgeted_context(ctx, spec)
                engine_result = spec.runner(engine, engine_context)
                result.engine_results[spec.name] = engine_result
                result.probes.extend(list(getattr(engine_result, "probes", []) or []))
                result.attempts.extend(list(getattr(engine_result, "attempts", []) or []))
                result.decisions.extend(list(getattr(engine_result, "decisions", []) or []))
                result.metrics[f"{spec.name}_probe_count"] = len(getattr(engine_result, "probes", []) or [])
                result.metrics[f"{spec.name}_attempt_count"] = len(getattr(engine_result, "attempts", []) or [])
                result.metrics[f"{spec.name}_decision_count"] = len(getattr(engine_result, "decisions", []) or [])
            except Exception as exc:  # do not let one engine collapse the run
                result.errors.append(f"{spec.name}: {type(exc).__name__}: {exc}")

        result.attempts = self._dedupe_attempts(result.attempts)
        result.decisions = self._dedupe_decisions(result.decisions)
        result.aggregated_decisions = self.aggregate_decisions(result.decisions)
        result.metrics.update(self._metrics(result))
        result.metrics["runtime_seconds"] = round(time.monotonic() - started, 6)
        return result

    def aggregate_decisions(self, decisions: Iterable[VerificationDecision]) -> list[VerificationDecision]:
        grouped: dict[str, list[VerificationDecision]] = {}
        for decision in decisions:
            grouped.setdefault(decision.candidate_id, []).append(decision)

        aggregated: list[VerificationDecision] = []
        for candidate_id, group in grouped.items():
            statuses = {d.status for d in group}
            if (FinalStatus.CONFIRMED in statuses or FinalStatus.CONFIRMED_HIGH_CONFIDENCE in statuses) and FinalStatus.REFUTED in statuses:
                chosen = max(group, key=_decision_rank)
                chosen.metadata = dict(chosen.metadata)  # type: ignore[attr-defined]
                chosen.metadata.update({
                    "aggregation_status": "REVIEW_REQUIRED",
                    "aggregation_reason": "conflicting_confirmed_and_refuted_results",
                    "candidate_id": candidate_id,
                })
                aggregated.append(chosen)
                continue
            if FinalStatus.CONFIRMED in statuses or FinalStatus.CONFIRMED_HIGH_CONFIDENCE in statuses:
                aggregated.append(max((d for d in group if d.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}), key=_decision_rank))
                continue
            refuted_with_evidence = [d for d in group if d.status == FinalStatus.REFUTED and d.evidence_refs]
            if refuted_with_evidence:
                chosen = max(refuted_with_evidence, key=_decision_rank)
                chosen.metadata = dict(chosen.metadata)  # type: ignore[attr-defined]
                chosen.metadata.setdefault("aggregation_status", "CLOSED_REFUTED")
                aggregated.append(chosen)
                continue
            aggregated.append(max(group, key=_decision_rank))
        return sorted(aggregated, key=lambda d: (d.status.value, d.candidate_id))

    def _ordered_specs(self) -> list[EngineSpec]:
        return sorted(self._registry.values(), key=lambda spec: (spec.safe_by_default, spec.priority), reverse=True)

    def _budgeted_context(self, context: dict[str, Any], spec: EngineSpec) -> dict[str, Any]:
        limited = dict(context)
        max_requests = spec.max_requests or self.budget.max_requests_per_engine
        timeout_s = _float_env("ALISX_UNIFIED_REPLAY_TIMEOUT_SEC", 3.0)
        if isinstance(limited.get("requests"), list):
            limited["requests"] = [_with_default_timeout(req, timeout_s) for req in list(limited["requests"][:max_requests])]
        if isinstance(limited.get("surface_map"), list):
            limited["surface_map"] = list(limited["surface_map"][: self.budget.max_candidates_per_class])
        if isinstance(limited.get("graphql_operations"), list):
            limited["graphql_operations"] = list(limited["graphql_operations"][: self.budget.max_candidates_per_class])
        limited["orchestrator_budget"] = self.budget.to_dict()
        limited["orchestrator_request_timeout_s"] = timeout_s
        limited["engine_name"] = spec.name
        return limited

    def _dedupe_attempts(self, attempts: Iterable[VerificationAttempt]) -> list[VerificationAttempt]:
        seen: set[tuple[str, str]] = set()
        deduped: list[VerificationAttempt] = []
        for attempt in attempts:
            key = (attempt.engine, attempt.attempt_id)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(attempt)
        return deduped

    def _dedupe_decisions(self, decisions: Iterable[VerificationDecision]) -> list[VerificationDecision]:
        seen: set[tuple[str, str, str]] = set()
        deduped: list[VerificationDecision] = []
        for decision in decisions:
            key = (decision.candidate_id, decision.status.value, decision.reason)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(decision)
        return deduped

    def _metrics(self, result: OrchestrationResult) -> dict[str, Any]:
        decisions = result.aggregated_decisions or result.decisions
        attempts = result.attempts
        status_counts: dict[str, int] = {status.value: 0 for status in FinalStatus}
        for decision in decisions:
            status_counts[decision.status.value] = status_counts.get(decision.status.value, 0) + 1
        kpi = replay_kpis_from_attempts(attempts, decisions)
        false_confirm_guard = sum(1 for d in decisions if d.status not in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE} and any(a.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE} for a in d.attempts))
        # Split impact from report-ready proof.  CONFIRMED_HIGH_CONFIDENCE and
        # offensive_verdict=CONFIRMED mean the system reached a real impact
        # signal, even if the public proof package still needs readback/baseline
        # material.  Counting only is_reportable_confirmed() produced misleading
        # 0-confirmed runs on polygon impacts.
        confirmed_impact = sum(
            1
            for d in decisions
            if str(getattr(d, "offensive_verdict", "") or "").upper() == "CONFIRMED"
            or getattr(getattr(d, "status", None), "value", getattr(d, "status", "")) in {FinalStatus.CONFIRMED.value, FinalStatus.CONFIRMED_HIGH_CONFIDENCE.value}
        )
        confirmed_proof = sum(1 for d in decisions if is_reportable_confirmed(d))
        stage_counts = {stage.value: 0 for stage in VerificationStage}
        for d in decisions:
            stage_counts[classify_decision(d).value] += 1
        return {
            "confirmed_count": confirmed_impact,
            "confirmed_impact": confirmed_impact,
            "confirmed_impact_count": confirmed_impact,
            "confirmed_proof": confirmed_proof,
            "confirmed_proof_count": confirmed_proof,
            "verification_stage_counts": stage_counts,
            "ready_to_execute_count": stage_counts.get(VerificationStage.READY_TO_EXECUTE.value, 0),
            "executed_stage_count": stage_counts.get(VerificationStage.EXECUTED.value, 0),
            "readback_verified_count": stage_counts.get(VerificationStage.READBACK_VERIFIED.value, 0),
            "refuted_count": status_counts.get(FinalStatus.REFUTED.value, 0),
            "inconclusive_count": status_counts.get(FinalStatus.INCONCLUSIVE.value, 0),
            "blocked_count": status_counts.get(FinalStatus.BLOCKED_BY_SCOPE.value, 0) + status_counts.get(FinalStatus.BLOCKED_BY_SAFETY.value, 0),
            "error_count": status_counts.get(FinalStatus.ERROR.value, 0),
            "requests_executed": sum(1 for a in attempts if a.executed_check),
            "replay_stability": kpi.replay_stability,
            "execution_success": kpi.execution_success,
            "refuted_accuracy": kpi.refuted_accuracy,
            "replay_production_ready": kpi.production_ready,
            "replay_failure_taxonomy": kpi.failure_taxonomy,
            "replay_kpi_warnings": kpi.warnings,
            "false_confirm_guard_triggered": false_confirm_guard,
            "attempt_count": len(attempts),
            "decision_count": len(result.decisions),
            "aggregated_decision_count": len(result.aggregated_decisions),
            "engine_error_count": len(result.errors),
        }


def default_engine_specs() -> list[EngineSpec]:
    from alisx.engines.authorization.engine import AuthorizationEngine
    from alisx.engines.cve_kev.engine import CVEKEVEngine
    from alisx.engines.frontend_client_trust.engine import FrontendClientTrustEngine
    from alisx.engines.graphql_api.engine import GraphQLAPIEngine
    from alisx.engines.llm_security.engine import LLMSecurityEngine
    from alisx.engines.misconfig.engine import MisconfigurationEngine
    from alisx.engines.race.engine import RaceEngine
    from alisx.engines.session_auth.engine import SessionAuthEngine
    from alisx.engines.workflow.engine import WorkflowEngine

    return [
        EngineSpec("authorization", lambda ex, de, es: AuthorizationEngine(executor=ex, decision_engine=de, evidence_store=es), _run_authorization, priority=100),
        EngineSpec("graphql_api", lambda ex, de, es: GraphQLAPIEngine(executor=ex, decision_engine=de, evidence_store=es), _run_graphql_api, priority=95),
        EngineSpec("session_auth", lambda ex, de, es: SessionAuthEngine(executor=ex, decision_engine=de, evidence_store=es), _run_session_auth, priority=90),
        EngineSpec("workflow", lambda ex, de, es: WorkflowEngine(executor=ex, decision_engine=de, evidence_store=es), _run_workflow, priority=85),
        EngineSpec("frontend_client_trust", lambda ex, de, es: FrontendClientTrustEngine(executor=ex, decision_engine=de, evidence_store=es), _run_frontend_client_trust, priority=80),
        EngineSpec("misconfig", lambda ex, de, es: MisconfigurationEngine(executor=ex, decision_engine=de, evidence_store=es), _run_misconfig, priority=75),
        EngineSpec("cve_kev", lambda ex, de, es: CVEKEVEngine(executor=ex, decision_engine=de, evidence_store=es), _run_cve_kev, priority=70),
        EngineSpec("llm_security", lambda ex, de, es: LLMSecurityEngine(executor=ex, decision_engine=de, evidence_store=es), _run_llm_security, priority=65),
        EngineSpec("race", lambda ex, de, es: RaceEngine(executor=ex, decision_engine=de, evidence_store=es), _run_race, priority=30),
    ]


def _run_authorization(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), entity_warehouse=ctx.get("entity_warehouse", []), state_capability_graph=ctx.get("state_capability_graph", {}), surface_map=ctx.get("surface_map", []))


def _run_graphql_api(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), graphql_operations=ctx.get("graphql_operations", []), entity_warehouse=ctx.get("entity_warehouse", []), surface_map=ctx.get("surface_map", []))


def _run_workflow(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), state_capability_graph=ctx.get("state_capability_graph", {}))


def _run_race(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), state_capability_graph=ctx.get("state_capability_graph", {}))


def _run_session_auth(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), state_capability_graph=ctx.get("state_capability_graph", {}), identity_profiles=ctx.get("identity_profiles", []))


def _run_misconfig(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []))


def _run_cve_kev(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), components=ctx.get("components", []), legacy_artifacts=ctx.get("legacy_artifacts", []))


def _run_llm_security(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), state_capability_graph=ctx.get("state_capability_graph", {}))


def _run_frontend_client_trust(engine: Any, ctx: dict[str, Any]) -> Any:
    return engine.run(requests=ctx.get("requests", []), surface_map=ctx.get("surface_map", []), semantic_diffs=ctx.get("semantic_diffs", []))


def _float_env(name: str, default: float) -> float:
    try:
        import os
        return float(os.getenv(name, str(default)))
    except Exception:
        return default


def _with_default_timeout(req: Any, timeout_s: float) -> Any:
    if not isinstance(req, dict):
        return req
    out = dict(req)
    out.setdefault("timeout_s", timeout_s)
    return out


def _decision_rank(decision: VerificationDecision) -> int:
    base = {
        FinalStatus.CONFIRMED: 60,
        FinalStatus.CONFIRMED_HIGH_CONFIDENCE: 65,
        FinalStatus.REFUTED: 50 if decision.evidence_refs else 30,
        FinalStatus.BLOCKED_BY_SCOPE: 40,
        FinalStatus.BLOCKED_BY_SAFETY: 40,
        FinalStatus.ERROR: 20,
        FinalStatus.INCONCLUSIVE: 10,
    }.get(decision.status, 0)
    if decision.evidence_refs:
        base += 5
    if decision.executed_check:
        base += 3
    return base


def _safe_to_dict(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, list):
        return [_safe_to_dict(v) for v in value]
    if isinstance(value, dict):
        return {k: _safe_to_dict(v) for k, v in value.items()}
    return value
