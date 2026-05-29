from __future__ import annotations

"""Canonical authority map for ALISX.

This module is intentionally small and declarative.  It prevents future work from
reintroducing parallel mini-verifier/executor/reporting paths by making the
canonical owners explicit.
"""

CANONICAL_AUTHORITIES: dict[str, str] = {
    "final_decision": "alisx.decisions.decision_engine.DecisionEngine",
    "execution": "alisx.executor.unified_executor.UnifiedExecutor",
    "request_execution": "alisx.executor.request_executor.RequestExecutor",
    "safety_gate": "alisx.executor.safety_gate.SafetyGate",
    "pipeline": "alisx.pipeline.unified_pipeline.UnifiedPipeline",
    "reporting": "alisx.reporting.report_builder.ReportBuilder",
    "route_pairing": "alisx.nexus.route_inference.route_key",
    "object_materialization": "alisx.nexus.replay.object_materializer.materialize_attack_recipes",
    "goal_chain": "alisx.nexus.goal_directed_chain.build_goal_directed_chain_plans",
    "proof_bridge": "alisx.proof.proof_bridge.ProofBridge",
    "refutation": "alisx.decisions.refutation_engine.RefutationEngine",
    "evidence_public_private": "alisx.evidence.evidence_store.EvidenceStore",
    "capability_model": "alisx.graph.capability_graph.build_capability_graph",
}

COMPAT_ONLY_MODULES: frozenset[str] = frozenset({
    "alisx.core.safety_gate",
    "alisx.nexus.unified_executor",
    "alisx.nexus.proof_v3.decision_engine",
    "alisx.nexus.proof_v3.engine",
    "alisx.nexus.proof_v3.evidence_store",
    "alisx.refutation.refutation_engine",
    "alisx.evidence.store",
    "alisx.evidence.redaction",
    "alisx.nexus.executor.request_executor",
    "alisx.nexus.true_confirmed_verifier",
    "alisx.nexus.verifier",
    "alisx.nexus.final_verifier",
    "alisx.nexus.ownership_proof_engine",
    "alisx.nexus.proof_convergence_engine",
})

LEGACY_PREFIXES: tuple[str, ...] = (
    "alisx.nexus.",
)


def canonical_owner(area: str) -> str:
    return CANONICAL_AUTHORITIES[area]


def is_compat_only(module_name: str) -> bool:
    return module_name in COMPAT_ONLY_MODULES


PROHIBITED_DECISION_AUTHORITIES: frozenset[str] = frozenset({
    "alisx.nexus.proof_v3.decision_engine",
    "alisx.nexus.proof_v3.engine",
    "alisx.nexus.proof_v3.evidence_store",
    "alisx.refutation.refutation_engine",
    "alisx.evidence.store",
    "alisx.evidence.redaction",
    "alisx.nexus.executor.request_executor",
    "alisx.nexus.true_confirmed_verifier",
    "alisx.nexus.verifier",
    "alisx.nexus.final_verifier",
    "alisx.nexus.ownership_proof_engine",
    "alisx.nexus.proof_convergence_engine",
    "alisx.nexus.proof_completion_engine",
    "alisx.nexus.proof_promotion_engine",
})


def can_issue_final_decision(module_name: str) -> bool:
    return module_name == "alisx.decisions.decision_engine"


def is_legacy_proof_adapter(module_name: str) -> bool:
    return module_name in PROHIBITED_DECISION_AUTHORITIES or module_name.startswith("alisx.nexus.proof")
