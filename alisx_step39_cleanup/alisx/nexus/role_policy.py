from __future__ import annotations

"""Authoritative role policy for ALISX pipeline boundaries.

Role policy hardens module semantics: only the canonical alisx.decisions.DecisionEngine may
emit final security decisions. Legacy/specialist modules can still contribute
signals, hypotheses, plans, replay evidence or report summaries, but their output
must never be consumed as a decision source.
"""

from dataclasses import dataclass
from typing import Iterable

FINAL_DECISION_OWNER = "alisx.decisions.decision_engine.DecisionEngine"

HYPOTHESIS_ONLY_MODULES: frozenset[str] = frozenset({
    "novice_triage",
    "wide_hunter",
    "precision_hunter",
    "logic_fusion",
    "final_chain_synthesizer",
    "offensive_curiosity_scorer",
})

FORBIDDEN_DECISION_SOURCES: frozenset[str] = HYPOTHESIS_ONLY_MODULES

REPORT_ONLY_MODULES: frozenset[str] = frozenset({
    "reporter",
    "super_operator",
    "production_readiness",
    "proof_summarizer",
})

EVIDENCE_ADAPTER_MODULES: frozenset[str] = frozenset({
    "true_confirmed_verifier",
    "proof_convergence_engine",
    "ownership_proof_engine",
})

CENTRAL_MODEL_MODULES: frozenset[str] = frozenset({
    "entity_warehouse",
    "object_tracker",
    "state_graph_engine",
    "workflow_state_machine",
})

VERIFICATION_INPUT_MODULES: frozenset[str] = frozenset({
    "capability_graph",
    "account_state_matrix",
    "identity_lab",
})

MANDATORY_REPLAY_LAYER_MODULES: frozenset[str] = frozenset({
    "live_replay_core",
    "deterministic_replay_core",
    "route_memory_replay",
    "replay_harness",
})

GRAPHQL_REQUEST_RECONSTRUCTION_MODULES: frozenset[str] = frozenset({
    "graphql_operation_inventory",
    "graphql_smart",
    "graphql_engine",
})

UNIFIED_EXECUTOR_COMPONENTS: tuple[str, ...] = (
    "active_hands",
    "brain_to_hands_router",
    "advanced_active_executors",
    "task_runner",
)


@dataclass(frozen=True)
class RoleViolation:
    source: str
    reason: str


def normalize_source(source: str | None) -> str:
    return (source or "").strip().lower().replace("-", "_")


def is_forbidden_decision_source(source: str | None) -> bool:
    return normalize_source(source) in FORBIDDEN_DECISION_SOURCES


def forbidden_sources_in(sources: Iterable[str] | None) -> list[str]:
    return sorted({normalize_source(s) for s in sources or [] if is_forbidden_decision_source(s)})


def assert_not_decision_source(source: str | None) -> None:
    src = normalize_source(source)
    if src in FORBIDDEN_DECISION_SOURCES:
        raise ValueError(f"{src} is hypothesis-only and cannot be used as a final decision source")


def describe_policy() -> dict[str, object]:
    return {
        "final_decision_owner": FINAL_DECISION_OWNER,
        "hypothesis_only_modules": sorted(HYPOTHESIS_ONLY_MODULES),
        "forbidden_decision_sources": sorted(FORBIDDEN_DECISION_SOURCES),
        "report_only_modules": sorted(REPORT_ONLY_MODULES),
        "evidence_adapter_modules": sorted(EVIDENCE_ADAPTER_MODULES),
        "central_model_modules": sorted(CENTRAL_MODEL_MODULES),
        "verification_input_modules": sorted(VERIFICATION_INPUT_MODULES),
        "mandatory_replay_layer_modules": sorted(MANDATORY_REPLAY_LAYER_MODULES),
        "graphql_request_reconstruction_modules": sorted(GRAPHQL_REQUEST_RECONSTRUCTION_MODULES),
        "unified_executor_components": list(UNIFIED_EXECUTOR_COMPONENTS),
    }
