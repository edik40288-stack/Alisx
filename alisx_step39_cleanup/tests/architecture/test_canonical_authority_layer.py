from __future__ import annotations

import importlib

from alisx.authority import CANONICAL_AUTHORITIES, COMPAT_ONLY_MODULES, canonical_owner, is_compat_only


def test_canonical_authority_map_names_current_owners():
    assert canonical_owner("final_decision") == "alisx.decisions.decision_engine.DecisionEngine"
    assert canonical_owner("execution") == "alisx.executor.unified_executor.UnifiedExecutor"
    assert canonical_owner("safety_gate") == "alisx.executor.safety_gate.SafetyGate"
    assert canonical_owner("pipeline") == "alisx.pipeline.unified_pipeline.UnifiedPipeline"


def test_compat_paths_are_explicitly_marked():
    assert "alisx.core.safety_gate" in COMPAT_ONLY_MODULES
    assert "alisx.nexus.unified_executor" in COMPAT_ONLY_MODULES
    assert "alisx.nexus.proof_v3.decision_engine" in COMPAT_ONLY_MODULES
    assert is_compat_only("alisx.nexus.unified_executor")


def test_core_safety_gate_is_alias_to_executor_canonical():
    canonical = importlib.import_module("alisx.executor.safety_gate")
    legacy = importlib.import_module("alisx.core.safety_gate")
    assert legacy.SafetyGate is canonical.SafetyGate
    assert legacy.SafetyDecision is canonical.SafetyDecision


def test_nexus_unified_executor_is_not_canonical_owner():
    assert CANONICAL_AUTHORITIES["execution"] != "alisx.nexus.unified_executor.run_unified_executor"
    legacy = importlib.import_module("alisx.nexus.unified_executor")
    canonical = importlib.import_module("alisx.executor.unified_executor")
    assert hasattr(legacy, "evaluate_unified_execution_request")
    assert hasattr(canonical, "UnifiedExecutor")


def test_nexus_proof_decision_is_not_canonical_owner():
    assert CANONICAL_AUTHORITIES["final_decision"] != "alisx.nexus.proof_v3.decision_engine.decide_contract"
