from __future__ import annotations

from .proof_contract import ProofContract, missing_components, structural_component_presence


def final_gate(contract: ProofContract) -> ProofContract:
    """Final false-positive killer.

    candidate != vulnerability
    proof_ready != confirmed
    boundary_ready != confirmed
    reasoning != exploit
    """
    missing = missing_components(contract)
    structural = structural_component_presence(contract)
    contract.missing_components = missing
    checks = list(contract.false_positive_checks)

    if all(structural.values()):
        contract.proof_stage = "proof_ready"
        checks.append("structural_proof_ready_not_confirmed")
    elif any(structural.values()):
        contract.proof_stage = "candidate"
        checks.append("candidate_partial_structural_evidence")
    else:
        contract.proof_stage = "hypothesis"
        checks.append("hypothesis_only_no_structural_proof")

    if missing:
        contract.verdict = _blocked_or_inconclusive(contract)
        checks.append("reject_fake_confirmed_missing:" + ",".join(missing))
        contract.confidence = min(contract.confidence, 0.49)
    else:
        contract.verdict = "CONFIRMED"
        contract.proof_stage = "confirmed_vulnerability"
        checks.append("final_decision_engine_confirmed_all_requirements")
        contract.confidence = max(contract.confidence, 0.90)

    contract.false_positive_checks = list(dict.fromkeys(checks))
    return contract


def _blocked_or_inconclusive(contract: ProofContract) -> str:
    safety = str(contract.safety_classification or "").upper()
    decision = str(contract.decision_engine_verdict or "").upper()
    if safety in {"BLOCKED_BY_SAFETY", "UNSAFE", "SAFETY_BLOCKED"} or decision == "BLOCKED_BY_SAFETY":
        return "BLOCKED_BY_SAFETY"
    if decision == "BLOCKED_BY_SCOPE":
        return "BLOCKED_BY_SCOPE"
    if decision == "REFUTED":
        return "REFUTED"
    if decision == "ERROR":
        return "ERROR"
    return "INCONCLUSIVE"
