from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


# Legacy structural artifacts are still useful, but they are no longer enough
# to promote a finding to CONFIRMED. They only make a candidate proof-ready.
STRUCTURAL_PROOF_COMPONENTS = (
    "baseline",
    "mutation",
    "observed_difference",
    "state_impact",
    "replay_proof",
)

# Final AppSec truth gate. A finding is CONFIRMED only when these conditions
# prove a real boundary breach, not merely a coherent hypothesis/diff/replay hint.
REQUIRED_PROOF_COMPONENTS = (
    "live_replay_attacker_victim",
    "security_boundary_breach",
    "repeatability_ge_2",
    "safety_classification",
    "evidence_refs",
    "impact",
    "decision_engine_verdict",
)

FINAL_DECISIONS = (
    "CONFIRMED",
    "REFUTED",
    "INCONCLUSIVE",
    "BLOCKED_BY_SCOPE",
    "BLOCKED_BY_SAFETY",
    "ERROR",
)


@dataclass
class ProofContract:
    """Canonical ALISX v3 proof contract.

    Older proof/verifier modules may feed this object, but they must not bypass
    it for final confirmed output. Candidate/proof-ready is not vulnerability.
    """

    contract_id: str
    vulnerable_object: str = "unknown"
    attacker_identity: str = "unknown"
    victim_identity: str = "unknown"
    required_state: list[str] = field(default_factory=list)
    exact_action: str = "unknown"
    expected_forbidden_behavior: str = "unknown"
    observed_behavior: str = "unknown"
    impact: str = "unknown"
    replay_steps: list[dict[str, Any]] = field(default_factory=list)
    baseline: dict[str, Any] = field(default_factory=dict)
    mutation: dict[str, Any] = field(default_factory=dict)
    observed_difference: dict[str, Any] = field(default_factory=dict)
    state_impact: dict[str, Any] = field(default_factory=dict)
    replay_proof: dict[str, Any] = field(default_factory=dict)

    # Final-confirmation requirements.
    live_replay_attacker_victim: dict[str, Any] = field(default_factory=dict)
    security_boundary_breach: dict[str, Any] = field(default_factory=dict)
    repeatability: int = 0
    safety_classification: str = "unknown"
    evidence_refs: list[str] = field(default_factory=list)
    decision_engine_verdict: str = "INCONCLUSIVE"
    external_decision_hint: str = ""
    decision_trace: list[dict[str, Any]] = field(default_factory=list)
    pipeline_stage: str = "evidence"
    canonical_proof_flow: dict[str, Any] = field(default_factory=dict)
    stage_kill_reasons: list[str] = field(default_factory=list)

    sources: list[str] = field(default_factory=list)
    confidence: float = 0.0
    severity_hint: str = "info"
    verdict: str = "INCONCLUSIVE"
    proof_stage: str = "candidate"
    missing_components: list[str] = field(default_factory=list)
    false_positive_checks: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def stable_contract_id(seed: dict[str, Any]) -> str:
    raw = json.dumps(seed, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def structural_component_presence(contract: ProofContract) -> dict[str, bool]:
    return {
        "baseline": bool(contract.baseline),
        "mutation": bool(contract.mutation),
        "observed_difference": bool(contract.observed_difference),
        "state_impact": bool(contract.state_impact),
        "replay_proof": bool(contract.replay_proof and contract.replay_steps),
    }


def component_presence(contract: ProofContract) -> dict[str, bool]:
    breach_type = str(contract.security_boundary_breach.get("type") or contract.security_boundary_breach.get("breach_type") or "").lower()
    breach_marker = bool(contract.security_boundary_breach.get("owner_marker_breach") or contract.security_boundary_breach.get("capability_marker_breach") or contract.security_boundary_breach.get("state_transition_bypass"))
    has_boundary_breach = breach_type in {"forced_foreign_object", "forbidden_transition", "owner_marker_breach", "capability_marker_breach", "state_transition_bypass"} or breach_marker
    has_live_pair = bool(contract.live_replay_attacker_victim.get("attacker") and contract.live_replay_attacker_victim.get("victim"))
    has_safety = str(contract.safety_classification or "").upper() not in {"", "UNKNOWN", "UNCLASSIFIED"}
    has_decision = str(contract.decision_engine_verdict or "").upper() == "CONFIRMED"
    has_impact = bool(str(contract.impact or "").strip()) and str(contract.impact).lower() != "unknown"
    return {
        "live_replay_attacker_victim": has_live_pair,
        "security_boundary_breach": has_boundary_breach,
        "repeatability_ge_2": int(contract.repeatability or 0) >= 2,
        "safety_classification": has_safety,
        "evidence_refs": bool(contract.evidence_refs),
        "impact": has_impact,
        "decision_engine_verdict": has_decision,
    }


def missing_components(contract: ProofContract) -> list[str]:
    presence = component_presence(contract)
    return [name for name in REQUIRED_PROOF_COMPONENTS if not presence.get(name)]
