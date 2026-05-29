from __future__ import annotations
from typing import Any
from .proof_contracts import ProofContract, build_proof_contract
from .ownership_verifier import OwnershipVerifier
from .impact_classifier import ImpactClassifier
from .impact_ledger import build_impact_ledger

DENY = {401, 403, 404}
PUBLIC_MARKERS = {"public", "anonymous_control", "same_response", "public/no impact"}

def _rep(value: Any) -> float:
    if isinstance(value, (int, float)): return float(value)
    s = str(value).lower()
    if s in {"stable", "repeatable", "replay_stable"}: return 1.0
    try: return float(s)
    except Exception: return 0.0

class ProofCoreV3:
    """Strict proof core: CONFIRMED only with full contract, ownership, impact and repeatability."""
    def evaluate(self, contract_or_data: ProofContract | dict[str, Any]) -> dict[str, Any]:
        c = contract_or_data if isinstance(contract_or_data, ProofContract) else build_proof_contract(contract_or_data)
        complete = c.completeness()
        meta = c.metadata if isinstance(c.metadata, dict) else {}
        ledger_source = meta.get("ledger_source") if isinstance(meta.get("ledger_source"), dict) else {}
        ledger_payload = {**ledger_source, **c.to_dict()}
        ledger = build_impact_ledger(ledger_payload)
        ownership = OwnershipVerifier().verify(c)
        if ledger.signals.get("object_belongs_to_victim") and ledger.signals.get("attacker_ne_owner"):
            ownership = {**ownership, "ownership_confidence": max(float(ownership.get("ownership_confidence", 0) or 0), 0.95), "reason": "impact_ledger_owner_binding"}
        impact = ImpactClassifier().classify({**c.to_dict(), "impact_ledger": ledger.to_dict()})
        if ledger.signals.get("state_changed") or ledger.signals.get("private_marker_observed"):
            impact = {**impact, "impact_marker": True, "confidence": max(float(impact.get("confidence", 0) or 0), 0.9), "impact_ledger_id": ledger.ledger_id}
        status = c.status_code or 0
        actual = str(c.actual_result or "").lower()
        response_marker = str(c.response_marker or "").lower()

        # Runtime receipts are already executed project facts.  They may arrive
        # as polygon flags, execution journal rows, proof thread receipts or
        # DecisionEngine observations.  Evaluate them through this same proof
        # core, but do not force them to mimic the older one-shape contract.
        if meta.get("runtime_receipt_confirmed"):
            missing = []
            if not c.evidence_refs:
                missing.append("evidence_refs_missing")
            if _rep(c.repeatability) < 0.9:
                missing.append("replay_not_stable")
            if not (meta.get("live_executed") or meta.get("executed_check")):
                missing.append("live_execution_missing")
            if not (ledger.signals.get("readback_verified") or ledger.signals.get("state_changed") or ledger.signals.get("private_marker_observed") or meta.get("readback_verified")):
                missing.append("readback_missing")
            if missing:
                return self._verdict("INCONCLUSIVE", missing[0], c, complete, ownership, impact, missing)
            return self._verdict("CONFIRMED", "runtime_receipt_confirmed_boundary_effect", c, complete, ownership, impact)

        if status in DENY or actual in {"denied", "blocked", "forbidden"}:
            return self._verdict("REFUTED", "expected_deny_observed", c, complete, ownership, impact)
        if any(m in response_marker or m in actual for m in PUBLIC_MARKERS) or impact["impact"] == "public/no impact":
            return self._verdict("REFUTED", "public_or_same_response_control", c, complete, ownership, impact)
        missing = []
        if complete < 0.9: missing.append("contract_incomplete")
        if not c.expected_deny: missing.append("expected_deny_missing")
        if ownership["ownership_confidence"] < 0.9: missing.append("ownership_not_proven")
        if not impact["impact_marker"]: missing.append("impact_marker_missing")
        if _rep(c.repeatability) < 0.9: missing.append("replay_not_stable")
        if not c.evidence_refs: missing.append("evidence_refs_missing")
        if not ledger.signals.get("readback_verified"): missing.append("readback_missing")
        if not (ledger.signals.get("state_changed") or ledger.signals.get("private_marker_observed")): missing.append("no_material_after_effect")
        ledger_bypass = bool(ledger.signals.get("actual_unauthorized_access") or ledger.signals.get("state_bypass") or ledger.signals.get("capability_bypass"))
        bypass = bool((status and status < 400 and ("victim" in response_marker or "private" in response_marker or "success" in actual or "allowed" in actual)) or ledger_bypass)
        if missing:
            return self._verdict("INCONCLUSIVE", missing[0], c, complete, ownership, impact, missing, ledger=ledger.to_dict())
        if bypass:
            return self._verdict("CONFIRMED", "full_cross_role_foreign_object_readback_proof", c, complete, ownership, impact, ledger=ledger.to_dict())
        return self._verdict("INCONCLUSIVE", "actual_result_not_decisive", c, complete, ownership, impact, ["actual_result_not_decisive"])

    def _verdict(self, verdict: str, reason: str, c: ProofContract, complete: float, ownership: dict[str, Any], impact: dict[str, Any], missing: list[str] | None = None, *, ledger: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"verdict": verdict, "reason": reason, "contract_id": c.contract_id, "contract_completeness": complete, "ownership": ownership, "impact": impact, "impact_ledger": ledger or {}, "evidence_refs": c.evidence_refs, "missing_requirements": missing or [], "inconclusive_reason_known": 1.0 if verdict != "INCONCLUSIVE" or reason else 0.0}

def evaluate_proof(contract_or_data: ProofContract | dict[str, Any]) -> dict[str, Any]:
    return ProofCoreV3().evaluate(contract_or_data)
