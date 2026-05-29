from __future__ import annotations

"""Compatibility adapter; final proof authority lives in alisx.decisions/alisx.proof.

This module intentionally contains no independent CONFIRMED logic.  Older callers
may still instantiate NexusProofVerifier, but the result is an adapter signal; the
canonical DecisionEngine remains the only final-decision owner.
"""

import hashlib
import json
from typing import Any

from alisx.proof.proof_bridge import why_not_confirmed


def stable_hash(body: Any) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


class NexusProofVerifier:
    """Legacy API facade. Does not issue final CONFIRMED verdicts."""

    def verify(self, proof_contract: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
        blockers = why_not_confirmed(_contract_like(proof_contract), proof=None, cases={})
        return {
            "confirmed": False,
            "final": False,
            "adapter_only": True,
            "canonical_authority": "alisx.decisions.decision_engine.DecisionEngine",
            "reason": "legacy_adapter_no_final_decision",
            "missing": blockers.get("missing", []),
            "evidence_keys": sorted(str(k) for k in (evidence or {}).keys()),
        }


class _ContractLike:
    def __init__(self, data: dict[str, Any]):
        self.attacker_identity = str(data.get("attacker_identity") or data.get("attacker") or "attacker")
        self.victim_identity = str(data.get("victim_identity") or data.get("victim") or "victim")
        self.foreign_object_id = str(data.get("foreign_object_id") or data.get("object_id") or "")
        self.object_owner = str(data.get("object_owner") or data.get("owner") or "")
        self.expected_deny = bool(data.get("expected_deny", True))
        self.status_code = data.get("status_code")
        self.response_marker = str(data.get("response_marker") or "")
        self.repeatability = data.get("repeatability", 0)
        self.impact = str(data.get("impact") or "")
        self.evidence_refs = list(data.get("evidence_refs") or [])
        self.metadata = dict(data.get("metadata") or {})


def _contract_like(data: dict[str, Any]) -> _ContractLike:
    return _ContractLike(data if isinstance(data, dict) else {})
