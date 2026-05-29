from __future__ import annotations

"""Compatibility facade for refutation checks.

Canonical refutation authority lives in ``alisx.decisions.refutation_engine`` and
is consumed by ``alisx.decisions.decision_engine``.  This module keeps the older
assignment-style API (expected_deny/anonymous/public checks) but delegates the
hard negative logic instead of competing as a second refutation engine.
"""

from dataclasses import asdict, dataclass
from typing import Any

from alisx.core.decision_contract import EvidenceRef, FinalStatus, VerificationAttempt
from alisx.decisions.refutation_engine import RefutationEngine as CanonicalRefutationEngine


@dataclass
class RefutationResult:
    refuted: bool
    reason: str
    confidence: float
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RefutationEngine:
    """Assignment-compatible adapter around the canonical decision refuter."""

    def __init__(self) -> None:
        self._canonical = CanonicalRefutationEngine()

    def evaluate(
        self,
        item: Any = None,
        *,
        expected_deny: bool | None = None,
        anonymous_result: Any = None,
        controls: dict[str, Any] | None = None,
        public_object: bool | None = None,
    ) -> RefutationResult:
        d = item if isinstance(item, dict) else getattr(item, "__dict__", {}) if item is not None else {}
        controls = controls or d.get("controls") or {}
        status = _int(d.get("status_code") or d.get("actual_status") or d.get("response_status"))
        exp = expected_deny if expected_deny is not None else bool(d.get("expected_deny") or str(d.get("expected_behavior", "")).lower() in {"deny", "403", "401", "404"})
        anon = anonymous_result or controls.get("anonymous_control") or d.get("anonymous_control")
        anon_same = bool(d.get("anonymous_same_response") or (isinstance(anon, dict) and anon.get("body_hash") and anon.get("body_hash") == d.get("body_hash")))
        public = public_object if public_object is not None else bool(d.get("public_object") or d.get("endpoint_class") == "public" or d.get("classification") == "public")
        obs = dict(d)
        obs.update({"status_code": status, "same_public_response": anon_same, "public_object": public})
        if exp and status in {401, 403, 404}:
            obs["status_code"] = status
        attempt = VerificationAttempt(
            attempt_id=str(d.get("attempt_id") or "refutation_adapter_inline"),
            engine="refutation_adapter",
            executed_check=bool(d.get("executed_check", True)),
            status=FinalStatus.INCONCLUSIVE,
            evidence_refs=[EvidenceRef(ref_id=str(d.get("evidence_id") or "inline"), kind="refutation_adapter")],
            details=obs,
        )
        canonical = self._canonical.evaluate(attempt, observation=obs)
        if canonical.refuted:
            return RefutationResult(True, str(canonical.reason.value if canonical.reason else "refuted"), 0.95 if status in {401,403,404} else 0.9, canonical.details or obs)
        if exp and status in {401, 403, 404}:  # belt-and-suspenders for old callers
            return RefutationResult(True, "expected_deny_succeeded", 0.95, {"status_code": status})
        if anon_same:
            return RefutationResult(True, "anonymous_same_response", 0.9, {"anonymous": anon})
        if public:
            return RefutationResult(True, "public_object_or_endpoint", 0.9, {"public_object": public})
        return RefutationResult(False, "not_refuted", 0.0, {"status_code": status})


def evaluate_refutation(item: Any = None, **kw: Any) -> dict[str, Any]:
    return RefutationEngine().evaluate(item, **kw).to_dict()


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0
