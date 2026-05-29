from __future__ import annotations

"""Honest verification stage classifier.

This module is presentation/policy glue: it does not discover bugs and it does
not create final verdicts. It prevents reports from jumping from a reasoning
signal directly to CONFIRMED when execution/readback evidence is missing.
"""

from enum import Enum
from typing import Any

from alisx.core.decision_contract import FinalStatus, VerificationDecision, confirmed_missing_requirements


class VerificationStage(str, Enum):
    SUSPECT = "SUSPECT"
    READY_TO_EXECUTE = "READY_TO_EXECUTE"
    EXECUTED = "EXECUTED"
    READBACK_VERIFIED = "READBACK_VERIFIED"
    CONFIRMED = "CONFIRMED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


EXECUTION_KEYS = ("executed_check", "live_executed", "live_replay_observed", "request_sent", "execution_success")
READBACK_KEYS = ("readback_verified", "after_state_verified", "state_changed", "impact_readback", "websocket_event_observed")
READY_KEYS = ("max_power_execute_to_impact", "MAX_POWER_EXECUTION_READY", "ready_to_execute", "execution_ready")


def classify_decision(decision: VerificationDecision) -> VerificationStage:
    if decision.status == FinalStatus.ERROR:
        return VerificationStage.ERROR
    if decision.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY}:
        return VerificationStage.BLOCKED
    if decision.status == FinalStatus.REFUTED:
        return VerificationStage.REFUTED
    if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}:
        # A VerificationDecision object has already passed the canonical
        # DecisionEngine contract. Legacy dict/metric inputs remain stricter
        # below because they can be arbitrary report data.
        if not confirmed_missing_requirements(decision):
            return VerificationStage.CONFIRMED
        if _decision_has_readback(decision):
            return VerificationStage.READBACK_VERIFIED
        if decision.executed_check:
            return VerificationStage.EXECUTED
        return VerificationStage.READY_TO_EXECUTE
    if _decision_has_readback(decision):
        return VerificationStage.READBACK_VERIFIED
    if decision.executed_check or any(_truthy_in(attempt.details, EXECUTION_KEYS) for attempt in decision.attempts):
        return VerificationStage.EXECUTED
    if _truthy_in(decision.metadata, READY_KEYS) or any(_truthy_in(attempt.details, READY_KEYS) for attempt in decision.attempts):
        return VerificationStage.READY_TO_EXECUTE
    return VerificationStage.INCONCLUSIVE if decision.status == FinalStatus.INCONCLUSIVE else VerificationStage.SUSPECT


def classify_mapping(item: dict[str, Any]) -> VerificationStage:
    status = str(item.get("status") or item.get("verdict") or item.get("offensive_verdict") or "").upper()
    if status in {"ERROR"}:
        return VerificationStage.ERROR
    if status.startswith("BLOCKED"):
        return VerificationStage.BLOCKED
    if status == "REFUTED":
        return VerificationStage.REFUTED
    executed = _truthy_in(item, EXECUTION_KEYS) or _truthy_in(item.get("execution_result"), EXECUTION_KEYS)
    readback = _truthy_in(item, READBACK_KEYS) or _truthy_in(item.get("impact_readback"), READBACK_KEYS)
    if status in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE", "CONFIRMED_IMPACT"}:
        if executed and _has_evidence(item):
            return VerificationStage.CONFIRMED
        if readback:
            return VerificationStage.READBACK_VERIFIED
        if executed:
            return VerificationStage.EXECUTED
        return VerificationStage.READY_TO_EXECUTE
    if readback:
        return VerificationStage.READBACK_VERIFIED
    if executed:
        return VerificationStage.EXECUTED
    if _truthy_in(item, READY_KEYS) or "EXECUTION_READY" in status or str(item.get("mode") or "") in {"max_power_execute_to_impact", "execute_to_impact"}:
        return VerificationStage.READY_TO_EXECUTE
    return VerificationStage.SUSPECT


def is_reportable_confirmed(decision_or_mapping: VerificationDecision | dict[str, Any]) -> bool:
    if isinstance(decision_or_mapping, VerificationDecision):
        return classify_decision(decision_or_mapping) == VerificationStage.CONFIRMED
    return classify_mapping(decision_or_mapping) == VerificationStage.CONFIRMED


def _decision_has_readback(decision: VerificationDecision) -> bool:
    if _truthy_in(decision.metadata, READBACK_KEYS):
        return True
    return any(_truthy_in(attempt.details, READBACK_KEYS) for attempt in decision.attempts)


def _truthy_in(value: Any, keys: tuple[str, ...]) -> bool:
    for node in _walk(value):
        if isinstance(node, dict):
            for key in keys:
                raw = node.get(key)
                if raw is True:
                    return True
                if isinstance(raw, str) and raw.strip().lower() in {"true", "yes", "1", "ok", "success", "executed", "observed", "verified"}:
                    return True
                if isinstance(raw, dict) and raw:
                    # impact_readback={...} is a signal only when it contains a success flag.
                    if key == "impact_readback" and _truthy_in(raw, READBACK_KEYS):
                        return True
    return False


def _has_evidence(item: dict[str, Any]) -> bool:
    refs = item.get("evidence_refs") or item.get("evidence") or item.get("evidence_ref")
    if isinstance(refs, list):
        return bool(refs)
    return bool(refs)


def _walk(value: Any):
    stack = [value]
    seen = 0
    while stack and seen < 10000:
        seen += 1
        item = stack.pop()
        yield item
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
