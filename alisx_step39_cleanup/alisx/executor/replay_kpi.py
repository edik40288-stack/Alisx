from __future__ import annotations

"""Production replay KPI helpers.

ALISX is a verification system.  These KPIs are intentionally stricter than
reasoning/LLM metrics: weak replay means weak decisions, even when hypotheses
look interesting.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from alisx.core.decision_contract import FinalStatus, VerificationAttempt, VerificationDecision


PRODUCTION_REPLAY_STABILITY_THRESHOLD = 0.85
MIN_EXECUTION_SUCCESS_THRESHOLD = 0.50
MIN_REFUTED_ACCURACY_THRESHOLD = 0.90


class ReplayFailureCategory(str, Enum):
    MISSING_URL = "MISSING_URL"
    MISSING_BODY = "MISSING_BODY"
    GRAPHQL_PAYLOAD_MISSING = "GRAPHQL_PAYLOAD_MISSING"
    GRAPHQL_PREFLIGHT_MISSING = "GRAPHQL_PREFLIGHT_MISSING"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    BLOCKED_BY_SAFETY = "BLOCKED_BY_SAFETY"
    ROUTE_REPLAY_ERROR = "ROUTE_REPLAY_ERROR"
    BROWSER_STATE_MISMATCH = "BROWSER_STATE_MISMATCH"
    RAW_HTTP_BROWSER_MISMATCH = "RAW_HTTP_BROWSER_MISMATCH"
    REPLAY_WEAK = "REPLAY_WEAK"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ReplayKPIReport:
    replay_stability: float = 0.0
    shape_replay_stability: float = 0.0
    live_http_replay_stability: float | None = None
    browser_replay_stability: float | None = None
    graphql_replay_stability: float | None = None
    execution_success: float = 0.0
    refuted_accuracy: float = 0.0
    stable_replay_count: int = 0
    replay_attempt_count: int = 0
    executed_count: int = 0
    execution_attempt_count: int = 0
    refuted_with_evidence_count: int = 0
    refuted_count: int = 0
    failure_taxonomy: dict[str, int] = field(default_factory=dict)
    production_ready: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "replay_stability": round(self.replay_stability, 6),
            "shape_replay_stability": round(self.shape_replay_stability, 6),
            "live_http_replay_stability": None if self.live_http_replay_stability is None else round(self.live_http_replay_stability, 6),
            "browser_replay_stability": None if self.browser_replay_stability is None else round(self.browser_replay_stability, 6),
            "graphql_replay_stability": None if self.graphql_replay_stability is None else round(self.graphql_replay_stability, 6),
            "execution_success": round(self.execution_success, 6),
            "refuted_accuracy": round(self.refuted_accuracy, 6),
            "stable_replay_count": self.stable_replay_count,
            "replay_attempt_count": self.replay_attempt_count,
            "executed_count": self.executed_count,
            "execution_attempt_count": self.execution_attempt_count,
            "refuted_with_evidence_count": self.refuted_with_evidence_count,
            "refuted_count": self.refuted_count,
            "failure_taxonomy": dict(self.failure_taxonomy),
            "production_ready": self.production_ready,
            "warnings": list(self.warnings),
            "thresholds": {
                "replay_stability": PRODUCTION_REPLAY_STABILITY_THRESHOLD,
                "execution_success": MIN_EXECUTION_SUCCESS_THRESHOLD,
                "refuted_accuracy": MIN_REFUTED_ACCURACY_THRESHOLD,
            },
        }


def classify_replay_failure(reason: str | None) -> ReplayFailureCategory:
    text = str(reason or "").lower()
    if not text:
        return ReplayFailureCategory.UNKNOWN
    if "out_of_scope" in text or "scope" in text:
        return ReplayFailureCategory.OUT_OF_SCOPE
    if "safety" in text or "destructive" in text or "forbidden" in text:
        return ReplayFailureCategory.BLOCKED_BY_SAFETY
    if "missing_url" in text or "missing url" in text:
        return ReplayFailureCategory.MISSING_URL
    if "missing_body" in text or "missing body" in text or "body_for_stateful" in text:
        return ReplayFailureCategory.MISSING_BODY
    if "missing_graphql_query" in text or "missing payload" in text or "payload missing" in text:
        return ReplayFailureCategory.GRAPHQL_PAYLOAD_MISSING
    if "preflight" in text or "csrf" in text or "apollo" in text:
        return ReplayFailureCategory.GRAPHQL_PREFLIGHT_MISSING
    if "browser" in text and ("state" in text or "context" in text or "cookie" in text):
        return ReplayFailureCategory.BROWSER_STATE_MISMATCH
    if "raw" in text and "browser" in text:
        return ReplayFailureCategory.RAW_HTTP_BROWSER_MISMATCH
    if "route" in text or "replay_error" in text:
        return ReplayFailureCategory.ROUTE_REPLAY_ERROR
    if "weak" in text or "unstable" in text:
        return ReplayFailureCategory.REPLAY_WEAK
    return ReplayFailureCategory.UNKNOWN


def replay_kpis_from_attempts(
    attempts: Iterable[VerificationAttempt] | None = None,
    decisions: Iterable[VerificationDecision] | None = None,
) -> ReplayKPIReport:
    attempt_list = list(attempts or [])
    decision_list = list(decisions or [])

    replay_attempts = [attempt for attempt in attempt_list if _attempt_has_replay_signal(attempt)]
    stable = [attempt for attempt in replay_attempts if _attempt_is_replay_stable(attempt)]
    executed_attempts = [attempt for attempt in attempt_list if _attempt_was_execution_candidate(attempt)]
    executed = [attempt for attempt in executed_attempts if attempt.executed_check]

    refuted = [decision for decision in decision_list if decision.status == FinalStatus.REFUTED]
    refuted_with_evidence = [decision for decision in refuted if decision.evidence_refs or any(a.evidence_refs for a in decision.attempts)]

    taxonomy: dict[str, int] = {}
    for attempt in attempt_list:
        for reason in _attempt_failure_reasons(attempt):
            category = classify_replay_failure(reason).value
            taxonomy[category] = taxonomy.get(category, 0) + 1

    shape_replay_attempts = [attempt for attempt in replay_attempts if _execution_status(attempt) == "DRY_RUN" or "dry_run" in str((attempt.details or {}).get("execution", {}).get("reason", "")).lower()]
    live_replay_attempts = [attempt for attempt in replay_attempts if _execution_status(attempt) == "EXECUTED" or attempt.executed_check]
    live_http_attempts = [attempt for attempt in live_replay_attempts if _attempt_mode(attempt) in {"raw-http", ""}]
    browser_attempts = [attempt for attempt in live_replay_attempts if _attempt_mode(attempt) in {"browser-native", "fetch-in-page"}]
    graphql_attempts = [attempt for attempt in live_replay_attempts if _attempt_mode(attempt) == "graphql-replay"]

    replay_stability = len(stable) / len(replay_attempts) if replay_attempts else 0.0
    shape_replay_stability = _ratio([a for a in shape_replay_attempts if _attempt_is_replay_stable(a)], shape_replay_attempts)
    live_http_replay_stability = _nullable_ratio([a for a in live_http_attempts if _attempt_is_replay_stable(a)], live_http_attempts)
    browser_replay_stability = _nullable_ratio([a for a in browser_attempts if _attempt_is_replay_stable(a)], browser_attempts)
    graphql_replay_stability = _nullable_ratio([a for a in graphql_attempts if _attempt_is_replay_stable(a)], graphql_attempts)
    execution_success = len(executed) / len(executed_attempts) if executed_attempts else 0.0
    refuted_accuracy = len(refuted_with_evidence) / len(refuted) if refuted else 0.0

    warnings: list[str] = []
    if replay_attempts and replay_stability < PRODUCTION_REPLAY_STABILITY_THRESHOLD:
        warnings.append("replay_stability_below_production_threshold")
    if executed_attempts and execution_success < MIN_EXECUTION_SUCCESS_THRESHOLD:
        warnings.append("execution_success_below_threshold")
    if refuted and refuted_accuracy < MIN_REFUTED_ACCURACY_THRESHOLD:
        warnings.append("refuted_accuracy_below_threshold")

    production_ready = bool(
        replay_attempts
        and replay_stability >= PRODUCTION_REPLAY_STABILITY_THRESHOLD
        and (not executed_attempts or execution_success >= MIN_EXECUTION_SUCCESS_THRESHOLD)
        and (not refuted or refuted_accuracy >= MIN_REFUTED_ACCURACY_THRESHOLD)
    )
    return ReplayKPIReport(
        replay_stability=replay_stability,
        shape_replay_stability=shape_replay_stability,
        live_http_replay_stability=live_http_replay_stability,
        browser_replay_stability=browser_replay_stability,
        graphql_replay_stability=graphql_replay_stability,
        execution_success=execution_success,
        refuted_accuracy=refuted_accuracy,
        stable_replay_count=len(stable),
        replay_attempt_count=len(replay_attempts),
        executed_count=len(executed),
        execution_attempt_count=len(executed_attempts),
        refuted_with_evidence_count=len(refuted_with_evidence),
        refuted_count=len(refuted),
        failure_taxonomy=taxonomy,
        production_ready=production_ready,
        warnings=warnings,
    )


def _execution_status(attempt: VerificationAttempt) -> str:
    execution = (attempt.details or {}).get("execution") or {}
    if isinstance(execution, dict):
        return str(execution.get("status") or "").upper()
    return ""


def _replay_payload(attempt: VerificationAttempt) -> dict[str, Any]:
    details = attempt.details or {}
    replay = details.get("replay_fidelity") or {}
    if isinstance(replay, dict) and replay:
        return replay
    execution = details.get("execution") or {}
    if isinstance(execution, dict) and isinstance(execution.get("replay"), dict):
        return execution.get("replay") or {}
    return {}


def _attempt_has_replay_signal(attempt: VerificationAttempt) -> bool:
    if _execution_status(attempt) in {"BLOCKED_BY_SCOPE", "BLOCKED_BY_SAFETY"}:
        return False
    if _replay_payload(attempt):
        return True
    if attempt.reproducibility and str(attempt.reproducibility).lower() not in {"", "unknown", "not_checked"}:
        return True
    return False


def _attempt_is_replay_stable(attempt: VerificationAttempt) -> bool:
    replay = _replay_payload(attempt)
    try:
        if isinstance(replay, dict) and float(replay.get("stability", 0.0)) >= PRODUCTION_REPLAY_STABILITY_THRESHOLD:
            return True
    except Exception:
        pass
    value = str(attempt.reproducibility or "").lower()
    return value in {"repeatable", "stable", "replay_stable", "replay_production_stable"}


def _attempt_was_execution_candidate(attempt: VerificationAttempt) -> bool:
    if attempt.executed_check:
        return True
    details = attempt.details or {}
    execution = details.get("execution") or {}
    if isinstance(execution, dict) and execution:
        status = str(execution.get("status") or "").upper()
        reason = str(execution.get("reason") or "").lower()
        if status in {"DRY_RUN", "BLOCKED_BY_SCOPE", "BLOCKED_BY_SAFETY"} or "dry_run" in reason:
            return False
        return status in {"EXECUTED", "ERROR"}
    return bool(details.get("replay_fidelity"))


def _attempt_failure_reasons(attempt: VerificationAttempt) -> list[str]:
    reasons: list[str] = []
    details = attempt.details or {}
    replay = _replay_payload(attempt)
    execution = details.get("execution") or {}
    if isinstance(replay, dict):
        reasons.extend([str(r) for r in replay.get("reasons", []) or []])
        for row in replay.get("attempts", []) or []:
            if isinstance(row, dict) and not row.get("success"):
                reasons.append(str(row.get("reason") or ""))
    if isinstance(execution, dict):
        if execution.get("reason"):
            reasons.append(str(execution.get("reason")))
        reasons.extend([str(e) for e in execution.get("errors", []) or []])
    if attempt.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY, FinalStatus.ERROR}:
        reasons.append(attempt.status.value)
    return [r for r in reasons if r]


def _attempt_mode(attempt: VerificationAttempt) -> str:
    execution = (attempt.details or {}).get("execution") or {}
    if isinstance(execution, dict):
        return str(execution.get("mode") or execution.get("output", {}).get("mode") or "").lower()
    return ""

def _ratio(numer: list[Any], denom: list[Any]) -> float:
    return len(numer) / len(denom) if denom else 0.0

def _nullable_ratio(numer: list[Any], denom: list[Any]) -> float | None:
    return len(numer) / len(denom) if denom else None

# --- ALISX honest replay KPI contract upgrade ----------------------------
def build_kpi_report(execution_results: dict[str, Any] | list[dict[str, Any]], repair_results: list[dict[str, Any]] | None = None, top_n: int = 20) -> dict[str, Any]:
    """Compute executor KPIs without promoting findings to CONFIRMED."""
    results = execution_results.get("results", []) if isinstance(execution_results, dict) else list(execution_results or [])
    executions = [r.get("execution", r) for r in results]
    executed = [e for e in executions if e.get("executed") or e.get("raw", {}).get("live_executed") or e.get("success")]
    dry = [e for e in executions if str(e.get("reason", "")).lower().startswith("dry_run")]
    stable = [r for r in results if (r.get("stability") or {}).get("replay_stability", 0) >= 0.90]
    confirmed = [r for r in results if r.get("decision") == "confirmed"]
    refuted = [r for r in results if r.get("decision") == "refuted" or str((r.get("execution") or {}).get("status_code")) in {"403", "404"}]
    inconclusive = [r for r in results if r not in confirmed and r not in refuted]
    repair_results = repair_results or []
    repaired = [r for r in repair_results if r.get("success") or r.get("repaired")]
    top = results[:top_n]
    closed = [r for r in top if r in confirmed or r in refuted or (r.get("execution") or {}).get("success")]
    return {
        "executed_rate": len(executed) / max(1, len(executions)),
        "dry_run_count": len(dry),
        "replay_stability": len(stable) / max(1, len(results)),
        "top20_closure": len(closed) / max(1, len(top)),
        "confirmed": len(confirmed),
        "refuted": len(refuted),
        "inconclusive": len(inconclusive),
        "repair_success": len(repaired) / max(1, len(repair_results)),
        "decision_authority": "decision_engine_only",
        "executor_does_not_confirm": True,
    }
