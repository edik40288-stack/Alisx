from __future__ import annotations

"""Run-level quality gates for the unified ALISX organism.

These gates stop weak/incomplete runs from being rendered as success.  They do
not create vulnerability verdicts; they only classify run readiness and produce
operator warnings/errors before reports are built.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from alisx.core.decision_contract import FinalStatus, VerificationDecision
from alisx.organism.stage_contracts import StageResult


REQUIRED_STAGE_ORDER = [
    "load_config",
    "validate_scope",
    "attach_identities",
    "capture_or_load_input",
    "canonicalize_corpus",
    "build_surface_map",
    "build_entity_warehouse",
    "build_state_capability_graph",
    "generate_hypotheses",
    "run_verification_engines",
    "decide_findings",
    "build_reports",
]

REPLAY_STABILITY_THRESHOLD = 0.85
NOISE_RATIO_THRESHOLD = 0.75


@dataclass(frozen=True)
class QualityGateResult:
    status: str = "PASS"
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    blocked_reason: str | None = None
    final_status: FinalStatus = FinalStatus.INCONCLUSIVE
    suppress_confirmed_reports: bool = False
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return self.status in {"PASS", "PASS_DRY_RUN", "PASS_STRUCTURAL", "PASS_LIVE"} and not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "blocked_reason": self.blocked_reason,
            "final_status": self.final_status.value,
            "suppress_confirmed_reports": self.suppress_confirmed_reports,
            "metrics": dict(self.metrics),
        }


def validate_stage_order(stages: Iterable[StageResult]) -> list[str]:
    names = [stage.name for stage in stages]
    missing = [name for name in REQUIRED_STAGE_ORDER if name not in names]
    if missing:
        return ["missing_stage:" + name for name in missing]
    indexes = [names.index(name) for name in REQUIRED_STAGE_ORDER]
    if indexes != sorted(indexes):
        return ["stage_order_invalid"]
    return []


def validate_decisions(decisions: Iterable[VerificationDecision]) -> list[str]:
    errors: list[str] = []
    for decision in decisions:
        if decision.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE} and decision.missing_requirements:
            errors.append(f"fake_confirmed:{decision.candidate_id}")
        for attempt in decision.attempts:
            replay = attempt.details.get("replay_fidelity", {}) if hasattr(attempt, "details") else {}
            if replay and replay.get("stability", 1.0) < REPLAY_STABILITY_THRESHOLD and replay.get("candidate_stage") != "REPLAYABLE_CANDIDATE":
                errors.append(f"replay_weak_advanced:{decision.candidate_id}")
    return errors


def evaluate_run_quality(context: Any) -> QualityGateResult:
    """Evaluate operator-facing run quality before report rendering.

    Fatal failures suppress confirmed reports and are surfaced as BLOCKED/ERROR
    run results.  Non-fatal issues are warnings, but still visible in reports.
    """

    artifacts = getattr(context, "artifacts", {}) or {}
    metrics = getattr(context, "metrics", {}) or {}
    warnings: list[str] = []
    errors: list[str] = []
    gate_metrics: dict[str, Any] = {}

    requests = list(artifacts.get("captured_requests") or [])
    gate_metrics["captured_request_count"] = len(requests)
    if not requests:
        errors.append("capture_incomplete:no_captured_requests")

    scope_validation = list(artifacts.get("scope_validation") or [])
    gate_metrics["scope_validation_count"] = len(scope_validation)
    scope_invalid = [row for row in scope_validation if isinstance(row, dict) and row.get("final_status") == FinalStatus.BLOCKED_BY_SCOPE.value]
    if scope_invalid:
        errors.append("scope_invalid:out_of_scope_target")

    identities = list(artifacts.get("identity_profiles") or [])
    roles = {str(i.get("role") or i.get("profile") or "").lower() for i in identities if isinstance(i, dict)}
    gate_metrics["identity_count"] = len(identities)
    if not {"attacker", "victim"}.issubset(roles):
        errors.append("valid_identities_missing:requires_attacker_and_victim")

    entities = list(artifacts.get("entity_warehouse") or [])
    groups = artifacts.get("entity_groups") or {}
    victim_entities = []
    if isinstance(groups, dict):
        victim_entities = list(groups.get("victim_entities") or [])
    if not victim_entities:
        victim_entities = [e for e in entities if isinstance(e, dict) and str(e.get("owner_role") or "").lower() == "victim"]
    gate_metrics["victim_entity_count"] = len(victim_entities)
    if not victim_entities:
        warnings.append("no_victim_entities")

    surface = list(artifacts.get("surface_map") or [])
    graphql_surface = [e for e in surface if isinstance(e, dict) and (e.get("graphql") or str(e.get("path") or "").lower().endswith("/graphql") or "graphql" in str(e.get("url") or "").lower())]
    graphql_operations = list(artifacts.get("graphql_operations") or [])
    gate_metrics["graphql_endpoint_count"] = len(graphql_surface)
    gate_metrics["graphql_operation_count"] = len(graphql_operations)
    if graphql_surface and not graphql_operations:
        warnings.append("no_graphql_payloads")

    if _sessions_expired(requests):
        warnings.append("sessions_expired")

    noise_suppressed = _as_number(metrics.get("noise_suppressed_count"))
    scheduled = _as_number(metrics.get("scheduled_hypothesis_count"))
    raw = noise_suppressed + scheduled
    noise_ratio = (noise_suppressed / raw) if raw else 0.0
    gate_metrics["noise_ratio"] = round(noise_ratio, 6)
    if raw and noise_ratio > NOISE_RATIO_THRESHOLD:
        warnings.append("too_much_noise")
        errors.append("noise_ratio_above_threshold")

    run_mode = str(getattr(context, "mode", "full") or "full").lower()
    # In dry-run/offline mode, orchestrator live replay is intentionally not
    # exercised; use shape replay stability for the run gate.
    if run_mode == "dry-run":
        replay_stability = _first_number(metrics.get("replay_stability"), metrics.get("shape_replay_stability"), metrics.get("orchestrator_replay_stability"))
    else:
        replay_stability = _first_number(metrics.get("orchestrator_replay_stability"), metrics.get("replay_stability"))
    gate_metrics["replay_stability"] = replay_stability
    replay_attempts = _first_number(metrics.get("orchestrator_attempt_count"), metrics.get("attempt_count"))
    if not replay_attempts:
        replay_attempts = float(len(artifacts.get("verification_attempts") or []))
    if replay_attempts and replay_stability < REPLAY_STABILITY_THRESHOLD:
        warnings.append("replay_stability_below_threshold")
        errors.append("replay_stability_below_threshold")

    execution_success = _first_number(metrics.get("orchestrator_execution_success"), metrics.get("execution_success"))
    gate_metrics["execution_success"] = execution_success
    if replay_attempts and execution_success and execution_success < 0.50:
        warnings.append("execution_success_below_threshold")
        errors.append("execution_success_below_threshold")

    refuted_accuracy = _first_number(metrics.get("orchestrator_refuted_accuracy"), metrics.get("refuted_accuracy"))
    gate_metrics["refuted_accuracy"] = refuted_accuracy
    refuted_count = _first_number(metrics.get("orchestrator_refuted_count"), metrics.get("refuted_count"))

    replay_failure_taxonomy = metrics.get("orchestrator_replay_failure_taxonomy") or metrics.get("replay_failure_taxonomy") or {}
    if isinstance(replay_failure_taxonomy, dict):
        gate_metrics["replay_failure_taxonomy"] = dict(replay_failure_taxonomy)

    requests_executed = _first_number(metrics.get("orchestrator_requests_executed"), metrics.get("requests_executed"))
    attempts = list(artifacts.get("verification_attempts") or [])
    raw_execution_attempts = metrics.get("execution_attempt_count")
    if raw_execution_attempts is None:
        raw_execution_attempts = metrics.get("orchestrator_execution_attempt_count")
    execution_attempts = _as_number(raw_execution_attempts) if raw_execution_attempts is not None else float(len(attempts))
    # Dry-run/captured replay validation can explicitly set execution_attempt_count=0.
    # That must not be reported as a failed executor run. If no execution-attempt
    # metric exists, fall back to historical behavior and treat verification
    # attempts as scheduled execution work.
    if attempts and execution_attempts > 0 and requests_executed <= 0:
        warnings.append("executor_executed_0_tasks")
        errors.append("executor_executed_0_tasks")
    elif attempts and execution_attempts <= 0 and requests_executed <= 0:
        if run_mode == "dry-run":
            warnings.append("dry_run_non_verifying:executor_executed_0_tasks")
        else:
            warnings.append("executor_executed_0_tasks")
            errors.append("executor_executed_0_tasks")
    if refuted_count and execution_attempts > 0 and refuted_accuracy < 0.90:
        warnings.append("refuted_accuracy_below_threshold")
        errors.append("refuted_accuracy_below_threshold")
    gate_metrics["requests_executed"] = requests_executed
    gate_metrics["execution_attempts"] = execution_attempts

    evidence_writable = _evidence_is_writable(getattr(context, "evidence_dir", None))
    gate_metrics["evidence_writable"] = evidence_writable
    if not evidence_writable:
        errors.append("evidence_not_writable")

    if errors:
        final_status = FinalStatus.BLOCKED_BY_SCOPE if any(e.startswith("scope_invalid") for e in errors) else FinalStatus.INCONCLUSIVE
        if any(e == "evidence_not_writable" for e in errors):
            final_status = FinalStatus.ERROR
        return QualityGateResult(
            status="BLOCKED" if final_status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.ERROR} else "INCONCLUSIVE",
            warnings=_dedupe(warnings),
            errors=_dedupe(errors),
            blocked_reason=_dedupe(errors)[0],
            final_status=final_status,
            suppress_confirmed_reports=True,
            metrics=gate_metrics,
        )
    if run_mode == "dry-run":
        status = "PASS_DRY_RUN"
    elif requests_executed > 0:
        status = "PASS_LIVE"
    else:
        status = "PASS_STRUCTURAL"
    gate_metrics["production_verified"] = bool(requests_executed > 0 and status == "PASS_LIVE")
    return QualityGateResult(status=status, warnings=_dedupe(warnings), errors=[], final_status=FinalStatus.INCONCLUSIVE, suppress_confirmed_reports=False, metrics=gate_metrics)


def _sessions_expired(requests: list[dict[str, Any]]) -> bool:
    for req in requests:
        if not isinstance(req, dict):
            continue
        if req.get("session_expired") or req.get("token_expired"):
            return True
        status = int(req.get("status") or req.get("response_status") or 0)
        body = str(req.get("response_body") or req.get("body") or "").lower()
        if status in {401, 419, 440} and any(marker in body for marker in ("expired", "session", "token")):
            return True
    return False


def _evidence_is_writable(path: Any) -> bool:
    if path is None:
        return False
    try:
        root = Path(path)
        root.mkdir(parents=True, exist_ok=True)
        probe = root / ".quality_gate_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def _first_number(*values: Any) -> float:
    for value in values:
        try:
            if value is None:
                continue
            return float(value)
        except Exception:
            continue
    return 0.0


def _as_number(value: Any) -> float:
    try:
        return float(value or 0)
    except Exception:
        return 0.0


def _dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out
