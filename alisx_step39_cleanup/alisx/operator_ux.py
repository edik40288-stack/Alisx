from __future__ import annotations

"""Operator-facing UX helpers for ALISX unified runs.

This module is deliberately presentation-only: it does not make security
verdicts. It renders progress, counters, warnings, links, and final summaries
from the already-produced pipeline result/metrics.
"""

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from alisx.core.decision_contract import FinalStatus
from alisx.core.verification_stage import VerificationStage, classify_mapping, is_reportable_confirmed

COUNTER_KEYS = (
    "candidates",
    "executed",
    "confirmed",
    "confirmed_impact",
    "confirmed_proof",
    "refuted",
    "inconclusive",
    "blocked",
    "replay_stability",
    "noise_ratio",
    "false_confirm_guard_triggered",
    "false_positive_guard",
    "production_ready",
    "execution_success",
    "refuted_accuracy",
)


@dataclass(frozen=True)
class OperatorCounters:
    candidates: int = 0
    executed: int = 0
    confirmed: int = 0
    confirmed_impact: int = 0
    confirmed_proof: int = 0
    refuted: int = 0
    inconclusive: int = 0
    blocked: int = 0
    replay_stability: float = 0.0
    noise_ratio: float = 0.0
    false_confirm_guard_triggered: int = 0
    false_positive_guard: bool = False
    production_ready: bool = False
    execution_success: float = 0.0
    refuted_accuracy: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {key: getattr(self, key) for key in COUNTER_KEYS}


@dataclass(frozen=True)
class OperatorWarning:
    code: str
    message: str
    severity: str = "warning"

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "severity": self.severity}




@dataclass(frozen=True)
class FoundImpact:
    title: str
    victim_object_id: str = ""
    body_marker: str = ""
    status_code: str = ""
    live_replay: bool = False
    verdict: str = ""
    report_readiness: str = ""
    reason: str = ""
    response_hash: str = ""
    attacker_auth_context: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "victim_object_id": self.victim_object_id,
            "body_marker": self.body_marker,
            "status_code": self.status_code,
            "live_replay": self.live_replay,
            "verdict": self.verdict,
            "report_readiness": self.report_readiness,
            "reason": self.reason,
            "response_hash": self.response_hash,
            "attacker_auth_context": self.attacker_auth_context,
        }


@dataclass(frozen=True)
class OperatorSummary:
    status: str
    counters: OperatorCounters
    warnings: list[OperatorWarning] = field(default_factory=list)
    reports_dir: str = ""
    evidence_dir: str = ""
    decisions_path: str = ""
    quality_gate_status: str = "UNKNOWN"
    found_impacts: list[FoundImpact] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "counters": self.counters.to_dict(),
            "warnings": [warning.to_dict() for warning in self.warnings],
            "reports_dir": self.reports_dir,
            "evidence_dir": self.evidence_dir,
            "decisions_path": self.decisions_path,
            "quality_gate_status": self.quality_gate_status,
            "found_impacts": [impact.to_dict() for impact in self.found_impacts],
        }




def enrich_metrics_from_runtime_artifacts(metrics: dict[str, Any], reports_dir: str | Path = "", decisions_path: str | Path = "") -> dict[str, Any]:
    """Merge real runtime artifact counters into presentation metrics.

    This is deliberately part of operator/reporting UX, not a new runtime layer.
    The golden run can execute/replay/prove through JSON artifacts while the
    final unified pipeline metrics remain stale.  The operator summary must read
    the canonical files it already publishes: EXECUTION_RESULTS,
    EVIDENCE_CONTRACTS, REPLAY_HARNESS and FINAL_DECISIONS.
    """
    merged = dict(metrics or {})
    base = Path(reports_dir) if reports_dir else Path()

    execution = _load_json_object(base / "EXECUTION_RESULTS.json")
    if execution:
        executed = _int(execution.get("executed_count"))
        blocked = _int(execution.get("blocked_count"))
        attempted = _int(execution.get("attempted_count", execution.get("plan_count", executed + blocked)))
        if executed:
            merged["requests_executed"] = max(_int(merged.get("requests_executed")), executed)
            merged["orchestrator_requests_executed"] = max(_int(merged.get("orchestrator_requests_executed")), executed)
        if blocked:
            merged["blocked_count"] = max(_int(merged.get("blocked_count")), blocked)
        total_exec = executed + blocked
        if total_exec:
            merged["execution_success"] = max(_float(merged.get("execution_success")), executed / total_exec)
        elif attempted:
            merged["execution_success"] = max(_float(merged.get("execution_success")), executed / attempted)

    replay = _load_json_object(base / "REPLAY_HARNESS.json")
    if replay:
        stable = _int(replay.get("stable_count"))
        failed = _int(replay.get("failed_count"))
        pending = _int(replay.get("pending_count"))
        total_replay = stable + failed + pending
        if total_replay:
            merged["replay_stability"] = max(_float(merged.get("replay_stability")), stable / total_replay)
        merged["replay_case_count"] = max(_int(merged.get("replay_case_count")), _int(replay.get("case_count", total_replay)))

    for blocker_file, metric_key in (("POST_CAPTURE_QUALITY_GATE.json", "post_capture_quality_blockers"), ("ASYNC_BROWSER_STABILITY_POST.json", "async_browser_stability_blockers"), ("ASYNC_BROWSER_STABILITY.json", "async_browser_stability_blockers")):
        blocker_doc = _load_json_object(base / blocker_file)
        blockers = blocker_doc.get("blockers") if isinstance(blocker_doc, dict) else None
        if blockers:
            existing = merged.get(metric_key) or []
            if not isinstance(existing, list):
                existing = [existing]
            merged[metric_key] = [*existing, *list(blockers if isinstance(blockers, list) else [blockers])]

    contracts_doc = _load_json_object(base / "EVIDENCE_CONTRACTS.json")
    contracts = contracts_doc.get("contracts", []) if isinstance(contracts_doc, dict) else []
    if isinstance(contracts, list) and contracts:
        ready = sum(1 for c in contracts if isinstance(c, dict) and (c.get("ready_for_decision") or c.get("decision_status") in {"CONFIRMED", "CONFIRMED_IMPACT", "READY_FOR_DECISION"}))
        executed_contracts = sum(1 for c in contracts if isinstance(c, dict) and (c.get("execution_id") or any(isinstance(a, dict) and a.get("executed_check") for a in c.get("attempts", []) or [])))
        if ready:
            merged["evidence_ready_count"] = max(_int(merged.get("evidence_ready_count")), ready)
        if executed_contracts:
            merged["requests_executed"] = max(_int(merged.get("requests_executed")), executed_contracts)

    decision_file = Path(decisions_path) if decisions_path else base / "FINAL_DECISIONS.json"
    decisions_doc = _load_json_any(decision_file)
    decisions = decisions_doc.get("items", []) if isinstance(decisions_doc, dict) else decisions_doc if isinstance(decisions_doc, list) else []
    if isinstance(decisions, list) and decisions:
        file_counts = status_counts_to_counter_metrics(decisions)
        for key, value in file_counts.items():
            if value:
                merged[key] = max(_int(merged.get(key)), value)
        merged["candidate_count"] = max(_int(merged.get("candidate_count")), len(decisions))

    return merged


def _load_json_object(path: Path) -> dict[str, Any]:
    data = _load_json_any(path)
    return data if isinstance(data, dict) else {}


def _load_json_any(path: Path) -> Any:
    try:
        if not path or not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def counters_from_metrics(metrics: dict[str, Any]) -> OperatorCounters:
    confirmed_impact = _int(metrics.get("confirmed_impact", metrics.get("confirmed_impact_count", metrics.get("confirmed_count", metrics.get("orchestrator_confirmed_count", 0)))))
    confirmed_proof = _int(metrics.get("confirmed_proof", metrics.get("confirmed_proof_count", metrics.get("report_ready_count", metrics.get("confirmed_strict_count", 0)))))
    refuted = _int(metrics.get("refuted_count", metrics.get("orchestrator_refuted_count", 0)))
    inconclusive = _int(metrics.get("inconclusive_count", metrics.get("orchestrator_inconclusive_count", 0)))
    blocked = _int(metrics.get("blocked_count", metrics.get("orchestrator_blocked_count", 0)))
    executed = _int(metrics.get("requests_executed", metrics.get("orchestrator_requests_executed", 0)))
    confirmed = min(confirmed_impact, confirmed_proof) if confirmed_proof else confirmed_impact
    candidates = _int(
        metrics.get(
            "candidate_count",
            metrics.get("scheduled_hypothesis_count", 0) + metrics.get("engine_generated_hypothesis_count", 0),
        )
    )
    replay = _float(metrics.get("replay_stability", metrics.get("orchestrator_replay_stability", 0.0)))
    noise = _float(metrics.get("noise_ratio", metrics.get("quality_gate_noise_ratio", 0.0)))
    guard = _int(metrics.get("false_confirm_guard_triggered", metrics.get("orchestrator_false_confirm_guard_triggered", 0)))
    false_positive_guard = bool(metrics.get("false_positive_guard", guard))
    production_ready = bool(metrics.get("production_ready", False))
    execution_success = _float(metrics.get("execution_success", metrics.get("orchestrator_execution_success", 0.0)))
    refuted_accuracy = _float(metrics.get("refuted_accuracy", metrics.get("orchestrator_refuted_accuracy", 0.0)))
    return OperatorCounters(
        candidates=candidates,
        executed=executed,
        confirmed=confirmed,
        confirmed_impact=confirmed_impact,
        confirmed_proof=confirmed_proof,
        refuted=refuted,
        inconclusive=inconclusive,
        blocked=blocked,
        replay_stability=round(replay, 4),
        noise_ratio=round(noise, 4),
        false_confirm_guard_triggered=guard,
        false_positive_guard=false_positive_guard,
        production_ready=production_ready,
        execution_success=round(execution_success, 4),
        refuted_accuracy=round(refuted_accuracy, 4),
    )


def warnings_from_metrics(metrics: dict[str, Any], counters: OperatorCounters) -> list[OperatorWarning]:
    warnings: list[OperatorWarning] = []
    raw_warnings = metrics.get("operator_warnings", []) or []
    for item in raw_warnings:
        warnings.append(OperatorWarning(code=_normalize_code(str(item)), message=str(item)))
    if counters.confirmed == 0:
        warnings.append(OperatorWarning("ZERO_CONFIRMED", "0 confirmed findings. This is not a successful hunt signal; no vulnerability passed final verification."))
    if counters.executed == 0:
        warnings.append(OperatorWarning("EXECUTOR_EXECUTED_ZERO", "Executor executed 0 tasks; reports must be treated as blocked/inconclusive."))
    if counters.replay_stability and counters.replay_stability < 0.80:
        warnings.append(OperatorWarning("LOW_REPLAY_STABILITY", f"Replay stability below threshold: {counters.replay_stability:.2f}."))
    if counters.noise_ratio and counters.noise_ratio > 0.50:
        warnings.append(OperatorWarning("HIGH_NOISE_RATIO", f"Noise ratio is high: {counters.noise_ratio:.2f}."))
    if counters.false_confirm_guard_triggered or counters.false_positive_guard:
        warnings.append(OperatorWarning("FALSE_POSITIVE_GUARD", "False-positive guard triggered; at least one candidate was prevented from becoming CONFIRMED."))
    if not counters.production_ready:
        warnings.append(OperatorWarning("NOT_PRODUCTION_READY", "Run is not production-ready; review confirmed/refuted evidence, replay stability, and blockers."))
    if counters.execution_success and counters.execution_success < 0.50:
        warnings.append(OperatorWarning("LOW_EXECUTION_SUCCESS", f"Execution success below threshold: {counters.execution_success:.2f}."))
    if counters.refuted_accuracy and counters.refuted_accuracy < 0.90:
        warnings.append(OperatorWarning("LOW_REFUTED_ACCURACY", f"Refuted accuracy below threshold: {counters.refuted_accuracy:.2f}."))
    return _dedupe_warnings(warnings)




def final_quality_status(metrics: dict[str, Any], counters: OperatorCounters, warnings: list[OperatorWarning], pipeline_status: str = "UNKNOWN") -> str:
    """Return the honest operator run status.

    This is reporting/quality-gate logic, not a new runtime layer.  It makes the
    final summary reflect what the already-produced artifacts say:
    PRODUCTION_READY, HUNT_SUCCESS_WITH_WARNINGS, FOUND_BUT_REPORTING_BROKEN,
    or NOT_READY.
    """
    warning_codes = {w.code for w in warnings}
    has_replay_blocker = _has_replay_blocker(metrics, warnings)
    has_counter_break = counters.confirmed > 0 and (
        counters.executed == 0
        or bool(metrics.get("counter_mismatch"))
        or bool(metrics.get("summary_counter_mismatch"))
        or "EXECUTOR_EXECUTED_ZERO" in warning_codes
    )
    if counters.confirmed > 0:
        if has_counter_break or has_replay_blocker:
            return "FOUND_BUT_REPORTING_BROKEN"
        if counters.production_ready and not warning_codes:
            return "PRODUCTION_READY"
        return "HUNT_SUCCESS_WITH_WARNINGS"
    return "NOT_READY"


def _has_replay_blocker(metrics: dict[str, Any], warnings: list[OperatorWarning]) -> bool:
    needles = ("replay_error_pressure", "REPLAY_ERROR_PRESSURE", "replay blockers", "REPLAY_BLOCKER")
    text_parts: list[str] = []
    for key in (
        "operator_warnings",
        "runtime_blockers",
        "quality_gate_blockers",
        "post_capture_blockers",
        "post_capture_quality_blockers",
        "async_browser_stability_blockers",
    ):
        value = metrics.get(key)
        if isinstance(value, (list, tuple, set)):
            text_parts.extend(str(v) for v in value)
        elif value:
            text_parts.append(str(value))
    text_parts.extend(f"{w.code}:{w.message}" for w in warnings)
    blob = "\n".join(text_parts)
    return any(n in blob for n in needles)

def build_operator_summary(result: Any) -> OperatorSummary:
    raw_metrics = dict(getattr(result, "metrics", {}) or {})
    metrics = enrich_metrics_from_runtime_artifacts(
        raw_metrics,
        reports_dir=getattr(result, "reports_dir", ""),
        decisions_path=getattr(result, "decisions_path", ""),
    )
    counters = counters_from_metrics(metrics)
    quality_gate_status = str(metrics.get("quality_gate_status") or ("FAILED" if metrics.get("quality_gate_failed") else "PASS"))
    warnings = warnings_from_metrics(metrics, counters)
    status = final_quality_status(metrics, counters, warnings, str(getattr(result, "status", "UNKNOWN")))
    return OperatorSummary(
        status=status,
        counters=counters,
        warnings=warnings,
        reports_dir=str(getattr(result, "reports_dir", "")),
        evidence_dir=str(getattr(result, "evidence_dir", "")),
        decisions_path=str(getattr(result, "decisions_path", "")),
        quality_gate_status=quality_gate_status,
        found_impacts=load_found_impacts(getattr(result, "decisions_path", ""), metrics),
    )


def render_progress_stages(stages: list[Any]) -> str:
    lines = ["Progress stages:"]
    for stage in stages:
        name = getattr(stage, "name", str(stage))
        status = getattr(stage, "status", "UNKNOWN")
        icon = "[OK]" if status == "OK" else "!"
        lines.append(f"  {icon} {name}: {status}")
    return "\n".join(lines)


def render_live_counters(counters: OperatorCounters) -> str:
    return (
        "Live counters:\n"
        f"  candidates={counters.candidates} executed={counters.executed} "
        f"confirmed_impact={counters.confirmed_impact} confirmed_proof={counters.confirmed_proof} "
        f"confirmed={counters.confirmed} refuted={counters.refuted} "
        f"inconclusive={counters.inconclusive} blocked={counters.blocked}\n"
        f"  replay_stability={counters.replay_stability:.2f} execution_success={counters.execution_success:.2f} "
        f"refuted_accuracy={counters.refuted_accuracy:.2f}\n"
        f"  noise_ratio={counters.noise_ratio:.2f} false_positive_guard={counters.false_positive_guard} "
        f"production_ready={counters.production_ready}"
    )


def render_final_summary(summary: OperatorSummary) -> str:
    lines = [
        "ALISX operator summary",
        f"status={summary.status} quality_gate={summary.quality_gate_status}",
        render_live_counters(summary.counters),
    ]
    if summary.found_impacts:
        lines.append(render_found_impacts(summary.found_impacts))
    if summary.warnings:
        lines.append("Warnings:")
        lines.extend([f"  - [{warning.severity.upper()}] {warning.code}: {warning.message}" for warning in summary.warnings])
    lines.extend([
        "Outputs:",
        f"  reports={summary.reports_dir}",
        f"  evidence={summary.evidence_dir}",
        f"  decisions={summary.decisions_path}",
    ])
    if summary.counters.confirmed == 0:
        lines.append("Result: 0 CONFIRMED. No confirmed vulnerability report was produced.")
    elif summary.counters.confirmed_impact and summary.counters.confirmed_proof == 0:
        lines.append("Result: impact found, but formal report proof still needs more evidence.")
    return "\n".join(lines)


def write_operator_summary(reports_dir: str | Path, summary: OperatorSummary, stages: list[Any] | None = None) -> Path:
    path = Path(reports_dir) / "operator_summary.md"
    lines = ["# Operator Summary", "", f"Status: **{summary.status}**", f"Quality gate: **{summary.quality_gate_status}**", ""]
    lines += ["## Counters", ""]
    for key, value in summary.counters.to_dict().items():
        lines.append(f"- `{key}`: {value}")
    if summary.counters.confirmed == 0:
        lines += ["", "**0 confirmed findings. This is not a success signal.**"]
    elif summary.counters.confirmed_impact and summary.counters.confirmed_proof == 0:
        lines += ["", "**Confirmed impact found. Reporting proof still needs more evidence.**"]
    if summary.found_impacts:
        lines += ["", "## FOUND IMPACT", ""]
        lines.extend(_render_found_impact_markdown_lines(summary.found_impacts))
    if summary.warnings:
        lines += ["", "## Warnings", ""]
        for warning in summary.warnings:
            lines.append(f"- **{warning.code}** ({warning.severity}): {warning.message}")
    if stages:
        lines += ["", "## Progress Stages", ""]
        for stage in stages:
            lines.append(f"- `{getattr(stage, 'name', stage)}`: {getattr(stage, 'status', 'UNKNOWN')}")
    lines += ["", "## Links", "", f"- Reports: `{summary.reports_dir}`", f"- Evidence: `{summary.evidence_dir}`", f"- Decisions: `{summary.decisions_path}`"]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def status_counts_to_counter_metrics(decisions: list[Any]) -> dict[str, int]:
    counts = {
        "confirmed_count": 0,
        "confirmed_impact": 0,
        "confirmed_impact_count": 0,
        "confirmed_proof": 0,
        "confirmed_proof_count": 0,
        "refuted_count": 0,
        "inconclusive_count": 0,
        "blocked_count": 0,
    }
    for decision in decisions:
        as_mapping = decision.to_dict() if hasattr(decision, "to_dict") else dict(decision) if isinstance(decision, dict) else {}
        status = str(getattr(getattr(decision, "status", None), "value", getattr(decision, "status", as_mapping.get("status", ""))) or as_mapping.get("status", ""))
        offensive = str(getattr(decision, "offensive_verdict", "") or as_mapping.get("offensive_verdict", "")).upper()
        reporting = str(getattr(decision, "reporting_verdict", "") or as_mapping.get("reporting_verdict", "")).upper()
        # CONFIRMED_HIGH_CONFIDENCE is a real offensive impact signal, but not
        # yet a public/report-ready proof package.  The old counter only used
        # is_reportable_confirmed(), so polygon runs could show FOUND IMPACT in
        # the report while the terminal still printed confirmed=0.  That made a
        # successful impact look like total failure and hid the real next task:
        # proof/readback hardening.
        if offensive == "CONFIRMED" or status in {FinalStatus.CONFIRMED.value, FinalStatus.CONFIRMED_HIGH_CONFIDENCE.value}:
            counts["confirmed_count"] += 1
            counts["confirmed_impact"] += 1
            counts["confirmed_impact_count"] += 1
        if reporting == "REPORT_READY" or status == FinalStatus.CONFIRMED.value:
            counts["confirmed_proof"] += 1
            counts["confirmed_proof_count"] += 1
        if status == FinalStatus.REFUTED.value:
            counts["refuted_count"] += 1
        elif status == FinalStatus.INCONCLUSIVE.value:
            counts["inconclusive_count"] += 1
        elif status in {FinalStatus.BLOCKED_BY_SCOPE.value, FinalStatus.BLOCKED_BY_SAFETY.value}:
            counts["blocked_count"] += 1
    return counts


def _int(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def _float(value: Any) -> float:
    try:
        return float(value)
    except Exception:
        return 0.0


def _normalize_code(value: str) -> str:
    return value.upper().replace(" ", "_").replace(":", "_")[:64]


def _dedupe_warnings(warnings: list[OperatorWarning]) -> list[OperatorWarning]:
    seen: set[str] = set()
    deduped: list[OperatorWarning] = []
    for warning in warnings:
        key = f"{warning.code}:{warning.message}"
        if key not in seen:
            seen.add(key)
            deduped.append(warning)
    return deduped


def render_found_impacts(impacts: list[FoundImpact]) -> str:
    if not impacts:
        return ""
    return "\n".join(["FOUND IMPACT:", *_render_found_impact_markdown_lines(impacts, bullet="- ")])


def _render_found_impact_markdown_lines(impacts: list[FoundImpact], *, bullet: str = "- ") -> list[str]:
    lines: list[str] = []
    for impact in impacts[:10]:
        title = impact.title or "Confirmed access-control impact"
        lines.append(f"{bullet}{title}")
        if impact.victim_object_id:
            lines.append(f"{bullet}victim object: {impact.victim_object_id}")
        if impact.body_marker:
            lines.append(f"{bullet}marker observed: {impact.body_marker}")
        if impact.status_code:
            lines.append(f"{bullet}status code: {impact.status_code}")
        lines.append(f"{bullet}live replay: {'success' if impact.live_replay else 'not observed'}")
        if impact.verdict:
            lines.append(f"{bullet}verdict: {impact.verdict}")
        if impact.report_readiness:
            lines.append(f"{bullet}report readiness: {impact.report_readiness}")
        if impact.response_hash:
            lines.append(f"{bullet}response hash: {impact.response_hash}")
        if impact.reason:
            lines.append(f"{bullet}reason: {impact.reason}")
    return lines


def load_found_impacts(decisions_path: str | Path, metrics: dict[str, Any] | None = None) -> list[FoundImpact]:
    metric_impacts = (metrics or {}).get("found_impacts") or (metrics or {}).get("operator_found_impacts")
    if isinstance(metric_impacts, list) and metric_impacts:
        return [_impact_from_mapping(item) for item in metric_impacts if isinstance(item, dict) and is_reportable_confirmed(item)]
    path = Path(decisions_path) if decisions_path else Path()
    if not path or not path.exists() or not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    decisions = raw if isinstance(raw, list) else raw.get("decisions", []) if isinstance(raw, dict) else []
    impacts: list[FoundImpact] = []
    for decision in decisions:
        if not isinstance(decision, dict):
            continue
        status = str(decision.get("status") or "").upper()
        offensive = str(decision.get("offensive_verdict") or "").upper()
        if not is_reportable_confirmed(decision):
            continue
        impacts.append(_impact_from_decision(decision))
    return impacts


def _impact_from_mapping(item: dict[str, Any]) -> FoundImpact:
    return FoundImpact(
        title=str(item.get("title") or item.get("impact") or "Confirmed impact"),
        victim_object_id=str(item.get("victim_object_id") or ""),
        body_marker=str(item.get("body_marker") or item.get("marker") or ""),
        status_code=str(item.get("status_code") or ""),
        live_replay=bool(item.get("live_replay") or item.get("live_executed")),
        verdict=str(item.get("verdict") or item.get("status") or classify_mapping(item).value),
        report_readiness=str(item.get("report_readiness") or item.get("reporting_verdict") or ""),
        reason=str(item.get("reason") or ""),
        response_hash=str(item.get("response_hash") or item.get("body_hash") or ""),
        attacker_auth_context=str(item.get("attacker_auth_context") or ""),
    )


def _impact_from_decision(decision: dict[str, Any]) -> FoundImpact:
    corpus = [decision, decision.get("metadata"), decision.get("attempts"), decision.get("evidence_refs")]
    marker = _first_match(corpus, ("FLAG{", "victim", "private", "secret"))
    title = _title_from_decision(decision, marker)
    reporting = str(decision.get("reporting_verdict") or "")
    readiness = "report ready" if reporting == "REPORT_READY" else "needs replay/baseline/cross-account package"
    stage = classify_mapping(decision)
    return FoundImpact(
        title=title,
        victim_object_id=_extract_victim_object(corpus),
        body_marker=marker,
        status_code=_find_value(corpus, ("status_code",)),
        live_replay=_truthy_any(corpus, ("live_executed", "stable", "executed")),
        verdict="CONFIRMED_IMPACT" if stage.value == "CONFIRMED" and str(decision.get("status") or "").upper() == FinalStatus.CONFIRMED_HIGH_CONFIDENCE.value else stage.value,
        report_readiness=readiness,
        reason=str(decision.get("reason") or ""),
        response_hash=_find_value(corpus, ("response_hash", "body_hash", "body_sha256", "hash")),
        attacker_auth_context=_find_value(corpus, ("attacker_auth_context", "auth_context_id")),
    )


def _title_from_decision(decision: dict[str, Any], marker: str) -> str:
    raw = str(decision.get("impact") or decision.get("title") or "").strip()
    if raw:
        return raw
    text = json.dumps(decision, ensure_ascii=False, default=str).lower()
    if "graphql" in text and ("batch" in text or "nodes" in text):
        return "GraphQL batch node auth confusion"
    if "bola" in text or "idor" in text:
        return "IDOR/BOLA authorization bypass"
    if "auth" in text:
        return "Authorization bypass impact"
    return "Attacker accessed victim private data" if marker else "Confirmed access-control impact"


def _extract_victim_object(corpus: Any) -> str:
    value = _find_value(corpus, ("victim_object_id", "victim_id", "object_id"))
    if value:
        return value
    text = json.dumps(corpus, ensure_ascii=False, default=str)[:200000]
    import re
    match = re.search(r"Project:\d+|Wallet:\d+|Account:\d+|User:\d+|Customer:\d+", text)
    return match.group(0) if match else ""


def _find_value(corpus: Any, keys: tuple[str, ...]) -> str:
    for node in _walk(corpus):
        if isinstance(node, dict):
            for key in keys:
                value = node.get(key)
                if value not in (None, "", [], {}):
                    return str(value)
    return ""


def _first_match(corpus: Any, needles: tuple[str, ...]) -> str:
    text = json.dumps(corpus, ensure_ascii=False, default=str)[:200000]
    lowered = text.lower()
    for needle in needles:
        idx = lowered.find(needle.lower())
        if idx >= 0:
            start = max(0, idx - 60)
            end = min(len(text), idx + 120)
            return text[start:end].replace("\n", " ")
    return ""


def _truthy_any(corpus: Any, keys: tuple[str, ...]) -> bool:
    for node in _walk(corpus):
        if isinstance(node, dict):
            for key in keys:
                value = node.get(key)
                if value is True:
                    return True
                if isinstance(value, str) and value.strip().lower() in {"true", "yes", "1", "executed", "success"}:
                    return True
    return False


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
