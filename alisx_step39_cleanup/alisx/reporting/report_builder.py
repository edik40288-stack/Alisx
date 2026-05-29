from __future__ import annotations

"""Final-decision report builder for ALISX.

This module is deliberately downstream-only: it never creates vulnerability
verdicts. It renders reports exclusively from VerificationDecision objects that
already passed the DecisionEngine contract.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from alisx.core.decision_contract import EvidenceRef, FinalStatus, FindingCandidate, VerificationDecision, confirmed_missing_requirements
from alisx.core.verification_stage import VerificationStage, classify_decision
from alisx.core.evidence_store import redact_mapping, redact_text


PUBLIC_REPORT_FILES = (
    "operator_summary.md",
    "confirmed_findings.md",
    "refuted_findings.md",
    "inconclusive_queue.md",
    "evidence_index.json",
    "metrics.json",
    "coverage_matrix.md",
    "FINAL_DECISIONS.json",
)


@dataclass(frozen=True)
class ReportBuildResult:
    reports_dir: str
    files: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"reports_dir": self.reports_dir, "files": list(self.files), "metrics": dict(self.metrics), "errors": list(self.errors)}


class ReportBuilder:
    """Build honest operator reports from final decisions only."""

    def __init__(self, reports_dir: str | Path = "data/reports") -> None:
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def build(
        self,
        *,
        decisions: Iterable[VerificationDecision],
        candidates: Iterable[FindingCandidate] | None = None,
        evidence_dir: str | Path | None = None,
        run_id: str = "unknown",
        pipeline_metrics: dict[str, Any] | None = None,
        errors: Iterable[str] | None = None,
    ) -> ReportBuildResult:
        decision_list = list(decisions or [])
        candidate_map = {c.candidate_id: c for c in (candidates or [])}
        build_errors = list(errors or [])
        confirmed, refuted, inconclusive, blocked, errored = self._partition(decision_list)
        stage_counts = self._stage_counts(decision_list)

        # Enforce the report contract even if a future caller bypasses the
        # dataclass constructor or mutates decisions after creation.
        unsafe_confirmed = [d for d in confirmed if confirmed_missing_requirements(d)]
        if unsafe_confirmed:
            ids = ", ".join(d.candidate_id for d in unsafe_confirmed)
            raise ValueError(f"confirmed report refused: missing evidence/contract fields for {ids}")
        incomplete_refuted = [d for d in refuted if not str(d.reason or "").strip() or not d.evidence_refs]
        if incomplete_refuted:
            build_errors.append(
                "REFUTED decisions missing reason/evidence were retained with decision-record evidence markers: "
                + ", ".join(d.candidate_id for d in incomplete_refuted)
            )

        evidence_index = self._build_evidence_index(decision_list, evidence_dir=evidence_dir)
        metrics = self._build_metrics(
            decision_list,
            confirmed=confirmed,
            refuted=refuted,
            inconclusive=inconclusive,
            blocked=blocked,
            errored=errored,
            pipeline_metrics=pipeline_metrics or {},
            evidence_index=evidence_index,
            stage_counts=stage_counts,
        )
        final_decisions = [self._decision_public_dict(d) for d in decision_list]

        files: list[str] = []
        files.append(self._write_json("FINAL_DECISIONS.json", final_decisions))
        files.append(self._write_json("evidence_index.json", evidence_index))
        files.append(self._write_json("metrics.json", metrics))
        files.append(self._write_text("operator_summary.md", self._operator_summary(run_id, metrics, build_errors)))
        files.append(self._write_text("confirmed_findings.md", self._confirmed_report(confirmed, candidate_map)))
        files.append(self._write_text("refuted_findings.md", self._refuted_report(refuted, candidate_map)))
        files.append(self._write_text("inconclusive_queue.md", self._inconclusive_report([*inconclusive, *blocked, *errored], candidate_map)))
        files.append(self._write_text("coverage_matrix.md", self._coverage_matrix(decision_list, candidate_map)))

        return ReportBuildResult(reports_dir=str(self.reports_dir), files=files, metrics=metrics, errors=build_errors)

    def _partition(self, decisions: list[VerificationDecision]) -> tuple[list[VerificationDecision], list[VerificationDecision], list[VerificationDecision], list[VerificationDecision], list[VerificationDecision]]:
        confirmed = [d for d in decisions if d.status in {FinalStatus.CONFIRMED, FinalStatus.CONFIRMED_HIGH_CONFIDENCE}]
        refuted = [d for d in decisions if d.status == FinalStatus.REFUTED]
        inconclusive = [d for d in decisions if d.status == FinalStatus.INCONCLUSIVE]
        blocked = [d for d in decisions if d.status in {FinalStatus.BLOCKED_BY_SCOPE, FinalStatus.BLOCKED_BY_SAFETY}]
        errored = [d for d in decisions if d.status == FinalStatus.ERROR]
        return confirmed, refuted, inconclusive, blocked, errored

    def _stage_counts(self, decisions: list[VerificationDecision]) -> dict[str, int]:
        counts = {stage.value: 0 for stage in VerificationStage}
        for decision in decisions:
            counts[classify_decision(decision).value] += 1
        return counts

    def _build_metrics(self, decisions: list[VerificationDecision], *, confirmed: list[VerificationDecision], refuted: list[VerificationDecision], inconclusive: list[VerificationDecision], blocked: list[VerificationDecision], errored: list[VerificationDecision], pipeline_metrics: dict[str, Any], evidence_index: list[dict[str, Any]], stage_counts: dict[str, int]) -> dict[str, Any]:
        executed_count = sum(1 for d in decisions if classify_decision(d) in {VerificationStage.EXECUTED, VerificationStage.READBACK_VERIFIED, VerificationStage.CONFIRMED})
        readback_count = sum(1 for d in decisions if classify_decision(d) in {VerificationStage.READBACK_VERIFIED, VerificationStage.CONFIRMED})
        return {
            "confirmed_count": len(confirmed),
            "verification_stage_counts": stage_counts,
            "ready_to_execute_count": stage_counts.get(VerificationStage.READY_TO_EXECUTE.value, 0),
            "executed_stage_count": executed_count,
            "readback_verified_count": readback_count,
            "refuted_count": len(refuted),
            "inconclusive_count": len(inconclusive),
            "blocked_count": len(blocked),
            "error_count": len(errored),
            "decision_count": len(decisions),
            "evidence_ref_count": len(evidence_index),
            "confirmed_without_evidence_refs": sum(1 for d in confirmed if not d.evidence_refs),
            "zero_confirmed_is_success": False,
            "candidates": int(pipeline_metrics.get("candidates", pipeline_metrics.get("candidate_count", len(decisions))) or 0),
            "executed": int(pipeline_metrics.get("executed", pipeline_metrics.get("requests_executed", executed_count)) or 0),
            "replay_stability": float(pipeline_metrics.get("replay_stability", 0.0) or 0.0),
            "false_positive_guard": bool(pipeline_metrics.get("false_positive_guard", pipeline_metrics.get("false_confirm_guard_triggered", False))),
            "production_ready": bool(pipeline_metrics.get("production_ready", bool(confirmed) and not errored and not blocked)),
            "report_builder": "alisx.reporting.report_builder.ReportBuilder",
            "honest_scale": [stage.value for stage in VerificationStage],
            "pipeline_metrics": dict(pipeline_metrics),
        }

    def _build_evidence_index(self, decisions: list[VerificationDecision], *, evidence_dir: str | Path | None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        for decision in decisions:
            for ref in decision.evidence_refs:
                if ref.ref_id in seen:
                    continue
                seen.add(ref.ref_id)
                row = self._evidence_ref_public_dict(ref)
                row["decision_ids"] = [d.candidate_id for d in decisions if any(r.ref_id == ref.ref_id for r in d.evidence_refs)]
                if evidence_dir and ref.path:
                    row["public_path_hint"] = self._safe_public_path(ref.path, evidence_dir)
                rows.append(row)
        return sorted(rows, key=lambda r: r.get("ref_id", ""))

    def _decision_public_dict(self, decision: VerificationDecision) -> dict[str, Any]:
        data = decision.to_dict()
        data["evidence_refs"] = [self._evidence_ref_public_dict(ref) for ref in decision.evidence_refs]
        data["attempts"] = [self._attempt_public_dict(a) for a in decision.attempts]
        data["verification_stage"] = classify_decision(decision).value
        data["metadata"] = redact_mapping(data.get("metadata") or {})
        return data

    def _attempt_public_dict(self, attempt: Any) -> dict[str, Any]:
        data = attempt.to_dict() if hasattr(attempt, "to_dict") else dict(attempt)
        data["evidence_refs"] = [self._evidence_ref_public_dict(EvidenceRef(**ref) if isinstance(ref, dict) else ref) for ref in data.get("evidence_refs", [])]
        data["details"] = redact_mapping(data.get("details") or {})
        return data

    def _evidence_ref_public_dict(self, ref: EvidenceRef) -> dict[str, Any]:
        data = ref.to_dict() if hasattr(ref, "to_dict") else dict(ref)
        data.pop("full_local_body_path", None)
        data["path"] = self._public_evidence_path(data.get("path"))
        data["metadata"] = redact_mapping(data.get("metadata") or {})
        data["private"] = bool(data.get("private", False))
        if data["private"]:
            data["path"] = None
            # Private evidence may contain full local bodies, tokens, cookies, or
            # operator-only samples. Public reports should expose only the ref id
            # and a retention note, never private metadata fields.
            data["metadata"] = {"public_note": "private evidence retained locally only"}
        return data

    def _safe_public_path(self, path: str, evidence_dir: str | Path) -> str | None:
        try:
            p = Path(path)
            root = Path(evidence_dir)
            if "private" in p.parts:
                return None
            return str(p.relative_to(root)) if p.is_absolute() else str(p)
        except Exception:
            return None

    def _public_evidence_path(self, path: str | None) -> str | None:
        if not path:
            return None
        p = Path(str(path))
        if "private" in p.parts:
            return None
        return str(path)

    def _operator_summary(self, run_id: str, metrics: dict[str, Any], errors: list[str]) -> str:
        lines = [
            "# ALISX Operator Summary",
            "",
            f"Run: `{run_id}`",
            "",
            "## Honest verification scale",
            "- SUSPECT → READY_TO_EXECUTE → EXECUTED → READBACK_VERIFIED → CONFIRMED",
            "- Reports never label `FOUND IMPACT` unless execution and readback evidence exist.",
            "",
            "## Final decision counts",
            f"- CONFIRMED: **{metrics['confirmed_count']}**",
            f"- REFUTED: **{metrics['refuted_count']}**",
            f"- INCONCLUSIVE: **{metrics['inconclusive_count']}**",
            f"- BLOCKED: **{metrics['blocked_count']}**",
            f"- ERROR: **{metrics['error_count']}**",
            "",
            "## Operator health",
            f"- candidates: **{metrics.get('candidates', metrics['decision_count'])}**",
            f"- executed: **{metrics.get('executed', 0)}**",
            f"- replay stability: **{metrics.get('replay_stability', 0.0):.2f}**",
            f"- false positive guard: **{metrics.get('false_positive_guard', False)}**",
            f"- production_ready: **{metrics.get('production_ready', False)}**",
            "",
        ]
        if metrics["confirmed_count"] == 0:
            lines.extend([
                "## Important note",
                "0 confirmed findings is not a success signal. It means no candidate satisfied the strict executable verification and evidence contract.",
                "",
            ])
        lines.extend([
            "## Report contract",
            "- Only DecisionEngine `CONFIRMED` decisions with execution + readback evidence appear in `confirmed_findings.md`.",
            "- `INCONCLUSIVE` is never labelled as a vulnerability.",
            "- `REFUTED` is preserved as negative verification evidence.",
            "- Private evidence is retained locally and omitted from public report bodies.",
            "",
        ])
        if errors:
            lines.append("## Pipeline/report errors")
            lines.extend(f"- {redact_text(error)}" for error in errors)
            lines.append("")
        return "\n".join(lines)

    def _confirmed_report(self, decisions: list[VerificationDecision], candidates: dict[str, FindingCandidate]) -> str:
        lines = ["# Confirmed Findings", ""]
        if not decisions:
            lines.append("No confirmed vulnerabilities. This is not proof that the target is clean; it only means no strict proof condition passed.")
            return "\n".join(lines)
        for idx, decision in enumerate(decisions, 1):
            candidate = candidates.get(decision.candidate_id)
            title = self._finding_title(decision, candidate)
            lines.extend([
                f"## {idx}. {title}",
                "",
                "### Finding summary",
                f"- Title: {title}",
                f"- Class: `{self._class_label(candidate, decision)}`",
                f"- Endpoint: `{self._endpoint_label(candidate, decision)}`",
                f"- Status: `{decision.status.value}`",
                f"- Verification stage: `{classify_decision(decision).value}`",
                f"- Executed: `{decision.executed_check}`",
                f"- Impact: {redact_text(decision.impact or (candidate.impact if candidate else ''))}",
                f"- Repeatability: `{decision.reproducibility}`",
                f"- Safety note: `{decision.safety_classification}`",
                "",
                "### Steps to reproduce",
                *self._steps(decision),
                "",
                "### Expected",
                self._expected_text(decision, candidate),
                "",
                "### Actual",
                self._actual_text(decision, candidate),
                "",
                "### Evidence refs",
                *self._evidence_lines(decision),
                "",
                "### Request summary",
                self._request_summary(decision, candidate),
                "",
                "### Response marker",
                self._response_marker(decision, candidate),
                "",
                "### Why not false positive",
                self._why_not_false_positive(decision, candidate),
                "",
                "### Remediation",
                self._remediation(candidate, decision),
                "",
            ])
        return "\n".join(lines)

    def _refuted_report(self, decisions: list[VerificationDecision], candidates: dict[str, FindingCandidate]) -> str:
        lines = ["# Refuted Findings", "", "These are negative verifications. They are retained to reduce duplicate work and preserve auditability.", ""]
        if not decisions:
            lines.append("No refuted candidates recorded.")
            return "\n".join(lines)
        for decision in decisions:
            lines.extend([
                f"## {self._finding_title(decision, candidates.get(decision.candidate_id))}",
                f"- Candidate: `{decision.candidate_id}`",
                f"- Reason: {redact_text(decision.reason)}",
                f"- Evidence refs: {self._negative_evidence_label(decision)}",
                "",
            ])
        return "\n".join(lines)

    def _negative_evidence_label(self, decision: VerificationDecision) -> str:
        if decision.evidence_refs:
            return ", ".join("`" + r.ref_id + "`" for r in decision.evidence_refs)
        return f"`decision_record:{decision.candidate_id}`"

    def _inconclusive_report(self, decisions: list[VerificationDecision], candidates: dict[str, FindingCandidate]) -> str:
        lines = ["# Inconclusive / Blocked Queue", "", "These items are not vulnerabilities. They need more evidence, better replay, scope authorization, or manual review.", ""]
        if not decisions:
            lines.append("No inconclusive, blocked, or error decisions recorded.")
            return "\n".join(lines)
        for decision in decisions:
            lines.extend([
                f"## {self._finding_title(decision, candidates.get(decision.candidate_id))}",
                f"- Status: `{decision.status.value}`",
                f"- Verification stage: `{classify_decision(decision).value}`",
                f"- Executed: `{decision.executed_check}`",
                f"- Candidate: `{decision.candidate_id}`",
                f"- Reason: {redact_text(decision.reason)}",
                f"- Missing requirements: {', '.join(decision.missing_requirements) or 'n/a'}",
                "",
            ])
        return "\n".join(lines)

    def _coverage_matrix(self, decisions: list[VerificationDecision], candidates: dict[str, FindingCandidate]) -> str:
        lines = ["# Coverage Matrix", "", "| Candidate | Source/Class | Endpoint | Status | Evidence refs | Reason |", "|---|---|---|---|---|---|"]
        for decision in decisions:
            candidate = candidates.get(decision.candidate_id)
            reason = redact_text(decision.reason or "n/a").replace("|", "\\|")
            lines.append(
                f"| `{decision.candidate_id}` | `{self._class_label(candidate, decision)}` | `{self._endpoint_label(candidate, decision)}` | `{decision.status.value}` | {len(decision.evidence_refs)} | {reason} |"
            )
        if not decisions:
            lines.append("| n/a | n/a | n/a | n/a | 0 | n/a |")
        return "\n".join(lines)

    def _finding_title(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        raw = candidate.title if candidate and candidate.title else decision.metadata.get("title") if isinstance(decision.metadata, dict) else ""
        return redact_text(raw or f"Candidate {decision.candidate_id}")

    def _class_label(self, candidate: FindingCandidate | None, decision: VerificationDecision) -> str:
        meta = candidate.metadata if candidate else decision.metadata if isinstance(decision.metadata, dict) else {}
        if not isinstance(meta, dict):
            return "unknown"
        return str(meta.get("class") or meta.get("subclass") or meta.get("engine") or (candidate.source if candidate else "unknown"))

    def _endpoint_label(self, candidate: FindingCandidate | None, decision: VerificationDecision) -> str:
        target = candidate.target if candidate else decision.metadata.get("target", {}) if isinstance(decision.metadata, dict) else {}
        if not isinstance(target, dict):
            return "unknown"
        return redact_text(str(target.get("url") or target.get("endpoint") or target.get("path") or "unknown"))

    def _steps(self, decision: VerificationDecision) -> list[str]:
        meta = decision.metadata if isinstance(decision.metadata, dict) else {}
        provided = meta.get("steps_to_reproduce") or meta.get("reproduction_steps") or meta.get("steps")
        if isinstance(provided, list) and provided:
            return [f"{idx}. {redact_text(str(step))}" for idx, step in enumerate(provided, 1)]
        if isinstance(provided, str) and provided.strip():
            return [f"1. {redact_text(provided.strip())}"]
        if not decision.attempts:
            return ["1. Review the linked evidence refs and reproduce through the unified pipeline."]
        lines: list[str] = []
        for idx, attempt in enumerate(decision.attempts, 1):
            details = attempt.details if isinstance(attempt.details, dict) else {}
            request = details.get("request_summary") or details.get("request") or {}
            endpoint = ""
            if isinstance(request, dict):
                endpoint = str(request.get("method") or "").upper() + " " + str(request.get("url") or request.get("path") or "")
            suffix = f" against `{redact_text(endpoint.strip())}`" if endpoint.strip() else ""
            lines.append(f"{idx}. Replay `{attempt.engine}` via UnifiedExecutor{suffix}; executed={attempt.executed_check}; reproducibility=`{attempt.reproducibility}`.")
        return lines

    def _expected_text(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        value = self._metadata_value(decision, candidate, "expected", "expected_safe_result", "expected_result")
        return redact_text(str(value or "The server should deny, sanitize, or block unauthorized access to the affected capability."))

    def _actual_text(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        value = self._metadata_value(decision, candidate, "actual", "observed_result", "actual_result")
        return redact_text(str(value or decision.reason or "Unauthorized behavior was observed under controlled verification."))

    def _evidence_lines(self, decision: VerificationDecision) -> list[str]:
        if not decision.evidence_refs:
            return ["- `none`"]
        lines: list[str] = []
        for ref in decision.evidence_refs:
            kind = redact_text(str(ref.kind or "generic"))
            note = " private/local-only" if ref.private else ""
            lines.append(f"- `{ref.ref_id}` — {kind}{note}")
        return lines

    def _request_summary(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        value = self._metadata_value(decision, candidate, "request_summary", "request", "baseline_request")
        if value is None:
            # Fall back to the first attempt details so a confirmed report remains reproducible even when only attempts carry request context.
            for attempt in decision.attempts:
                details = attempt.details if isinstance(attempt.details, dict) else {}
                value = details.get("request_summary") or details.get("request") or details.get("baseline_request")
                if value is not None:
                    break
        return self._public_value(value or {"endpoint": self._endpoint_label(candidate, decision), "executor": "UnifiedExecutor"})

    def _response_marker(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        value = self._metadata_value(decision, candidate, "response_marker", "marker", "markers", "private_marker", "owner_marker")
        if value is None:
            for attempt in decision.attempts:
                details = attempt.details if isinstance(attempt.details, dict) else {}
                value = details.get("response_marker") or details.get("markers")
                if value is not None:
                    break
        return self._public_value(value or decision.reason or "confirmed marker captured in evidence refs")

    def _why_not_false_positive(self, decision: VerificationDecision, candidate: FindingCandidate | None) -> str:
        value = self._metadata_value(decision, candidate, "why_not_false_positive", "false_positive_review", "fp_review")
        if value:
            return self._public_value(value)
        class_label = self._class_label(candidate, decision)
        return redact_text(
            f"DecisionEngine accepted this {class_label} finding only after executed verification, evidence refs, impact, reproducibility, "
            "safety classification, and false-positive rule review were present."
        )

    def _metadata_value(self, decision: VerificationDecision, candidate: FindingCandidate | None, *keys: str) -> Any:
        sources: list[dict[str, Any]] = []
        if isinstance(decision.metadata, dict):
            sources.append(decision.metadata)
        if candidate and isinstance(candidate.metadata, dict):
            sources.append(candidate.metadata)
        if candidate and isinstance(candidate.target, dict):
            sources.append({"target": candidate.target, "endpoint": candidate.target.get("url") or candidate.target.get("endpoint") or candidate.target.get("path")})
        for source in sources:
            for key in keys:
                if key in source and source[key] not in (None, "", [], {}):
                    return source[key]
        return None

    def _public_value(self, value: Any) -> str:
        if isinstance(value, (dict, list, tuple)):
            return "`" + redact_text(json.dumps(redact_mapping(value) if isinstance(value, dict) else value, ensure_ascii=False, sort_keys=True, default=str)) + "`"
        return redact_text(str(value))

    def _remediation(self, candidate: FindingCandidate | None, decision: VerificationDecision) -> str:
        meta = candidate.metadata if candidate else {}
        if isinstance(meta, dict) and meta.get("remediation"):
            return redact_text(str(meta["remediation"]))
        return "Enforce server-side authorization, object ownership checks, workflow preconditions, and regression tests for the affected capability."

    def _write_json(self, name: str, payload: Any) -> str:
        path = self.reports_dir / name
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return name

    def _write_text(self, name: str, payload: str) -> str:
        path = self.reports_dir / name
        path.write_text(payload, encoding="utf-8")
        return name


def build_reports(**kwargs: Any) -> ReportBuildResult:
    reports_dir = kwargs.pop("reports_dir", "data/reports")
    return ReportBuilder(reports_dir).build(**kwargs)
