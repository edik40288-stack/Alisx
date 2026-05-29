from __future__ import annotations

"""Compatibility redirects for retired ALISX mini-verifier/report commands.

Legacy commands remain callable so old operator muscle memory does not break,
but they no longer execute duplicate verifier/proof/report paths. They run the
canonical unified pipeline and make the deprecation explicit in stdout.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DeprecatedModule:
    name: str
    old_role: str
    replacement: str
    note: str


DEPRECATED_MODULES: tuple[DeprecatedModule, ...] = (
    DeprecatedModule("active_verify", "standalone verifier", "alisx.verification.orchestrator + alisx.decisions.DecisionEngine", "Legacy evidence/hypothesis source only; not a final decision source."),
    DeprecatedModule("wide_hunter", "primary hunter/verifier", "hypothesis generation inside unified pipeline", "May suggest candidates only; cannot confirm findings."),
    DeprecatedModule("precision_hunter", "primary hunter/verifier", "hypothesis generation inside unified pipeline", "May suggest candidates only; cannot confirm findings."),
    DeprecatedModule("novice_triage", "triage report", "operator_summary.md + inconclusive_queue.md", "Educational triage only; cannot create vulnerabilities."),
    DeprecatedModule("logic_fusion", "decision synthesis", "state_capability_graph + verification orchestrator", "Hypothesis source only; forbidden as decision source."),
    DeprecatedModule("final_chain_synthesizer", "decision synthesis", "verification orchestrator + DecisionEngine", "Chain synthesis cannot emit CONFIRMED."),
    DeprecatedModule("true_confirmed_verifier", "external final verifier", "alisx.decisions.DecisionEngine", "Retired as a final judge; legacy facts may be imported as evidence hints."),
    DeprecatedModule("proof_convergence_engine", "proof-ready promotion", "DecisionContract + DecisionEngine", "Can converge proof threads but cannot mark CONFIRMED."),
    DeprecatedModule("ownership_proof_engine", "ownership proof verdicts", "authorization engine + DecisionEngine", "Ownership signals become evidence, not final decisions."),
    DeprecatedModule("full_auto", "alternate canonical run", "alisx unified --profile ...", "Redirected to unified pipeline for canonical runs."),
    DeprecatedModule("auto_attack", "alternate executor", "UnifiedExecutor", "Retired from canonical run; direct requests must pass SafetyGate."),
    DeprecatedModule("reporter/super_operator/production_readiness", "final report writers", "alisx.reporting.report_builder", "Reports are built only from FINAL_DECISIONS.json."),
)


def deprecated_module_map() -> list[dict[str, str]]:
    return [m.__dict__.copy() for m in DEPRECATED_MODULES]


def redirect_legacy_command(args: Any, *, command_name: str | None = None):
    """Run the canonical unified pipeline instead of a retired command.

    This is intentionally conservative: legacy commands default to dry-run and
    never execute their old verifier/report writers. The canonical CLI/profile
    path remains the preferred operator interface.
    """
    from alisx.pipeline.unified_pipeline import run_unified_pipeline

    name = command_name or getattr(args, "legacy_command", None) or getattr(args, "command", None) or "legacy"
    input_dir = getattr(args, "input", None) or "data/input"
    reports_dir = getattr(args, "reports", None) or "data/reports"
    evidence_dir = getattr(args, "evidence", None) or str(Path(reports_dir).parent / "evidence")
    seed_data_dir = getattr(args, "seed_data", None) or "seed_data"
    from alisx.core.env_policy import env_target_url
    target_url = env_target_url()
    decisions_path = getattr(args, "decisions", None)

    print(f"DEPRECATED: `{name}` is retired from the canonical ALISX run.")
    print("Redirecting to: `alisx unified --profile safe-authenticated`.")
    print("Legacy output writers/verifiers are not executed; reports come from FINAL_DECISIONS.json only.")
    result = run_unified_pipeline(
        mode="dry-run",
        input_dir=input_dir,
        reports_dir=reports_dir,
        evidence_dir=evidence_dir,
        decisions_path=decisions_path,
        seed_data_dir=seed_data_dir,
        target_url=target_url,
    )
    print("ALISX unified pipeline finished (ALIS X unified pipeline finished)")
    print(f"status={result.status} stages={len(result.stages)}")
    print(f"reports={result.reports_dir}")
    print(f"evidence={result.evidence_dir}")
    print(f"decisions={result.decisions_path}")
    return result
