from __future__ import annotations

"""Release-quality gate for ALIS X.

This is not another orchestrator. It is a deterministic preflight/verdict layer
used by the golden pipeline and by the operator before a real capture test.
It answers one question: is the current project state safe and coherent enough
to run the canonical pipeline, and if not, exactly what is missing?
"""

import ast
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.nexus.module_registry import CANONICAL_MODULES, LEGACY_OR_EXPERIMENTAL, STAGE_ORDER, expected_reports

TRUTHY = {"1", "true", "yes", "on"}
CANONICAL_REQUIRED_MODULES = [
    "golden_pipeline.py",
    "control_brain.py",
    "unified_memory.py",
    "module_registry.py",
    "pipeline_auditor.py",
    "ai_reasoning_orchestrator.py",
    "task_runner.py",
    "safe_confirmation_boundary.py",
    "production_readiness.py",
]
CANONICAL_FORBIDDEN_STAGE_DUPLICATES = {
    "task_runner_pursuit_pass",
    "task_runner_focused_hunt_pass",
    "ownership_after_pursuit",
    "ownership_after_focused_hunt",
    "true_confirmed_after_pursuit",
    "true_confirmed_after_focused_hunt",
}


@dataclass
class GateCheck:
    name: str
    status: str
    detail: str = ""
    weight: int = 1


@dataclass
class ReleaseGateResult:
    verdict: str
    score: int
    phase: str
    checks: list[GateCheck] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)
    request_count: int = 0
    roles: dict[str, int] = field(default_factory=dict)
    generated_at: float = field(default_factory=time.time)

    @property
    def ok(self) -> bool:
        return self.verdict in {"READY_FOR_CAPTURE", "READY_FOR_GOLDEN_RUN", "READY_WITH_WARNINGS"}


def _env_true(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in TRUTHY


def _add(result: ReleaseGateResult, name: str, status: str, detail: str = "", weight: int = 1) -> None:
    result.checks.append(GateCheck(name=name, status=status, detail=detail, weight=weight))
    if status == "BLOCKER":
        result.blockers.append(f"{name}: {detail}" if detail else name)
    elif status == "WARN":
        result.warnings.append(f"{name}: {detail}" if detail else name)


def _syntax_ok(path: Path) -> tuple[bool, str]:
    try:
        ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        return True, ""
    except SyntaxError as exc:
        return False, f"{path}: {exc.msg} line={exc.lineno}"
    except Exception as exc:
        return False, f"{path}: {type(exc).__name__}: {exc}"


def build_release_gate(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    phase: str = "preflight",
    project_root: str | Path | None = None,
) -> ReleaseGateResult:
    project_root = Path(project_root) if project_root else Path(__file__).resolve().parents[2]
    input_dir = Path(input_dir); reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    result = ReleaseGateResult(verdict="UNKNOWN", score=100, phase=phase)

    nexus_dir = project_root / "alisx" / "nexus"
    required_missing = []
    for name in CANONICAL_REQUIRED_MODULES:
        if not (nexus_dir / name).exists():
            required_missing.append(name)
    if required_missing:
        _add(result, "canonical_modules_present", "BLOCKER", "missing=" + ",".join(required_missing), 25)
    else:
        _add(result, "canonical_modules_present", "OK", "all required canonical modules exist", 5)

    golden = nexus_dir / "golden_pipeline.py"
    if golden.exists():
        text = golden.read_text(encoding="utf-8", errors="ignore")
        missing_refs = [x for x in ["control_brain", "semantic_cortex", "unified_memory", "safe_confirmation_boundary", "production_readiness_final"] if x not in text]
        # Retired names are allowed in documentation/manifest metadata, but not
        # inside the executable GOLDEN_STAGE_ORDER list.
        try:
            tree = ast.parse(text)
            stage_values: list[str] = []
            for node in tree.body:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id == "GOLDEN_STAGE_ORDER" and isinstance(node.value, ast.List):
                            for elt in node.value.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    stage_values.append(elt.value)
            dup_refs = [x for x in CANONICAL_FORBIDDEN_STAGE_DUPLICATES if x in set(stage_values)]
        except Exception:
            dup_refs = []
        if missing_refs:
            _add(result, "golden_pipeline_spine", "BLOCKER", "missing canonical refs=" + ",".join(missing_refs), 20)
        elif dup_refs:
            _add(result, "golden_pipeline_spine", "BLOCKER", "retired duplicate executable stages present=" + ",".join(sorted(dup_refs)), 20)
        else:
            _add(result, "golden_pipeline_spine", "OK", "single canonical spine detected", 8)
    else:
        _add(result, "golden_pipeline_spine", "BLOCKER", "golden_pipeline.py missing", 25)

    full_auto = nexus_dir / "full_auto.py"
    if full_auto.exists() and "run_golden_pipeline" in full_auto.read_text(encoding="utf-8", errors="ignore"):
        _add(result, "full_auto_delegates_to_golden", "OK", "default full-auto delegates to golden pipeline", 6)
    else:
        _add(result, "full_auto_delegates_to_golden", "BLOCKER", "full_auto does not delegate to golden pipeline", 20)

    ai_file = nexus_dir / "ai_reasoning_orchestrator.py"
    if ai_file.exists():
        txt = ai_file.read_text(encoding="utf-8", errors="ignore")
        if "run_semantic_cortex" in txt and "SEMANTIC_CORTEX" in txt:
            _add(result, "semantic_cortex_canonical", "OK", "DeepSeek/reasoning layer is canonicalized as SEMANTIC_CORTEX", 6)
        else:
            _add(result, "semantic_cortex_canonical", "BLOCKER", "semantic cortex canonical entrypoint missing", 18)

    if len(STAGE_ORDER) != len(set(STAGE_ORDER)):
        _add(result, "stage_order_unique", "BLOCKER", "module_registry STAGE_ORDER contains duplicates", 15)
    else:
        _add(result, "stage_order_unique", "OK", f"{len(STAGE_ORDER)} canonical stages", 4)

    legacy_overlap = sorted({m.name for m in CANONICAL_MODULES} & set(LEGACY_OR_EXPERIMENTAL))
    if legacy_overlap:
        _add(result, "legacy_registry_separated", "BLOCKER", "legacy overlaps golden=" + ",".join(legacy_overlap), 12)
    else:
        _add(result, "legacy_registry_separated", "OK", "legacy modules are separated from canonical registry", 4)

    py_errors = []
    for p in (project_root / "alisx").rglob("*.py"):
        ok, detail = _syntax_ok(p)
        if not ok:
            py_errors.append(detail)
            if len(py_errors) >= 10:
                break
    if py_errors:
        _add(result, "python_syntax", "BLOCKER", "; ".join(py_errors), 30)
    else:
        _add(result, "python_syntax", "OK", "all alisx/*.py parse cleanly", 8)

    reqs = load_dir(input_dir) if input_dir.exists() else []
    result.request_count = len(reqs)
    for r in reqs:
        role = r.role.value if hasattr(r.role, "value") else str(r.role)
        result.roles[role] = result.roles.get(role, 0) + 1

    if phase in {"pre_capture", "preflight"} and result.request_count == 0:
        _add(result, "capture_dataset", "OK", "no capture yet; ready to capture, not ready for proof run", 0)
    elif result.request_count == 0:
        _add(result, "capture_dataset", "BLOCKER", "no captured requests for golden run", 20)
    else:
        roles = result.roles
        if roles.get("attacker", 0) and roles.get("victim", 0):
            _add(result, "dual_role_capture", "OK", f"attacker={roles.get('attacker',0)} victim={roles.get('victim',0)}", 8)
        else:
            _add(result, "dual_role_capture", "BLOCKER", f"missing dual roles roles={roles}", 18)

    expected = set(expected_reports())
    produced = set(p.name for p in reports_dir.glob("*.json")) if reports_dir.exists() else set()
    if produced:
        orphan = sorted([x for x in produced if x not in expected and not x.startswith(("FULL_AUTO", "PIPELINE", "GOLDEN", "CONTROL", "UNIFIED", "MODULE", "SEMANTIC"))])
        if len(orphan) > 40:
            _add(result, "report_sprawl", "WARN", f"many noncanonical json reports={len(orphan)}", 3)
        else:
            _add(result, "report_sprawl", "OK", f"noncanonical json reports={len(orphan)}", 2)
    else:
        _add(result, "report_sprawl", "OK", "no stale report sprawl detected", 1)

    if _env_true("ALISX_GOLDEN_PIPELINE", True):
        _add(result, "golden_pipeline_enabled", "OK", "ALISX_GOLDEN_PIPELINE is enabled/default", 4)
    else:
        _add(result, "golden_pipeline_enabled", "BLOCKER", "ALISX_GOLDEN_PIPELINE is disabled", 16)

    # Post-run gate must not report 100/100 when the actual golden run had
    # failed stages or post-capture quality blockers. This keeps release_gate
    # aligned with production_readiness/control_brain.
    if phase in {"post", "post_golden", "final"}:
        try:
            full = json.loads((reports_dir / "FULL_AUTO_SUMMARY.json").read_text(encoding="utf-8")) if (reports_dir / "FULL_AUTO_SUMMARY.json").exists() else {}
            failed = []
            for st in full.get("stages", []) if isinstance(full, dict) else []:
                if isinstance(st, dict) and st.get("status") not in {None, "OK", "SKIPPED_DUPLICATE"}:
                    failed.append(f"{st.get('name')}:{st.get('status')}")
            if failed:
                _add(result, "post_run_stage_errors", "BLOCKER", ",".join(failed[:10]), 30)
            else:
                _add(result, "post_run_stage_errors", "OK", "no failed golden stages", 8)
        except Exception as exc:
            _add(result, "post_run_stage_errors", "WARN", f"could not inspect FULL_AUTO_SUMMARY: {type(exc).__name__}", 4)
        try:
            pcq = json.loads((reports_dir / "POST_CAPTURE_QUALITY_GATE.json").read_text(encoding="utf-8")) if (reports_dir / "POST_CAPTURE_QUALITY_GATE.json").exists() else {}
            verdict = pcq.get("verdict") if isinstance(pcq, dict) else None
            score = pcq.get("score") if isinstance(pcq, dict) else None
            if verdict in {"NOT_READY_FIX_BLOCKERS", "WEAK_RUN_REPAIR_REQUIRED"}:
                _add(result, "post_capture_quality", "BLOCKER", f"{verdict} score={score}", 24)
            elif verdict:
                _add(result, "post_capture_quality", "OK" if str(verdict).startswith("READY") else "WARN", f"{verdict} score={score}", 6)
        except Exception:
            pass

    penalty = sum(c.weight for c in result.checks if c.status == "BLOCKER") + sum(max(1, c.weight // 2) for c in result.checks if c.status == "WARN")
    result.score = max(0, 100 - penalty)

    if result.blockers:
        if result.request_count == 0 and all("capture_dataset" not in b for b in result.blockers):
            result.verdict = "READY_FOR_CAPTURE" if result.score >= 80 else "NEEDS_REPAIR_BEFORE_CAPTURE"
        else:
            result.verdict = "NOT_READY"
    elif result.request_count == 0:
        result.verdict = "READY_FOR_CAPTURE"
    elif result.warnings:
        result.verdict = "READY_WITH_WARNINGS"
    else:
        result.verdict = "READY_FOR_GOLDEN_RUN"

    if result.verdict == "READY_FOR_CAPTURE":
        result.next_actions.append("Start paired attacker+victim capture, then rerun `pipeline-audit` and `full-auto`.")
    elif result.verdict in {"READY_FOR_GOLDEN_RUN", "READY_WITH_WARNINGS"}:
        result.next_actions.append("Run canonical `full-auto`; do not use legacy specialist commands unless debugging.")
    else:
        result.next_actions.append("Fix blockers above before test run.")
    if not result.next_actions:
        result.next_actions.append("No action required.")
    return result


def write_release_gate(result: ReleaseGateResult, reports_dir: str | Path = "data/reports") -> None:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    data = asdict(result)
    (reports_dir / "RELEASE_GATE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        "# ALIS X — Release Gate",
        "",
        f"- verdict: **{result.verdict}**",
        f"- score: **{result.score}/100**",
        f"- phase: `{result.phase}`",
        f"- requests: **{result.request_count}**",
        f"- roles: `{result.roles}`",
        "",
        "## Checks",
    ]
    for c in result.checks:
        detail = f" — {c.detail}" if c.detail else ""
        lines.append(f"- `{c.status}` `{c.name}`{detail}")
    lines += ["", "## Blockers"]
    lines += [f"- {b}" for b in result.blockers] or ["- none"]
    lines += ["", "## Warnings"]
    lines += [f"- {w}" for w in result.warnings] or ["- none"]
    lines += ["", "## Next actions"]
    lines += [f"- {a}" for a in result.next_actions] or ["- none"]
    (reports_dir / "RELEASE_GATE.md").write_text("\n".join(lines), encoding="utf-8")


def run_release_gate(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    phase: str = "preflight",
    project_root: str | Path | None = None,
) -> ReleaseGateResult:
    res = build_release_gate(input_dir=input_dir, reports_dir=reports_dir, proofs_dir=proofs_dir, phase=phase, project_root=project_root)
    write_release_gate(res, reports_dir)
    return res
