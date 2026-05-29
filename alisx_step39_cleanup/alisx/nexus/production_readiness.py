from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class ReadinessResult:
    generated_at: float
    score: int
    verdict: str
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    strengths: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)


def run_production_readiness(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> ReadinessResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    score = 50
    blockers: list[str] = []
    warnings: list[str] = []
    strengths: list[str] = []
    full = _load(reports_dir / "FULL_AUTO_SUMMARY.json", {})
    org = _load(reports_dir / "ORGANISM_ARCHITECT.json", {})
    truth = _load(reports_dir / "TRUE_CONFIRMED_VERIFIER.json", [])
    ownership = _load(reports_dir / "OWNERSHIP_PROOF_ENGINE.json", [])
    noise = _load(reports_dir / "NOISE_CONTROL.json", {})
    required = [
        "FULL_AUTO_SUMMARY.md", "ORGANISM_ARCHITECT.md", "TASK_RUNNER.md", "TRUE_CONFIRMED_VERIFIER.md",
        "OWNERSHIP_PROOF_ENGINE.md", "NOISE_CONTROL.md", "FINAL_OPERATOR_SUMMARY.md",
    ]
    missing = [name for name in required if not (reports_dir / name).exists()]
    if missing:
        blockers.append("missing_reports=" + ",".join(missing[:8])); score -= 15
    else:
        strengths.append("all critical reports exist"); score += 10
    stages = full.get("stages") if isinstance(full, dict) else []
    errors = [s.get("name") for s in stages or [] if s.get("status") != "OK"]
    if errors:
        blockers.append("stage_errors=" + ",".join(map(str, errors[:8]))); score -= 20
    elif stages:
        strengths.append(f"full-auto stages completed: {len(stages)}"); score += 12
    def count_verdict(rows: Any, prefix: str) -> int:
        if not isinstance(rows, list): return 0
        return sum(1 for r in rows if str(r.get("verdict") or "").startswith(prefix))
    tc = count_verdict(truth, "TRUE_CONFIRMED") + count_verdict(ownership, "OWNERSHIP_IMPACT_CONFIRMED")
    strong = count_verdict(ownership, "OWNERSHIP_ACCESS_STRONG")
    if tc:
        strengths.append(f"deterministic confirmed/ownership-impact proofs: {tc}"); score += min(18, tc * 4)
    elif strong:
        warnings.append(f"strong access proofs exist but need deterministic impact promotion: {strong}"); score += 6
    else:
        warnings.append("no deterministic confirmed impact yet"); score -= 8
    org_score = int(org.get("organism_score") or 0) if isinstance(org, dict) else 0
    if org_score >= 75:
        strengths.append(f"organism architecture score {org_score}/100"); score += 8
    elif org_score:
        warnings.append(f"organism architecture score {org_score}/100"); score += 2
    if isinstance(noise, dict):
        ratio = noise.get("noise_ratio") or noise.get("high_noise_ratio")
        try:
            if float(ratio) > 0.45:
                warnings.append(f"high noise ratio {ratio}"); score -= 8
        except Exception:
            pass
    score = max(0, min(100, score))
    verdict = "READY_FOR_REAL_RUN" if score >= 78 and not blockers else "TESTABLE_BUT_NOT_PRODUCTION" if score >= 60 else "NEEDS_HARDENING"
    next_actions = []
    if blockers: next_actions.append("Fix blockers before presenting as production-ready.")
    if not tc: next_actions.append("Prioritize deterministic ownership/impact proof promotion over more SUSPECT volume.")
    next_actions.append("Run one clean capture with fresh reports/proofs and compare REPLAY_FAILED/TRUE_CONFIRMED ratios.")
    res = ReadinessResult(time.time(), score, verdict, blockers, warnings, strengths, next_actions)
    (reports_dir / "PRODUCTION_READINESS.json").write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Production Readiness", "", f"- score: **{score}/100**", f"- verdict: **{verdict}**", "", "## Strengths"]
    lines += [f"- {x}" for x in strengths] or ["- none yet"]
    lines += ["", "## Blockers"] + ([f"- {x}" for x in blockers] or ["- none"])
    lines += ["", "## Warnings"] + ([f"- {x}" for x in warnings] or ["- none"])
    lines += ["", "## Next actions"] + [f"- {x}" for x in next_actions]
    (reports_dir / "PRODUCTION_READINESS.md").write_text("\n".join(lines), encoding="utf-8")
    return res
