from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def build_final_proof_summary(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> dict[str, Any]:
    """Create the one file the operator opens after a full-auto run.

    This module does not attack. It consolidates the automatic executor output,
    proof commands, and stage reports into a triage-first summary so the user does
    not manually compare server responses.
    """
    reports_dir = Path(reports_dir)
    proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    proofs_dir.mkdir(parents=True, exist_ok=True)

    items: list[dict[str, Any]] = []
    for name in (
        "BOUNDED_PROOF_THREADS.json", "CONVERGED_PROOF_THREADS.json", "PROOF_CONVERGENCE_ENGINE.json", "OWNERSHIP_PRECISION_FILTER.json", "DETERMINISTIC_REPLAY_CORE.json",
        "ELITE_PROOF_THREADS.json", "PROOF_THREAD_STRENGTHENER.json", "HANDS_STRENGTH_AUDIT.json",
        "PROOF_PROMOTION_ENGINE.json", "DETERMINISTIC_PROOF_THREADS.json", "EXECUTION_PRIORITY_PLAN.json",
        "PROMOTED_EXECUTION_TASKS.json", "NEXUS_AUTO_ATTACK.json", "PRECISION_HUNTER.json",
        "WIDE_HUNTER_MATRIX.json", "NEXUS_VERIFIED.json",
    ):
        data = _load_json(reports_dir / name)
        if isinstance(data, dict):
            rows = (data.get("threads") or data.get("elite_proof_threads") or data.get("promoted_threads") or data.get("execution_steps")
                    or data.get("rows") or data.get("signals") or data.get("tasks") or data.get("results") or data.get("findings") or [])
            if not rows and name == "HANDS_STRENGTH_AUDIT.json":
                rows = [data]
        elif isinstance(data, list):
            rows = data
        else:
            rows = []
        for row in rows:
            if isinstance(row, dict):
                row = dict(row)
                row["source_report"] = name
                items.append(row)

    def verdict_of(x: dict[str, Any]) -> str:
        return str(x.get("verdict") or x.get("status") or x.get("confidence") or "UNKNOWN")

    counts: dict[str, int] = {}
    for it in items:
        v = verdict_of(it)
        counts[v] = counts.get(v, 0) + 1

    priority_order = {"DETERMINISTIC_PROOF_READY": 0, "SAFE_BOUNDARY_READY": 1, "DETERMINISTIC_READY": 2, "A": 3, "B": 4, "CONFIRMED_ACCESS_PROOF": 5, "CONFIRMED": 6, "high": 7, "SUSPECT": 8, "REPLAY_FAILED": 9, "PROTECTED": 10, "SKIPPED": 11, "CHECKED": 12}
    ranked = sorted(items, key=lambda x: (priority_order.get(str(x.get("readiness") or x.get("evidence_grade") or verdict_of(x)), 20), -int(x.get("strength_score") or x.get("priority") or x.get("score") or 0)))

    proof_index = proofs_dir / "PROOF_INDEX.md"
    commands: list[str] = []
    if proof_index.exists():
        text = proof_index.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if "powershell -ExecutionPolicy" in line or line.strip().endswith("run_proof.ps1"):
                commands.append(line.strip())

    summary = {
        "counts": counts,
        "total_items": len(items),
        "top": ranked[:25],
        "proof_index": str(proof_index),
        "commands": commands[:50],
        "hands_strength": _load_json(reports_dir / "HANDS_STRENGTH_AUDIT.json") or {},
        "proof_convergence": _load_json(reports_dir / "PROOF_CONVERGENCE_ENGINE.json") or {},
    }
    (reports_dir / "FINAL_OPERATOR_SUMMARY.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

    lines = [
        "# ALIS X — Final Operator Summary",
        "",
        "This is the final file to open after a full-auto run. It merges elite proof threads, hands plan, auto-attack, precision, wide hunter, active verification, and generated proof commands.",
        "",
        "## Counts",
    ]
    for k, v in sorted(counts.items()):
        lines.append(f"- **{k}**: {v}")
    hs = summary.get("hands_strength") or {}
    pc = summary.get("proof_convergence") or {}
    lines += ["", "## Hands strength", f"- score: **{hs.get('hands_strength_score', 0)}/100**", f"- deterministic_ready: **{hs.get('deterministic_ready', 0)}**"]
    lines += ["", "## Proof convergence", f"- converged: **{pc.get('converged_count', 0)}**", f"- bounded: **{pc.get('bounded_count', 0)}**", f"- confirmed_ready: **{pc.get('confirmed_ready_count', 0)}**"]
    lines += ["", "## First commands to verify"]
    if commands:
        for cmd in commands[:10]:
            lines += ["```powershell", cmd, "```", ""]
    else:
        lines.append("No PoC command generated. Open `NEXUS_AUTO_ATTACK.md` and `FULL_AUTO_SUMMARY.md` for protected/skipped/replay-failed reasons.")
    lines += ["", "## Top results"]
    for idx, it in enumerate(ranked[:25], 1):
        endpoint = it.get("endpoint") or it.get("url") or it.get("target") or ""
        method = it.get("method") or ""
        verdict = verdict_of(it)
        reason = it.get("reason") or it.get("title") or it.get("summary") or ""
        cmd = it.get("command") or ""
        lines += [f"### {idx}. {verdict}", f"- target: `{method} {endpoint}`", f"- source: `{it.get('source_report', '')}`"]
        if reason:
            lines.append(f"- reason: {reason}")
        if cmd:
            lines += ["- verify:", "```powershell", str(cmd), "```"]
        lines.append("")
    (reports_dir / "FINAL_OPERATOR_SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
    return summary
