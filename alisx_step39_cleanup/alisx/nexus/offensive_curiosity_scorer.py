from __future__ import annotations

"""Ranks where the organism should be curious next without hallucinating.

Curiosity is not random exploration. It is a score for data-backed asymmetry:
state/capability contradictions, cross-surface evidence, replay instability that
can be pivoted, and high-impact families that have paired evidence.
"""

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


def _read(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return default


def _rows(data: Any, key: str | None = None) -> list[dict[str, Any]]:
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        if key and isinstance(data.get(key), list): return [x for x in data[key] if isinstance(x, dict)]
        for k in ("top_hypotheses", "strategies", "directions", "threads", "rows"):
            if isinstance(data.get(k), list): return [x for x in data[k] if isinstance(x, dict)]
    return []


@dataclass
class CuriosityTarget:
    target_id: str
    family: str
    curiosity_score: int
    reason: str
    required_inputs: list[str]
    next_safe_question: str


@dataclass
class CuriosityResult:
    generated_at: float
    target_count: int
    targets: list[CuriosityTarget]
    guardrails: list[str]


def run_offensive_curiosity_scorer(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 12) -> CuriosityResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    hyps = _rows(_read(reports_dir / "HYPOTHESIS_INTUITION_ENGINE.json", {}), "top_hypotheses")
    strategies = _rows(_read(reports_dir / "ADAPTIVE_STRATEGY_ENGINE.json", {}), "strategies")
    paired = _read(reports_dir / "PAIRED_CAPTURE_GUARD.json", {})
    proof = _rows(_read(reports_dir / "CONVERGED_PROOF_THREADS.json", []))
    families: dict[str, dict[str, Any]] = {}
    for src, rows, base in [("hypothesis", hyps, 45), ("strategy", strategies, 55), ("proof", proof, 65)]:
        for r in rows:
            fam = str(r.get("family") or "business_logic")
            row = families.setdefault(fam, {"score": 0, "sources": set(), "count": 0})
            row["score"] += base + int(r.get("intuition_score") or r.get("priority") or r.get("convergence_score") or 0) // 5
            row["sources"].add(src); row["count"] += 1
    coverage = paired.get("family_coverage") if isinstance(paired, dict) else {}
    out: list[CuriosityTarget] = []
    for fam, data in families.items():
        paired_bonus = 0
        if isinstance(coverage, dict) and fam in coverage:
            roles = coverage.get(fam) or {}
            if roles.get("attacker") and roles.get("victim"):
                paired_bonus = 25
        score = min(100, int(data["score"] // max(1, data["count"])) + paired_bonus)
        reason = f"{data['count']} data-backed sources: {', '.join(sorted(data['sources']))}; paired_bonus={paired_bonus}"
        out.append(CuriosityTarget(
            target_id=f"curiosity_{len(out)+1:03d}", family=fam, curiosity_score=score, reason=reason,
            required_inputs=["paired evidence", "state/capability anchor", "owner/lineage or explicit protected boundary", "replay status"],
            next_safe_question=f"What is the smallest read-safe state/capability contradiction in {fam} that can upgrade an existing proof thread?",
        ))
    out = sorted(out, key=lambda x: x.curiosity_score, reverse=True)[:top]
    result = CuriosityResult(time.time(), len(out), out, [
        "No direct execution from curiosity output.",
        "No confirmed claim without deterministic evidence.",
        "No mutation, money movement, KYC/account changes, or private/foreign-data exposure.",
    ])
    payload = asdict(result)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "OFFENSIVE_CURIOSITY_SCORER.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Offensive Curiosity Scorer", "", f"- targets: **{result.target_count}**", ""]
    for t in out:
        lines += [f"## {t.target_id} — {t.family}", f"- score: **{t.curiosity_score}**", f"- reason: {t.reason}", f"- next safe question: {t.next_safe_question}", ""]
    text = "\n".join(lines)
    (reports_dir / "OFFENSIVE_CURIOSITY_SCORER.md").write_text(text, encoding="utf-8")
    (proofs_dir / "OFFENSIVE_CURIOSITY_SCORER.md").write_text(text, encoding="utf-8")
    return result
