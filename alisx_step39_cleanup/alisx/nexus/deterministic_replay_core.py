from __future__ import annotations

"""Deterministic Replay Core.

Builds replay confidence from existing replay/hunter reports without sending
new traffic. It marks which endpoints are stable enough for proof convergence.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

NOISE_RE = re.compile(r"(_next/static|/static/|/cdn-cgi/rum|telemetry|analytics|\.js($|\?)|\.css($|\?))", re.I)


def _read(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return default


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("results","findings","routes","threads","promoted_threads","elite_proof_threads","execution_steps"):
            if isinstance(data.get(key), list): return [x for x in data[key] if isinstance(x, dict)]
    return []


def _ep(x: dict[str, Any]) -> str:
    v = str(x.get("endpoint") or x.get("target") or x.get("url") or x.get("root_surface") or "")
    if v.startswith(("GET ","POST ","PUT ","PATCH ","DELETE ")): return v.split(" ",1)[1]
    return v


def _method(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or "")
    if ep.startswith(("GET ","POST ","PUT ","PATCH ","DELETE ")): return ep.split(" ",1)[0]
    return str(x.get("method") or "GET").upper()


@dataclass
class ReplaySignal:
    key: str
    method: str
    endpoint: str
    confidence: int
    status: str
    observations: int
    protected_count: int = 0
    checked_count: int = 0
    replay_failed_count: int = 0
    sources: list[str] = field(default_factory=list)


@dataclass
class ReplayCoreResult:
    generated_at: float
    signal_count: int
    deterministic_count: int
    weak_count: int
    signals: list[ReplaySignal]
    next_best_actions: list[str]


def run_deterministic_replay_core(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> ReplayCoreResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    sources = ["ROUTE_MEMORY_REPLAY.json", "REPLAY_RELIABILITY.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json", "ACTIVE_VERIFY.json", "NEXUS_VERIFIED.json", "EXECUTION_PRIORITY_PLAN.json", "ELITE_PROOF_THREADS.json", "RESCUED_REPLAY_SIGNALS.json", "ADAPTIVE_REPLAY_RESCUE.json", "OWNERSHIP_LINEAGE_ENGINE.json"]
    agg: dict[str, ReplaySignal] = {}
    for src in sources:
        for row in _rows(_read(reports_dir / src, [])):
            ep = _ep(row)
            if not ep or NOISE_RE.search(ep): continue
            method = _method(row)
            key = f"{method} {ep}"[:260]
            sig = agg.setdefault(key, ReplaySignal(key, method, ep, 0, "UNKNOWN", 0))
            sig.observations += 1
            if src not in sig.sources: sig.sources.append(src)
            blob = json.dumps(row, ensure_ascii=False, default=str).lower()
            verdict = str(row.get("verdict") or row.get("status") or "").upper()
            if "PROTECTED" in verdict or "protected" in blob or "403" in blob:
                sig.protected_count += 1
            if "CHECKED" in verdict or "checked" in blob or "ready" in blob or "rescued_ready" in blob or "lineage_strong" in blob:
                sig.checked_count += 1
            if "REPLAY_FAILED" in verdict or "route_replay_error" in blob or "failed" in blob:
                # A rescued replay signal is not a clean deterministic repeat, but it should not
                # poison proof convergence as a raw browser failure either.
                if "rescued" not in blob and "lineage" not in blob:
                    sig.replay_failed_count += 1
    for sig in agg.values():
        score = 25 + min(25, sig.observations * 4) + min(30, sig.checked_count * 9) + min(20, sig.protected_count * 6) - min(35, sig.replay_failed_count * 12)
        sig.confidence = max(0, min(100, score))
        if sig.confidence >= 72 and sig.replay_failed_count <= max(0, sig.checked_count // 3):
            sig.status = "DETERMINISTIC_REPLAY_READY"
        elif sig.confidence >= 55:
            sig.status = "REPLAY_BOUNDARY_USABLE"
        elif sig.replay_failed_count:
            sig.status = "REPLAY_UNSTABLE"
        else:
            sig.status = "REPLAY_WEAK"
    signals = sorted(agg.values(), key=lambda s: (s.status != "DETERMINISTIC_REPLAY_READY", -s.confidence, s.endpoint))
    result = ReplayCoreResult(time.time(), len(signals), sum(1 for s in signals if s.status == "DETERMINISTIC_REPLAY_READY"), sum(1 for s in signals if s.status in {"REPLAY_UNSTABLE","REPLAY_WEAK"}), signals[:300], [
        "Converge proofs only on DETERMINISTIC_REPLAY_READY or REPLAY_BOUNDARY_USABLE routes.",
        "Do not use REPLAY_UNSTABLE routes for confirmed claims; use them only as capture targets.",
    ])
    payload = asdict(result)
    (reports_dir / "DETERMINISTIC_REPLAY_CORE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines=["# ALIS X — Deterministic Replay Core", "", f"- deterministic_count: **{result.deterministic_count}**", f"- weak_count: **{result.weak_count}**", "", "## Top replay-ready routes"]
    for s in result.signals[:50]:
        lines += [f"### {s.status} — {s.confidence}/100", f"- route: `{s.method} {s.endpoint}`", f"- observations: {s.observations} checked={s.checked_count} protected={s.protected_count} failed={s.replay_failed_count}", f"- sources: `{s.sources}`", ""]
    (reports_dir / "DETERMINISTIC_REPLAY_CORE.md").write_text("\n".join(lines), encoding="utf-8")
    return result
