from __future__ import annotations

"""Browser/async stability audit.

Playwright may emit TargetClosedError when attached Chrome windows are closed or
CDP disconnects during capture/replay. This module converts those conditions into
an explicit health report instead of noisy unhandled future spam.
"""

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class AsyncBrowserStabilityResult:
    generated_at: float
    verdict: str
    target_closed_events: int
    replay_errors: int
    route_replay_ready: int
    route_replay_skipped_human_pace: int
    blockers: list[str]
    warnings: list[str]
    next_actions: list[str]


def _count_status(rows: Any, needle: str) -> int:
    if isinstance(rows, dict):
        rows = rows.get("rows") or rows.get("results") or rows.get("routes") or []
    if not isinstance(rows, list):
        return 0
    return sum(1 for r in rows if needle in json.dumps(r, default=str))


def run_async_browser_stability(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> AsyncBrowserStabilityResult:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    route = _read(reports_dir / "ROUTE_MEMORY_REPLAY.json", [])
    full = _read(reports_dir / "FULL_AUTO_SUMMARY.json", {})
    ready = _count_status(route, "ROUTE_REPLAY_READY")
    errors = _count_status(route, "ROUTE_REPLAY_ERROR") + _count_status(route, "REPLAY_UNSTABLE")
    skipped = _count_status(route, "SKIPPED_HUMAN_PACE")
    target_closed = 0
    for st in full.get("stages", []) if isinstance(full, dict) else []:
        txt = json.dumps(st, default=str)
        if "TargetClosedError" in txt or "closed" in txt.lower() and "browser" in txt.lower():
            target_closed += 1
    blockers: list[str] = []
    warnings: list[str] = []
    if errors > max(3, ready):
        blockers.append(f"replay_error_pressure: errors={errors} ready={ready}")
    elif errors:
        warnings.append(f"some_replay_errors: errors={errors} ready={ready}")
    if target_closed:
        warnings.append(f"target_closed_events_seen: {target_closed}")
    verdict = "STABLE_ENOUGH" if not blockers else "NEED_BROWSER_STABILITY_FIX"
    actions = [
        "Keep both Chrome windows open until analysis prints capture summary and starts full-auto.",
        "If target blocks/404s, let human_paced_guard reduce replay; do not hard-refresh repeatedly.",
        "Use only DETERMINISTIC_REPLAY_READY/REPLAY_BOUNDARY_USABLE rows for proof convergence.",
    ]
    res = AsyncBrowserStabilityResult(time.time(), verdict, target_closed, errors, ready, skipped, blockers, warnings, actions)
    (reports_dir / "ASYNC_BROWSER_STABILITY.json").write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Async Browser Stability", "", f"- verdict: **{verdict}**", f"- replay ready: **{ready}**", f"- replay errors: **{errors}**", f"- skipped by human pace: **{skipped}**", f"- target closed events: **{target_closed}**", "", "## Blockers"]
    lines += [f"- {b}" for b in blockers] or ["- none"]
    lines += ["", "## Warnings"] + ([f"- {w}" for w in warnings] or ["- none"])
    (reports_dir / "ASYNC_BROWSER_STABILITY.md").write_text("\n".join(lines), encoding="utf-8")
    return res
