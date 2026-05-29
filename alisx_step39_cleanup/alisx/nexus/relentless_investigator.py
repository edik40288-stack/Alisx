from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
HIGH_IMPACT = (
    "graphql", "kyc", "wallet", "balance", "transaction", "session", "security",
    "affiliate", "referral", "account", "customer", "profile", "oauth", "token",
    "api", "key", "withdraw", "deposit", "payment", "billing", "role", "team", "org",
)
OWNER_MARKERS = (
    "userId", "user_id", "userid", "accountId", "account_id", "customerId", "customer_id",
    "ownerId", "owner_id", "affiliateProfile.userId", "session.user", "kyc", "sub", "email",
)
NOISE = ("/_next/static/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "/rum", "favicon")


def _on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _blob(x: Any, limit: int = 24000) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(x)[:limit]


def _method_url(item: dict[str, Any]) -> tuple[str, str]:
    raw = str(item.get("endpoint") or item.get("target") or item.get("url") or item.get("target_url") or "").strip()
    method = str(item.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw, re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2)
    return method, raw


def _is_noise(url: str, item: Any = None) -> bool:
    low = (url + " " + (_blob(item).lower() if item is not None else "")).lower()
    return any(n in low for n in NOISE)


def _load_rows(reports_dir: Path) -> list[dict[str, Any]]:
    names = [
        "FOCUSED_HUNT_MODE.json", "FOCUSED_HUNT_TASKS.json", "TRUE_CONFIRMED_VERIFIER.json",
        "OWNERSHIP_PROOF_ENGINE.json", "FINDING_PURSUIT_ENGINE.json", "FINDING_PURSUIT_TASKS.json",
        "ORGANISM_TASK_QUEUE.json", "NEXUS_AUTO_ATTACK.json", "TASK_RUNNER.json", "SUPER_OPERATOR_BRIEF.json",
    ]
    rows: list[dict[str, Any]] = []
    for name in names:
        data = _read_json(reports_dir / name, None)
        if data is None:
            continue
        if isinstance(data, dict):
            data = data.get("tasks") or data.get("threads") or data.get("results") or data.get("findings") or data.get("top_suspects") or []
        if isinstance(data, list):
            for row in data[:3000]:
                if isinstance(row, dict):
                    x = dict(row); x["_source_report"] = name; rows.append(x)
    return rows


def _score(row: dict[str, Any]) -> int:
    method, url = _method_url(row)
    text = _blob(row).lower()
    score = 0
    for t in HIGH_IMPACT:
        if t in text or t in url.lower():
            score += 8
    verdict = str(row.get("verdict") or row.get("source_verdict") or row.get("parent_verdict") or "").upper()
    if "HIGH_VALUE_SUSPECT" in verdict:
        score += 60
    elif "SUSPECT" in verdict:
        score += 40
    elif "CONFIRMED" in verdict or "ACCESS_PROOF" in verdict:
        score += 55
    if any(x.lower() in text for x in OWNER_MARKERS):
        score += 30
    if "needs_owner_marker" in text or "owner_actual" in text or "unknown" in text:
        score += 35
    if "cross_role" in text or "ownership" in text:
        score += 35
    if method in {"POST", "PATCH", "PUT"} and ("graphql" in url.lower() or "/api/" in url.lower()):
        score += 15
    if _is_noise(url, row):
        score -= 150
    return max(0, min(250, score))


def _thread_key(row: dict[str, Any]) -> str:
    method, url = _method_url(row)
    if "graphql" in url.lower():
        return f"{method} graphql"
    p = urlparse(url)
    return f"{method} {p.scheme}://{p.netloc}{p.path}"


@dataclass
class RelentlessTask:
    task_id: str
    thread_id: str
    phase: str
    depth: int
    priority: int
    role: str
    method: str
    endpoint: str
    mode: str
    objective: str
    proof_contract: dict[str, Any] = field(default_factory=dict)
    payload: Any = None
    source: str = "relentless_investigator"


@dataclass
class RelentlessThread:
    thread_id: str
    root: str
    score: int
    hypothesis: str
    phases: list[str]
    stop_when: list[str]
    tasks: list[RelentlessTask]


@dataclass
class RelentlessResult:
    generated_at: float
    thread_count: int
    task_count: int
    max_depth: int
    notes: list[str]
    threads: list[RelentlessThread]


def run_relentless_investigator(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int | None = None,
    max_depth: int | None = None,
) -> RelentlessResult:
    """Top-thread investigator: keep attention on very few high-value threads and close evidence gaps.

    It deliberately emits bounded, safe/guarded validation tasks. It does not generate destructive actions.
    """
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    top = top or int(os.getenv("ALISX_RELENTLESS_TOP", "3"))
    max_depth = max_depth or int(os.getenv("ALISX_RELENTLESS_MAX_DEPTH", "18"))
    rows = _load_rows(reports_dir)
    ranked: list[tuple[int, dict[str, Any]]] = []
    seen: set[str] = set()
    for row in rows:
        method, url = _method_url(row)
        if not url.startswith("http") or _is_noise(url, row):
            continue
        score = _score(row)
        if score < int(os.getenv("ALISX_RELENTLESS_MIN_SCORE", "65")):
            continue
        key = _thread_key(row)
        if key in seen:
            continue
        seen.add(key)
        ranked.append((score, row))
    ranked.sort(key=lambda x: x[0], reverse=True)

    threads: list[RelentlessThread] = []
    for idx, (score, root) in enumerate(ranked[:top], 1):
        method, endpoint = _method_url(root)
        role = str(root.get("role") or root.get("owner_expected") or "attacker")
        if role not in {"attacker", "victim"}:
            role = "attacker"
        thread_id = f"relentless_thread_{idx:02d}"
        phases = [
            "baseline_replay", "owner_marker_hunt", "cross_role_control", "adjacent_context_expansion",
            "impact_marker_hunt", "deterministic_diff", "root_cause_minimization", "final_verifier",
        ]
        stop_when = [
            "IMPACT_CONFIRMED with owner/entity mismatch",
            "DISMISSED with stable protected/empty/sanitized response",
            "NEEDS_MANUAL_CONTEXT after max depth without new evidence",
        ]
        tasks: list[RelentlessTask] = []
        def add(phase: str, depth: int, t_role: str, m: str, u: str, objective: str, payload: Any = None, mode: str | None = None) -> None:
            if depth > max_depth or len(tasks) >= int(os.getenv("ALISX_RELENTLESS_TASKS_PER_THREAD", "54")):
                return
            tasks.append(RelentlessTask(
                task_id=f"{thread_id}_{phase}_{len(tasks)+1:02d}", thread_id=thread_id, phase=phase,
                depth=depth, priority=max(1, score - depth), role=t_role, method=m, endpoint=u,
                mode=mode or ("auto_safe" if m in SAFE_METHODS else "guarded"), objective=objective,
                payload=payload,
                proof_contract={
                    "confirmed_if": "foreign owner/account/user marker is present under the wrong isolated role with business-impact field",
                    "dismiss_if": "same shared platform metadata OR 401/403/404 OR sanitized empty owned data",
                    "continue_if": "owner_actual is unknown, deterministic diff missing, replay degraded, or impact marker missing",
                    "required_evidence": ["baseline", "wrong_role", "expected_owner", "actual_owner", "impact_field", "minimal_repro"],
                },
            ))
        add("baseline_replay", 1, role, method, endpoint, "Establish stable fresh baseline in the correct role before any promotion.")
        add("cross_role_control", 2, "victim" if role == "attacker" else "attacker", method, endpoint, "Replay the exact same business read under the opposite isolated role and compare deterministic owner markers.")
        add("owner_marker_hunt", 3, role, method, endpoint, "Extract owner/account/user/session/affiliate markers from this thread and adjacent responses.", payload={"hunt": list(OWNER_MARKERS)})
        # adjacent context from all rows, not broad internet scanning.
        adj: list[tuple[str, str]] = []
        for r in rows:
            m, u = _method_url(r)
            low = (u + " " + _blob(r)).lower()
            if not u.startswith("http") or _is_noise(u, r):
                continue
            if any(x in low for x in ("profile", "settings", "session", "customer", "affiliate", "account", "wallet", "kyc", "activity", "graphql")):
                key = (m, u)
                if key not in adj:
                    adj.append(key)
            if len(adj) >= 12:
                break
        for n, (m, u) in enumerate(adj[:8], 4):
            add("adjacent_context", n, role, m, u, "Use adjacent high-value context to recover missing owner/entity/impact markers for the root thread.")
        add("minimal_repro", max_depth - 2, role, method, endpoint, "Minimize the chain to the smallest initial wrong assumption that proves impact or dismisses the thread.")
        add("final_verifier", max_depth, role, method, endpoint, "Run strict verifier: promote only deterministic owner/entity impact; otherwise close as dismissed/manual-context.")
        threads.append(RelentlessThread(thread_id, f"{method} {endpoint}", score, "Follow one high-value thread until evidence closure, not broad scanning.", phases, stop_when, tasks))

    all_tasks = [asdict(t) for th in threads for t in th.tasks]
    result = RelentlessResult(time.time(), len(threads), len(all_tasks), max_depth, [
        "Top-thread attention locking enabled.",
        "Tasks are bounded and proof-first: owner/entity/impact closure before promotion.",
        "No destructive chain is emitted; guarded methods require existing project gates.",
    ], threads)
    _write_json(reports_dir / "RELENTLESS_INVESTIGATOR.json", asdict(result))
    _write_json(reports_dir / "RELENTLESS_TASKS.json", {"tasks": all_tasks})
    lines = ["# ALIS X — Relentless Investigator", "", "Top-thread mode: keep only the strongest leads alive and close them to CONFIRMED / DISMISSED / NEEDS_MANUAL_CONTEXT.", "", f"- threads: **{len(threads)}**", f"- tasks: **{len(all_tasks)}**", f"- max_depth: **{max_depth}**", ""]
    for th in threads:
        lines += [f"## {th.thread_id} — score={th.score}", f"- root: `{th.root}`", f"- hypothesis: {th.hypothesis}", "- stop_when:"]
        lines += [f"  - {s}" for s in th.stop_when]
        lines.append("- tasks:")
        for t in th.tasks[:20]:
            lines.append(f"  - `{t.task_id}` depth={t.depth} `{t.method} {t.endpoint}` — {t.phase}: {t.objective}")
        lines.append("")
    (reports_dir / "RELENTLESS_INVESTIGATOR.md").write_text("\n".join(lines), encoding="utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(asdict(run_relentless_investigator()), indent=2, ensure_ascii=False, default=str))
