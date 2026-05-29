from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
NOISE_TERMS = (
    "/_next/static/", "/static/", ".js", ".css", ".png", ".jpg", ".svg",
    "cdn-cgi", "/rum", "/fees", "/terms", "/privacy", "cointelegraph", "/news/",
)
HIGH_IMPACT_TERMS = (
    "account", "user", "customer", "session", "security", "kyc", "wallet", "balance",
    "transaction", "activity", "affiliate", "referral", "oauth", "token", "api_key",
    "webhook", "deposit", "withdraw", "payment", "billing", "pnl", "graphql",
)
ROOT_CAUSE_HINTS = (
    "owner", "user_id", "userid", "account_id", "accountid", "customer", "session",
    "role", "tenant", "affiliateprofile", "kyc", "wallet", "balance", "token",
)


def _on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")




def _iter_candidate_dicts(obj: Any):
    if isinstance(obj, dict):
        method, url = _method_url(obj)
        blob = _blob(obj).lower()
        if url.startswith("http") or any(x in blob for x in ("suspect", "confirmed", "ownership", "cross_role", "needs_owner_marker", "impact")):
            yield obj
        for v in obj.values():
            yield from _iter_candidate_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_candidate_dicts(v)

def _blob(x: Any, limit: int = 35000) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(x)[:limit]


def _method_url(item: dict[str, Any]) -> tuple[str, str]:
    raw = str(item.get("endpoint") or item.get("target") or item.get("url") or item.get("target_url") or item.get("target_endpoint") or "").strip()
    method = str(item.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw, re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2)
    return method, raw


def _is_noise(url: str, text: str = "") -> bool:
    low = (url + " " + text).lower()
    return any(x in low for x in NOISE_TERMS)


def _ids(text: str) -> list[str]:
    return sorted(set(UUID_RE.findall(text)))[:25]


def _role(item: dict[str, Any]) -> str:
    s = str(item.get("role") or item.get("owner_expected") or item.get("source_role") or "attacker").lower()
    return "victim" if "victim" in s else "attacker"


def _opp(role: str) -> str:
    return "victim" if role == "attacker" else "attacker"


def _score(item: dict[str, Any]) -> tuple[int, list[str]]:
    method, url = _method_url(item)
    text = _blob(item).lower()
    verdict = str(item.get("verdict") or item.get("source_verdict") or item.get("parent_verdict") or "").upper()
    hits = [x for x in HIGH_IMPACT_TERMS if x in text or x in url.lower()]
    score = len(hits) * 9
    if "IMPACT_CONFIRMED" in verdict or "OWNERSHIP_IMPACT_CONFIRMED" in verdict:
        score += 120
    elif "CONFIRMED" in verdict or "ACCESS_PROOF" in verdict:
        score += 90
    elif "HIGH_VALUE_SUSPECT" in verdict:
        score += 75
    elif "SUSPECT" in verdict:
        score += 55
    if "needs_owner_marker" in text or "owner_actual" in text or "unknown" in text:
        score += 35
    if "cross_role" in text or "ownership" in text or "same_request" in text:
        score += 35
    if "graphql" in url.lower() or "graphql" in text:
        score += 25
    if any(x in url.lower() for x in ("affiliate", "sessions", "kyc", "accounts", "wallet", "activity")):
        score += 25
    if method in {"POST", "PATCH"} and ("graphql" in url.lower() or "/api/" in url.lower()):
        score += 10
    if _is_noise(url, text):
        score -= 110
    return max(0, min(300, score)), hits


def _load_items(reports_dir: Path) -> list[dict[str, Any]]:
    names = [
        "TRUE_CONFIRMED_VERIFIER.json", "OWNERSHIP_PROOF_ENGINE.json", "NEXUS_AUTO_ATTACK.json",
        "TASK_RUNNER.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json",
        "FINDING_PURSUIT_ENGINE.json", "FINDING_PURSUIT_TASKS.json", "ORGANISM_TASK_QUEUE.json",
        "AI_ORCHESTRATOR_PLAN.json", "BUSINESS_LOGIC_DIRECTOR.json", "CHAIN_BUILDER.json",
        "IMPACT_CHAIN_ENGINE.json", "FINAL_CHAIN_SYNTHESIS.json", "SUPER_OPERATOR_BRIEF.json",
        "RELENTLESS_INVESTIGATOR.json", "RELENTLESS_TASKS.json", "REPLAY_DOCTOR.json",
    ]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name in names:
        data = _read_json(reports_dir / name, None)
        if data is None:
            continue
        for row in _iter_candidate_dicts(data):
            if not isinstance(row, dict):
                continue
            method, url = _method_url(row)
            key = name + ":" + method + ":" + url + ":" + str(row.get("verdict") or row.get("template") or row.get("task_id") or len(out))
            if key in seen:
                continue
            seen.add(key)
            x = dict(row); x["_source_report"] = name; out.append(x)
            if len(out) >= 6000:
                return out
    return out


def _select_threads(reports_dir: Path, top: int) -> list[dict[str, Any]]:
    ranked: list[tuple[int, dict[str, Any], str]] = []
    seen: set[str] = set()
    for item in _load_items(reports_dir):
        method, url = _method_url(item)
        if not url.startswith("http") or _is_noise(url, _blob(item)):
            continue
        text = _blob(item).lower()
        verdict = str(item.get("verdict") or item.get("source_verdict") or item.get("parent_verdict") or "").upper()
        if not ("SUSPECT" in verdict or "CONFIRMED" in verdict or "ACCESS_PROOF" in verdict or "needs_owner_marker" in text or "ownership" in text or "cross_role" in text):
            continue
        score, hits = _score(item)
        if score < int(os.getenv("ALISX_FOCUSED_HUNT_MIN_SCORE", "35")):
            continue
        # Deduplicate to a product-level thread, not one proof file per repeated URL.
        if "graphql" in url.lower():
            key = method + " graphql"
        else:
            key = method + " " + re.sub(r"[?].*$", "", url)
        if key in seen:
            continue
        seen.add(key)
        x = dict(item)
        x["focused_score"] = score
        x["impact_hits"] = hits
        x["thread_key"] = key
        ranked.append((score, x, key))
    ranked.sort(key=lambda t: t[0], reverse=True)
    return [x for _score, x, _key in ranked[:top]]


def _context_endpoints(reports_dir: Path, root: dict[str, Any]) -> list[tuple[str, str, str]]:
    root_blob = _blob(root)
    root_ids = set(_ids(root_blob))
    out: list[tuple[str, str, str]] = []
    for item in _load_items(reports_dir):
        method, url = _method_url(item)
        if not url.startswith("http") or _is_noise(url, _blob(item)):
            continue
        low = (url + " " + _blob(item)).lower()
        reason = ""
        if any(x in low for x in ROOT_CAUSE_HINTS):
            reason = "owner/entity marker source"
        elif root_ids and root_ids.intersection(_ids(low)):
            reason = "shares captured entity id with root thread"
        elif any(x in low for x in ("profile", "settings", "session", "customer", "affiliate", "account", "wallet", "kyc", "activity", "graphql")):
            reason = "adjacent high-value business context"
        if reason:
            out.append((method, url, reason))
    dedup: list[tuple[str, str, str]] = []
    seen = set()
    for m, u, r in out:
        key = (m, u)
        if key not in seen:
            seen.add(key); dedup.append((m, u, r))
    return dedup[: int(os.getenv("ALISX_FOCUSED_CONTEXT_ENDPOINTS", "18"))]


@dataclass
class FocusedTask:
    task_id: str
    thread_id: str
    depth: int
    priority: int
    family: str
    role: str
    method: str
    endpoint: str
    mode: str
    objective: str
    payload: Any = None
    proof_contract: dict[str, Any] = field(default_factory=dict)
    stop_rules: list[str] = field(default_factory=list)
    source_report: str = "unknown"


@dataclass
class FocusedThread:
    thread_id: str
    priority: int
    root_endpoint: str
    root_method: str
    root_reason: str
    impact_hits: list[str]
    strategy: list[str]
    tasks: list[FocusedTask] = field(default_factory=list)


@dataclass
class FocusedHuntResult:
    generated_at: float
    top: int
    max_depth: int
    thread_count: int
    task_count: int
    threads: list[FocusedThread]


def _make_thread(i: int, root: dict[str, Any], reports_dir: Path, max_depth: int) -> FocusedThread:
    method, endpoint = _method_url(root)
    score, hits = _score(root)
    role = _role(root)
    text = _blob(root).lower()
    missing = []
    if "owner" not in text and "userid" not in text and "account" not in text:
        missing.append("owner marker")
    if not _ids(_blob(root)):
        missing.append("stable entity id")
    if "impact" not in text and len(hits) < 2:
        missing.append("business impact marker")
    thread_id = f"focused_thread_{i:02d}"
    strategy = [
        "keep only this thread active until confirmed, dismissed, or manual context is required",
        "prove root cause with deterministic owner/entity/impact markers, not response similarity",
        "prefer adjacent observed context endpoints over broad scanning",
        "escalate depth only when previous step produced new evidence",
    ]
    tasks: list[FocusedTask] = []

    def add(depth: int, family: str, t_role: str, m: str, u: str, objective: str, payload: Any = None, mode: str | None = None) -> None:
        nonlocal tasks
        if len(tasks) >= int(os.getenv("ALISX_FOCUSED_TASKS_PER_THREAD", "42")):
            return
        if depth > max_depth:
            return
        real_mode = mode or ("auto_safe" if m in SAFE_METHODS else "guarded")
        tasks.append(FocusedTask(
            task_id=f"{thread_id}_d{depth:02d}_{len(tasks)+1:02d}",
            thread_id=thread_id,
            depth=depth,
            priority=max(1, score - (depth * 3)),
            family=family,
            role=t_role,
            method=m,
            endpoint=u,
            mode=real_mode,
            objective=objective,
            payload=payload,
            source_report=str(root.get("_source_report") or "unknown"),
            proof_contract={
                "confirmed_if": "opposite role receives deterministic foreign owner/account/customer/session marker plus private business field",
                "dismiss_if": "response is shared public/config/static data or owner marker matches current live role",
                "continue_if": "private/business marker appears but owner/entity marker is absent; run deeper owner/context steps",
                "missing_evidence": missing,
                "requires": ["baseline current-role response", "opposite-role response", "owner/entity marker", "impact marker", "stable deterministic diff"],
            },
            stop_rules=["IMPACT_CONFIRMED", "ACCESS_PROOF_STRONG", "DISMISSED", "NEEDS_MANUAL_CONTEXT", "MAX_DEPTH_REACHED"],
        ))

    # Depth 0-1: exact root proof from both roles.
    payload = {"query": "query KraevedFocusedRootProbe { __typename }"} if method not in SAFE_METHODS and "graphql" in endpoint.lower() else None
    add(0, "root_baseline_current_role", role, method, endpoint, "Capture fresh root baseline under the expected role before any cross-role conclusion.", payload)
    add(1, "root_cross_role_replay", _opp(role), method, endpoint, "Replay/trigger the same root surface under the opposite live role and require deterministic foreign owner evidence.", payload)

    # Depth 2+: adjacent owner/context marker hunt.
    for j, (m, u, reason) in enumerate(_context_endpoints(reports_dir, root), 1):
        depth = 2 + ((j - 1) // 4)
        p = {"query": "query KraevedFocusedOwnerProbe { __typename }"} if m not in SAFE_METHODS and "graphql" in u.lower() else None
        add(depth, "owner_context_expansion", role, m, u, f"Collect owner/entity marker for root thread: {reason}.", p)
        add(depth, "opposite_owner_context_control", _opp(role), m, u, f"Collect opposite-role control marker for root thread: {reason}.", p)

    return FocusedThread(
        thread_id=thread_id,
        priority=score,
        root_endpoint=endpoint,
        root_method=method,
        root_reason=str(root.get("reason") or root.get("objective") or root.get("source_verdict") or "high-value thread"),
        impact_hits=hits,
        strategy=strategy,
        tasks=tasks,
    )


def run_focused_hunt_mode(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int | None = None,
    max_depth: int | None = None,
) -> FocusedHuntResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    top = int(top or os.getenv("ALISX_FOCUSED_HUNT_TOP", "3"))
    max_depth = int(max_depth or os.getenv("ALISX_FOCUSED_HUNT_MAX_DEPTH", "12"))
    roots = _select_threads(reports_dir, top=top)
    # Safety net: if strict selector returns zero, do not leave focused hunt dead.
    # Fall back to the highest-scored non-noise high-impact rows so TaskRunner gets real threads.
    if not roots:
        ranked = []
        seen = set()
        for item in _load_items(reports_dir):
            method, url = _method_url(item)
            if not url.startswith("http") or _is_noise(url, _blob(item)):
                continue
            score, _hits = _score(item)
            if score < 20:
                continue
            key = ("POST graphql" if "graphql" in url.lower() else method + " " + re.sub(r"[?].*$", "", url))
            if key in seen:
                continue
            seen.add(key)
            x = dict(item); x["focused_score"] = score; x["thread_key"] = key
            ranked.append((score, x))
        ranked.sort(key=lambda t: t[0], reverse=True)
        roots = [x for _s, x in ranked[:top]]
    threads = [_make_thread(i, root, reports_dir, max_depth=max_depth) for i, root in enumerate(roots, 1)]
    tasks = [t for th in threads for t in th.tasks]
    tasks.sort(key=lambda t: (-t.priority, t.thread_id, t.depth, t.task_id))
    result = FocusedHuntResult(time.time(), top, max_depth, len(threads), len(tasks), threads)
    _write_json(reports_dir / "FOCUSED_HUNT_MODE.json", asdict(result))
    _write_json(reports_dir / "FOCUSED_HUNT_TASKS.json", {"tasks": [asdict(t) for t in tasks]})
    lines = [
        "# ALIS X — Focused Hunt Mode",
        "",
        "Top-3 thread hunter: ignore broad noise, hold one high-value thread at a time, and pursue deterministic owner/entity/impact closure.",
        "",
        f"- threads: **{len(threads)}**",
        f"- tasks: **{len(tasks)}**",
        f"- max_depth: **{max_depth}**",
        "",
        "## Safety/quality contract",
        "- Do not promote similarity to confirmed impact.",
        "- Promote only deterministic owner/entity/impact mismatch.",
        "- Continue a thread while evidence improves; stop at confirmed/dismissed/manual-context/max-depth.",
        "- Avoid static/public/config routes unless they are needed as controls.",
        "",
    ]
    for th in threads:
        lines += [
            f"## {th.thread_id} — priority {th.priority}",
            f"- root: `{th.root_method} {th.root_endpoint}`",
            f"- reason: {th.root_reason}",
            f"- impact_hits: `{th.impact_hits}`",
            "- strategy:",
        ]
        for s in th.strategy:
            lines.append(f"  - {s}")
        lines.append("- first tasks:")
        for t in th.tasks[:12]:
            lines.append(f"  - `{t.task_id}` depth={t.depth} role={t.role} `{t.method} {t.endpoint}` — {t.family}")
        lines.append("")
    (reports_dir / "FOCUSED_HUNT_MODE.md").write_text("\n".join(lines), encoding="utf-8")
    return result


if __name__ == "__main__":
    r = run_focused_hunt_mode()
    print(json.dumps(asdict(r), indent=2, ensure_ascii=False, default=str))
