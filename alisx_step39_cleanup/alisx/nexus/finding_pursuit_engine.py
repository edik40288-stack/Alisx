from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
HIGH_IMPACT_TERMS = (
    "graphql", "kyc", "wallet", "balance", "account", "customer", "session", "security",
    "affiliate", "referral", "transaction", "activity", "pnl", "deposit", "withdraw",
    "billing", "subscription", "developer", "api_key", "token", "oauth", "webhook",
)
NOISE_TERMS = ("/_next/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "/rum", "/fees", "/terms", "/privacy")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _blob(x: Any, limit: int = 20000) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(x)[:limit]


def _endpoint_method(item: dict[str, Any]) -> tuple[str, str]:
    raw = str(item.get("endpoint") or item.get("target") or item.get("url") or item.get("target_endpoint") or "")
    method = str(item.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw.strip(), re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2)
    return method, raw.strip()


def _is_noise(url: str, text: str = "") -> bool:
    low = (url + " " + text).lower()
    return any(n in low for n in NOISE_TERMS)


def _impact_score(item: dict[str, Any]) -> tuple[int, list[str]]:
    method, endpoint = _endpoint_method(item)
    text = _blob(item).lower()
    hits = [t for t in HIGH_IMPACT_TERMS if t in text]
    score = len(hits) * 10
    verdict = str(item.get("verdict") or item.get("source_verdict") or "").upper()
    if "IMPACT_CONFIRMED" in verdict or "OWNERSHIP_IMPACT_CONFIRMED" in verdict:
        score += 100
    elif "CONFIRMED" in verdict or "ACCESS_PROOF" in verdict:
        score += 70
    elif "HIGH_VALUE_SUSPECT" in verdict or "SUSPECT" in verdict or "REVIEW" in verdict:
        score += 45
    if "cross_role" in text or "ownership" in text or "owner" in text:
        score += 35
    if "needs_owner_marker" in text or "needs impact" in text or "owner_actual" in text:
        score += 25
    if method in {"POST", "PATCH", "PUT"} and ("graphql" in endpoint.lower() or "/api/" in endpoint.lower()):
        score += 15
    if _is_noise(endpoint, text):
        score -= 80
    return max(0, min(250, score)), hits


def _load_source_items(reports_dir: Path) -> list[dict[str, Any]]:
    names = [
        "TRUE_CONFIRMED_VERIFIER.json",
        "OWNERSHIP_PROOF_ENGINE.json",
        "NEXUS_AUTO_ATTACK.json",
        "TASK_RUNNER.json",
        "PRECISION_HUNTER.json",
        "WIDE_HUNTER_MATRIX.json",
        "ORGANISM_TASK_QUEUE.json",
        "AI_TASK_BRIDGE.json",
    ]
    items: list[dict[str, Any]] = []
    for name in names:
        data = _read_json(reports_dir / name, [])
        if isinstance(data, dict):
            data = data.get("results") or data.get("findings") or data.get("tasks") or data.get("proofs") or data.get("items") or []
        if isinstance(data, list):
            for row in data[:1500]:
                if isinstance(row, dict):
                    r = dict(row)
                    r["_source_report"] = name
                    items.append(r)
    return items


def _extract_ids(item: dict[str, Any]) -> list[str]:
    return sorted(set(UUID_RE.findall(_blob(item))))[:20]


def _role_from_item(item: dict[str, Any]) -> str:
    role = str(item.get("role") or item.get("owner_expected") or item.get("source_role") or "attacker").lower()
    if "victim" in role:
        return "victim"
    return "attacker"


def _opposite(role: str) -> str:
    return "victim" if role == "attacker" else "attacker"


@dataclass
class PursuitTask:
    task_id: str
    parent_id: str
    priority: int
    family: str
    role: str
    method: str
    endpoint: str
    mode: str
    objective: str
    missing_evidence: list[str] = field(default_factory=list)
    proof_contract: dict[str, Any] = field(default_factory=dict)
    payload: Any = None
    source_report: str = "unknown"
    parent_verdict: str = "UNKNOWN"
    max_depth: int = 3


@dataclass
class PursuitResult:
    generated_at: float
    candidates_seen: int
    task_count: int
    closure_policy: dict[str, Any]
    tasks: list[PursuitTask] = field(default_factory=list)


def _candidate_endpoints_from_context(reports_dir: Path, ids: list[str]) -> list[tuple[str, str]]:
    """Find safe owner/context endpoints already seen in reports.

    This does not invent exploit paths. It reuses observed high-value GET/API endpoints
    that are likely to reveal deterministic owner/account markers needed to close a
    suspect as CONFIRMED or DISMISSED.
    """
    endpoints: list[tuple[str, str]] = []
    for row in _load_source_items(reports_dir):
        method, endpoint = _endpoint_method(row)
        if not endpoint.startswith("http"):
            continue
        low = endpoint.lower()
        if _is_noise(endpoint):
            continue
        if method not in SAFE_METHODS and "graphql" not in low:
            continue
        if any(x in low for x in ("customer", "kyc", "session", "profile", "affiliate", "account", "activity", "wallet", "graphql")):
            endpoints.append((method, endpoint))
        elif ids and any(i in endpoint for i in ids):
            endpoints.append((method, endpoint))
    dedup: list[tuple[str, str]] = []
    seen = set()
    for m, u in endpoints:
        key = (m, u)
        if key not in seen:
            seen.add(key); dedup.append(key)
    return dedup[:40]


def _make_tasks_for_candidate(idx: int, item: dict[str, Any], reports_dir: Path) -> list[PursuitTask]:
    method, endpoint = _endpoint_method(item)
    if not endpoint.startswith("http") or _is_noise(endpoint, _blob(item)):
        return []
    score, hits = _impact_score(item)
    if score < int(os.getenv("ALISX_PURSUIT_MIN_SCORE", "55")):
        return []
    role = _role_from_item(item)
    verdict = str(item.get("verdict") or item.get("source_verdict") or "UNKNOWN")
    source = str(item.get("_source_report") or item.get("source_report") or "unknown")
    ids = _extract_ids(item)
    low = _blob(item).lower()
    missing: list[str] = []
    if "owner" not in low and "userid" not in low and "user_id" not in low and "accountid" not in low and "account_id" not in low:
        missing.append("owner_marker")
    if not ids:
        missing.append("entity_id")
    if not hits:
        missing.append("business_impact_term")
    if "replay_failed" in low or "replay_degraded" in low:
        missing.append("fresh_replay")
    if "graphql" in endpoint.lower():
        missing.append("graphql_operation_context")
    if not missing:
        missing.append("deterministic_cross_role_control")

    parent_id = f"pursuit_parent_{idx:04d}"
    tasks: list[PursuitTask] = []
    # 1) Re-validate the exact interesting endpoint from both roles.
    for t_role in (role, _opposite(role)):
        mode = "auto_safe" if method in SAFE_METHODS else "guarded"
        payload = None
        if method not in SAFE_METHODS and "graphql" in endpoint.lower():
            payload = {"query": "query KraevedPursuitBoundaryProbe { __typename }"}
        elif method not in SAFE_METHODS:
            payload = {"alis_pursuit_validation": parent_id, "note": "guarded deterministic follow-up; no destructive submit"}
        tasks.append(PursuitTask(
            task_id=f"pursuit_{idx:04d}_{len(tasks)+1:02d}", parent_id=parent_id, priority=score,
            family="cross_role_closure", role=t_role, method=method, endpoint=endpoint,
            mode=mode, objective="Re-check the same high-value suspect from both live roles and require deterministic owner/entity diff before promotion.",
            missing_evidence=missing, source_report=source, parent_verdict=verdict,
            proof_contract={
                "confirmed_if": "same endpoint returns another role's owner/account/customer/session marker plus private business field",
                "dismiss_if": "response is shared platform config, sanitized empty object, or owner marker matches current role",
                "continue_if": "owner marker absent but business marker present; run owner_marker_hunt tasks",
                "requires": ["baseline_role", "opposite_role", "owner_marker", "entity_id", "impact_term", "deterministic_diff"],
            }, payload=payload,
        ))
    # 2) Hunt missing owner/entity markers on observed adjacent endpoints.
    for j, (m, u) in enumerate(_candidate_endpoints_from_context(reports_dir, ids)[:int(os.getenv("ALISX_PURSUIT_CONTEXT_ENDPOINTS", "10"))], 1):
        if u == endpoint and m == method:
            continue
        tasks.append(PursuitTask(
            task_id=f"pursuit_{idx:04d}_ctx_{j:02d}", parent_id=parent_id, priority=max(10, score - 10),
            family="owner_marker_hunt", role=role, method=m, endpoint=u,
            mode="auto_safe" if m in SAFE_METHODS else "guarded",
            objective="Collect deterministic owner/account/customer/session markers needed to close the parent suspect automatically.",
            missing_evidence=["owner_marker", "entity_relation"], source_report=source, parent_verdict=verdict,
            proof_contract={
                "confirmed_if": "context endpoint reveals current-role owner marker that can be compared against parent suspect response",
                "dismiss_if": "no stable owner/entity marker after both roles and adjacent context endpoints",
                "requires": ["owner_marker", "entity_relation", "role_label"],
            },
            payload={"query": "query KraevedOwnerMarkerProbe { __typename }"} if "graphql" in u.lower() and m not in SAFE_METHODS else None,
        ))
        if len(tasks) >= int(os.getenv("ALISX_PURSUIT_TASKS_PER_FINDING", "8")):
            break
    return tasks


def run_finding_pursuit_engine(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int | None = None,
) -> PursuitResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    top = top or int(os.getenv("ALISX_PURSUIT_TOP", "35"))
    items = _load_source_items(reports_dir)
    ranked: list[tuple[int, dict[str, Any]]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in items:
        method, endpoint = _endpoint_method(item)
        if not endpoint.startswith("http"):
            continue
        verdict = str(item.get("verdict") or item.get("source_verdict") or "").upper()
        text = _blob(item).lower()
        if not any(x in verdict for x in ("SUSPECT", "REVIEW", "CONFIRMED", "ACCESS_PROOF")) and "needs_owner_marker" not in text:
            continue
        score, _hits = _impact_score(item)
        key = (method, endpoint, str(item.get("_source_report") or ""))
        if key in seen:
            continue
        seen.add(key)
        ranked.append((score, item))
    ranked.sort(key=lambda x: x[0], reverse=True)
    tasks: list[PursuitTask] = []
    for i, (_score, item) in enumerate(ranked[:top], 1):
        tasks.extend(_make_tasks_for_candidate(i, item, reports_dir))
    tasks.sort(key=lambda t: (-t.priority, t.family, t.task_id))
    max_tasks = int(os.getenv("ALISX_PURSUIT_MAX_TASKS", "220"))
    tasks = tasks[:max_tasks]
    policy = {
        "purpose": "close HIGH_VALUE_SUSPECT/SUSPECT findings instead of leaving them for manual review",
        "closure_states": ["IMPACT_CONFIRMED", "ACCESS_PROOF_STRONG", "DISMISSED", "NEEDS_MANUAL_CONTEXT"],
        "safe_bounds": "read-first, guarded non-read, destructive actions blocked by existing safety gates",
        "max_depth": int(os.getenv("ALISX_PURSUIT_MAX_DEPTH", "3")),
        "min_score": int(os.getenv("ALISX_PURSUIT_MIN_SCORE", "55")),
    }
    result = PursuitResult(time.time(), len(ranked), len(tasks), policy, tasks)
    _write_json(reports_dir / "FINDING_PURSUIT_ENGINE.json", asdict(result))
    _write_json(reports_dir / "FINDING_PURSUIT_TASKS.json", {"tasks": [asdict(t) for t in tasks]})
    lines = [
        "# ALIS X — Finding Pursuit Engine",
        "",
        "This is the closure loop: high-value suspects are converted into follow-up evidence tasks until they can become CONFIRMED, DISMISSED, or NEEDS_MANUAL_CONTEXT.",
        "",
        f"- candidates_seen: **{len(ranked)}**",
        f"- task_count: **{len(tasks)}**",
        f"- max_depth: **{policy['max_depth']}**",
        "",
        "## Closure policy",
    ]
    for k, v in policy.items():
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Top pursuit tasks"]
    for t in tasks[:80]:
        lines += [
            f"### {t.task_id} — {t.family}",
            f"- priority: **{t.priority}**",
            f"- role/method: `{t.role}` / `{t.method}`",
            f"- endpoint: `{t.endpoint}`",
            f"- missing: `{t.missing_evidence}`",
            f"- objective: {t.objective}",
            f"- parent: `{t.parent_id}` from `{t.source_report}` / `{t.parent_verdict}`",
            "",
        ]
    (reports_dir / "FINDING_PURSUIT_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")
    return result
