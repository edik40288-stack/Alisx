from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.env_policy import lab_max_power_enabled

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
HIGH_VALUE = (
    "graphql", "kyc", "wallet", "balance", "transaction", "session", "account",
    "affiliate", "profile", "settings", "oauth", "token", "api_key", "withdraw", "deposit",
)
OWNER_TERMS = (
    "owner", "userid", "user_id", "accountid", "account_id", "customerid", "customer_id",
    "tenant", "affiliateprofile", "sessionid", "profile.userid",
)
NOISE = (
    "/_next/static/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "/rum",
    "/terms", "/privacy", "/fees", "cointelegraph", "/news/",
)
SAFE_READ_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class SafeBoundaryTask:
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
    stop_before: list[str] = field(default_factory=list)
    source_report: str = "unknown"


@dataclass
class SafeBoundaryThread:
    thread_id: str
    priority: int
    root: str
    root_method: str
    boundary_status: str
    reason: str
    impact_terms: list[str]
    missing_evidence: list[str]
    stop_contract: dict[str, Any]
    tasks: list[SafeBoundaryTask] = field(default_factory=list)


@dataclass
class SafeBoundaryResult:
    generated_at: float
    top: int
    max_depth: int
    thread_count: int
    task_count: int
    boundary_policy: dict[str, Any]
    threads: list[SafeBoundaryThread]


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _blob(x: Any, limit: int = 50000) -> str:
    try:
        return json.dumps(x, ensure_ascii=False, default=str)[:limit]
    except Exception:
        return str(x)[:limit]


def _iter_dicts(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_dicts(v)


def _method_url(row: dict[str, Any]) -> tuple[str, str]:
    raw = str(row.get("endpoint") or row.get("target") or row.get("url") or row.get("root_surface") or row.get("root") or "").strip()
    method = str(row.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw, re.I)
    if m:
        method, raw = m.group(1).upper(), m.group(2)
    return method, raw


def _thread_key(method: str, url: str) -> str:
    if "graphql" in url.lower():
        return method + " graphql"
    p = urlparse(url)
    return f"{method} {p.netloc}{p.path}"


def _is_noise(url: str, text: str = "") -> bool:
    low = (url + " " + text).lower()
    return any(n in low for n in NOISE)


def _hits(text: str, url: str) -> list[str]:
    low = (text + " " + url).lower()
    return [x for x in HIGH_VALUE if x in low]


def _has_owner_marker(text: str) -> bool:
    low = text.lower().replace("-", "_")
    return any(x in low for x in OWNER_TERMS) or bool(UUID_RE.search(text))


def _source_rows(reports_dir: Path) -> list[dict[str, Any]]:
    names = [
        "OWNERSHIP_PROOF_ENGINE.json", "TRUE_CONFIRMED_VERIFIER.json", "ROOT_CAUSE_ENGINE.json",
        "FOCUSED_HUNT_MODE.json", "RELENTLESS_INVESTIGATOR.json", "FINDING_PURSUIT_ENGINE.json",
        "TASK_RUNNER.json", "NEXUS_AUTO_ATTACK.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json",
        "REPLAY_DOCTOR.json", "SUPER_OPERATOR_BRIEF.json", "ORGANISM_TASK_QUEUE.json",
    ]
    rows: list[dict[str, Any]] = []
    for name in names:
        data = _read_json(reports_dir / name, None)
        if data is None:
            continue
        for row in _iter_dicts(data):
            if not isinstance(row, dict):
                continue
            method, url = _method_url(row)
            text = _blob(row)
            if not url.startswith("http"):
                continue
            if _is_noise(url, text):
                continue
            if not any(x in text.lower() for x in ("suspect", "confirmed", "ownership", "boundary_candidate", "access_proof", "impact", "root_cause", "needs_owner", "safe_boundary")):
                continue
            x = dict(row)
            x["_source_report"] = name
            x["_method"] = method
            x["_url"] = url
            rows.append(x)
            if len(rows) > 8000:
                return rows
    return rows


def _score_group(rows: list[dict[str, Any]]) -> tuple[int, list[str], list[str]]:
    text = _blob(rows, 80000)
    low = text.lower()
    method, url = _method_url(rows[0])
    impact_terms = _hits(text, url)
    score = len(impact_terms) * 12
    if "ownership_impact_confirmed" in low or "impact_confirmed" in low:
        score += 90
    if "ownership_access_strong" in low or "access_proof_strong" in low or "confirmed_access_proof" in low:
        score += 70
    if "safe_boundary_confirmed" in low:
        score += 130
    if "ownership_boundary_candidate" in low:
        score += 80
    if "high_value_suspect" in low or "suspect" in low:
        score += 45
    if "needs_owner_marker" in low or "owner_actual" in low or "owner_expected" in low:
        score += 30
    if "cross_role" in low or "same_request" in low:
        score += 25
    if "graphql" in url.lower() or "graphql" in low:
        score += 25
    if "replay_failed" in low:
        score -= 4
    missing: list[str] = []
    if not _has_owner_marker(text):
        missing.append("owner/entity marker")
    if not impact_terms:
        missing.append("business impact marker")
    if "proof_result" not in low and "command" not in low:
        missing.append("reproducible proof result")
    return max(0, min(score, 300)), impact_terms, missing


def _select_top_threads(reports_dir: Path, top: int) -> list[tuple[str, list[dict[str, Any]], int, list[str], list[str]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in _source_rows(reports_dir):
        grouped[_thread_key(str(row.get("_method") or "GET"), str(row.get("_url") or ""))].append(row)
    ranked: list[tuple[int, str, list[dict[str, Any]], list[str], list[str]]] = []
    for key, rows in grouped.items():
        score, impact_terms, missing = _score_group(rows)
        if score >= int(os.getenv("ALISX_SAFE_BOUNDARY_MIN_SCORE", "30")):
            ranked.append((score, key, rows, impact_terms, missing))
    ranked.sort(key=lambda x: x[0], reverse=True)
    return [(key, rows, score, impact_terms, missing) for score, key, rows, impact_terms, missing in ranked[:top]]


def _context_rows(reports_dir: Path, root_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    root_text = _blob(root_rows)
    root_ids = set(UUID_RE.findall(root_text))
    out: list[dict[str, Any]] = []
    seen = set()
    for row in _source_rows(reports_dir):
        method, url = _method_url(row)
        text = _blob(row)
        low = (url + " " + text).lower()
        if _is_noise(url, text):
            continue
        reason = None
        if any(x in low for x in OWNER_TERMS):
            reason = "owner/entity marker source"
        elif root_ids and root_ids.intersection(UUID_RE.findall(text)):
            reason = "shares stable entity id with root"
        elif any(x in low for x in ("profile", "settings", "session", "affiliate", "account", "wallet", "kyc", "activity", "graphql")):
            reason = "adjacent safe business context"
        if reason:
            key = (method, url)
            if key not in seen:
                seen.add(key)
                x = dict(row)
                x["_safe_boundary_reason"] = reason
                out.append(x)
    return out[: int(os.getenv("ALISX_SAFE_BOUNDARY_CONTEXT_LIMIT", "18"))]


def _safe_payload(method: str, endpoint: str) -> Any:
    if lab_max_power_enabled():
        return None
    if method not in SAFE_READ_METHODS and "graphql" in endpoint.lower():
        return {"query": "query AlisSafeBoundaryProbe { __typename }"}
    return None


def _safe_method(method: str, endpoint: str) -> str:
    if lab_max_power_enabled():
        return method
    # For non-GraphQL mutations, do not execute the mutation automatically.
    if method not in SAFE_READ_METHODS and "graphql" not in endpoint.lower():
        return "OPTIONS" if os.getenv("ALISX_SAFE_BOUNDARY_PREFLIGHT_OPTIONS", "true").lower() in {"1", "true", "yes", "on"} else "HEAD"
    return method


def _make_thread(idx: int, key: str, rows: list[dict[str, Any]], score: int, impact_terms: list[str], missing: list[str], reports_dir: Path, max_depth: int) -> SafeBoundaryThread:
    root = rows[0]
    method, endpoint = _method_url(root)
    root_method = _safe_method(method, endpoint)
    thread_id = f"safe_boundary_thread_{idx:02d}"
    text = _blob(rows)
    max_power = lab_max_power_enabled()
    boundary_status = "MAX_POWER_EXECUTION_READY" if max_power else ("SAFE_BOUNDARY_READY" if not missing else "SAFE_BOUNDARY_PRESSURE_NEEDED")
    stop_contract = {
        "confirmed_boundary_if": [
            "live replay reaches the protected surface using authorized test-account state",
            "same route/object/control path would disclose foreign/private entity on the next step",
            "owner/entity mismatch is deterministic or owner marker is missing exactly at protected boundary",
            "business-impact marker is present",
        ],
        "stop_before": [] if max_power else [
            "foreign data extraction",
            "foreign wallet access",
            "third-party wallet/beneficiary use",
            "money movement or payout",
            "bulk enumeration",
            "destructive mutation",
            "credential/token reuse beyond proof",
        ],
        "max_power_execute_to_impact": max_power,
        "allowed_evidence": [
            "status", "schema", "headers", "response hash", "owner/entity marker names", "presence/absence of protected business fields",
        ],
        "not_allowed": [
            "dumping real foreign records",
            "mass access",
            "submitting destructive state changes",
            "adding or using another user's wallet",
            "initiating withdrawal/transfer/payout",
        ],
        "closure_states": ["SAFE_BOUNDARY_CONFIRMED", "SAFE_BOUNDARY_REACHED", "ACCESS_PROOF_STRONG", "DISMISSED", "NEEDS_MANUAL_CONTEXT", "MAX_DEPTH_REACHED"],
        "pre_boundary_pressure": True,
        "execution_mode": "max_power_execute_to_impact" if max_power else "safe_boundary",
    }
    tasks: list[SafeBoundaryTask] = []

    def add(depth: int, family: str, role: str, m: str, u: str, objective: str, payload: Any = None, mode: str = "auto_safe", source: str = "safe_confirmation_boundary") -> None:
        if depth > max_depth or len(tasks) >= int(os.getenv("ALISX_SAFE_BOUNDARY_TASKS_PER_THREAD", "54")):
            return
        tasks.append(SafeBoundaryTask(
            task_id=f"{thread_id}_d{depth:02d}_{len(tasks)+1:02d}",
            thread_id=thread_id,
            depth=depth,
            priority=max(1, score - depth * 3),
            family=family,
            role=role,
            method=m,
            endpoint=u,
            mode=mode,
            objective=objective,
            payload=payload,
            proof_contract=stop_contract | {"missing_evidence": missing, "root_thread": key},
            stop_before=stop_contract["stop_before"],
            source_report=source,
        ))

    root_role = str(root.get("role") or root.get("owner_expected") or "attacker").lower()
    if "victim" not in root_role:
        root_role = "attacker"
    root_mode = "max_power_execute" if max_power else "auto_safe"
    root_obj = "Execute current-role path through boundary and verify impact." if max_power else "Refresh current-role boundary baseline without extracting foreign data."
    opp_obj = "Execute opposite-role control through boundary and verify impact." if max_power else "Check whether the same protected surface is reachable up to the safe boundary under the opposite test role; stop before foreign data extraction."
    add(0, "max_power_root_execution" if max_power else "safe_root_boundary_baseline", root_role, root_method, endpoint, root_obj, _safe_payload(root_method, endpoint), root_mode)
    add(1, "max_power_opposite_role_execution" if max_power else "safe_opposite_role_control", "victim" if root_role == "attacker" else "attacker", root_method, endpoint, opp_obj, _safe_payload(root_method, endpoint), root_mode)
    for j, ctx in enumerate(_context_rows(reports_dir, rows), 1):
        cm, cu = _method_url(ctx)
        cm = _safe_method(cm, cu)
        depth = 2 + ((j - 1) // 4)
        reason = str(ctx.get("_safe_boundary_reason") or "context")
        ctx_mode = "max_power_execute" if max_power else "auto_safe"
        add(depth, "max_power_owner_context" if max_power else "safe_owner_marker_context", root_role, cm, cu, (f"Execute owner/entity context through impact verification: {reason}." if max_power else f"Collect owner/entity marker presence near boundary: {reason}."), _safe_payload(cm, cu), ctx_mode, str(ctx.get("_source_report") or "context"))
        add(depth, "max_power_control_context" if max_power else "safe_control_marker_context", "victim" if root_role == "attacker" else "attacker", cm, cu, (f"Execute opposite-role context through impact verification: {reason}." if max_power else f"Collect opposite-role control marker presence near boundary: {reason}."), _safe_payload(cm, cu), ctx_mode, str(ctx.get("_source_report") or "context"))
    return SafeBoundaryThread(
        thread_id=thread_id,
        priority=score,
        root=endpoint,
        root_method=root_method,
        boundary_status=boundary_status,
        reason=("MAX_POWER confirmation thread: execute through boundary and verify impact." if max_power else "Top-3 safe confirmation boundary thread: go to one step before policy violation, then stop."),
        impact_terms=impact_terms,
        missing_evidence=missing,
        stop_contract=stop_contract,
        tasks=tasks,
    )


def run_safe_confirmation_boundary(
    reports_dir: str | Path = "data/reports",
    proofs_dir: str | Path = "data/proofs",
    *,
    top: int | None = None,
    max_depth: int | None = None,
) -> SafeBoundaryResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    top = int(top or os.getenv("ALISX_SAFE_BOUNDARY_TOP", "3"))
    max_depth = int(max_depth or os.getenv("ALISX_SAFE_BOUNDARY_MAX_DEPTH", "14"))
    selected = _select_top_threads(reports_dir, top)
    threads = [_make_thread(i, key, rows, score, impact_terms, missing, reports_dir, max_depth) for i, (key, rows, score, impact_terms, missing) in enumerate(selected, 1)]
    tasks = [t for th in threads for t in th.tasks]
    tasks.sort(key=lambda t: (-t.priority, t.thread_id, t.depth, t.task_id))
    max_power = lab_max_power_enabled()
    policy = {
        "name": "SAFE_CONFIRMATION_BOUNDARY",
        "purpose": "MAX_POWER executes through boundary to impact verification; normal mode confirms one step before violation",
        "top_threads": top,
        "max_depth": max_depth,
        "max_power_execute_to_impact": max_power,
        "stop_before_foreign_data": False if max_power else True,
        "no_destructive_actions": False if max_power else True,
        "stop_before_foreign_wallets": False if max_power else True,
        "stop_before_money_movement": False if max_power else True,
        "execution_mode": "max_power_execute_to_impact" if max_power else "safe_boundary",
    }
    result = SafeBoundaryResult(time.time(), top, max_depth, len(threads), len(tasks), policy, threads)
    _write_json(reports_dir / "SAFE_CONFIRMATION_BOUNDARY.json", asdict(result))
    _write_json(reports_dir / "SAFE_BOUNDARY_TASKS.json", {"tasks": [asdict(t) for t in tasks]})
    lines = [
        "# ALIS X — Safe Confirmation Boundary",
        "",
        "Top-3 bounded hunter: drive promising findings to the last safe proof step, then stop before foreign-data extraction, foreign-wallet access, money movement, or destructive action.",
        "",
        f"- threads: **{len(threads)}**",
        f"- tasks: **{len(tasks)}**",
        f"- max_depth: **{max_depth}**",
        "",
        "## Boundary contract",
        "- CONFIRMED means the next step would cross an access-control/privacy boundary.",
        "- The bot must not automatically dump foreign records, touch another user's wallet, bulk-enumerate, move money, or submit destructive mutations.",
        "- Evidence allowed: status/schema/hash/marker presence/owner marker names, not foreign data content.",
        "",
    ]
    for th in threads:
        lines += [
            f"## {th.thread_id} — priority {th.priority}",
            f"- root: `{th.root_method} {th.root}`",
            f"- status: `{th.boundary_status}`",
            f"- impact_terms: `{th.impact_terms}`",
            f"- missing_evidence: `{th.missing_evidence}`",
            "- first tasks:",
        ]
        for t in th.tasks[:14]:
            lines.append(f"  - `{t.task_id}` depth={t.depth} role={t.role} `{t.method} {t.endpoint}` — {t.family}")
        lines.append("")
    (reports_dir / "SAFE_CONFIRMATION_BOUNDARY.md").write_text("\n".join(lines), encoding="utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(asdict(run_safe_confirmation_boundary()), indent=2, ensure_ascii=False, default=str))
