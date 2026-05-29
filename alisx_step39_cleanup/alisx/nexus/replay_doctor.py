from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

ERROR_RULES = [
    ("dead_browser_context", ("target page", "targetclosed", "browser has been closed", "context or browser has been closed", "page.is_closed")),
    ("navigation_disabled", ("navigation_disabled", "route_trigger_navigation_disabled")),
    ("cors_or_browser_fetch_blocked", ("failed to fetch", "cors", "networkerror", "load failed")),
    ("timeout", ("timeout", "timed out", "exceeded")),
    ("missing_context", ("no_browser_context", "no_context", "connect_over_cdp")),
    ("csrf_or_auth_context", ("csrf", "xsrf", "unauthorized", "forbidden", "401", "403")),
    ("stale_graphql_or_rsc_state", ("graphql", "_rsc", "next-router", "operation", "variables")),
]
NOISE_URL = ("/_next/static/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "/rum", "/news", "cointelegraph")
HIGH_VALUE = ("graphql", "account", "wallet", "balance", "transaction", "affiliate", "session", "settings", "profile", "kyc", "withdraw", "deposit", "activity", "token", "oauth")


@dataclass
class ReplayFinding:
    category: str
    verdict: str
    endpoint: str
    method: str
    role: str
    source_report: str
    reason: str
    suggested_fallback: str
    priority: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ReplayDoctorResult:
    generated_at: float
    total_rows_seen: int
    problem_count: int
    categories: dict[str, int]
    suggested_fallbacks: dict[str, int]
    findings: list[ReplayFinding]


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _iter_dicts(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_dicts(v)


def _endpoint(row: dict[str, Any]) -> tuple[str, str]:
    raw = str(row.get("endpoint") or row.get("target") or row.get("target_url") or row.get("url") or "").strip()
    method = str(row.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw, re.I)
    if m:
        return m.group(1).upper(), m.group(2)
    return method, raw


def _classify(row: dict[str, Any]) -> tuple[str, str]:
    blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:12000]
    for cat, needles in ERROR_RULES:
        if any(n in blob for n in needles):
            return cat, _fallback_for(cat, row)
    method, url = _endpoint(row)
    low = url.lower() + " " + blob
    if "replay_failed" in blob or "replay_degraded" in blob:
        if "graphql" in low:
            return "stale_graphql_or_rsc_state", "refresh_graphql_operation_from_live_page_then_retry"
        if "_rsc" in low or "next" in low:
            return "stale_graphql_or_rsc_state", "route_memory_or_browser_action_replay_not_raw_http"
        return "unknown_replay_failure", "try_live_page_fetch_then_context_request_then_browser_action"
    return "not_replay_problem", "none"


def _fallback_for(cat: str, row: dict[str, Any]) -> str:
    return {
        "dead_browser_context": "reconnect_cdp_recreate_page_retry_once",
        "navigation_disabled": "use_current_page_fetch_or_route_memory_without_reload",
        "cors_or_browser_fetch_blocked": "context_request_with_live_cookies_then_route_memory",
        "timeout": "shorten_task_retry_once_then_skip",
        "missing_context": "verify_chrome_cdp_alive_before_stage",
        "csrf_or_auth_context": "extract_runtime_token_and_csrf_from_storage_then_retry",
        "stale_graphql_or_rsc_state": "refresh_graphql_variables_from_last_live_response_or_browser_action",
    }.get(cat, "try_live_page_fetch_then_context_request_then_browser_action")


def _score(row: dict[str, Any], cat: str) -> int:
    method, url = _endpoint(row)
    blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:8000]
    score = 10
    if any(x in url.lower() or x in blob for x in HIGH_VALUE):
        score += 40
    if any(x in url.lower() for x in NOISE_URL):
        score -= 50
    if cat in {"dead_browser_context", "stale_graphql_or_rsc_state", "csrf_or_auth_context"}:
        score += 25
    if str(row.get("verdict") or "").upper() in {"SUSPECT", "HIGH_VALUE_SUSPECT", "REPLAY_FAILED", "REPLAY_DEGRADED"}:
        score += 20
    return max(0, min(score, 100))


def run_replay_doctor(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> ReplayDoctorResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    sources = [
        "NEXUS_AUTO_ATTACK.json", "WIDE_HUNTER_MATRIX.json", "PRECISION_HUNTER.json", "TASK_RUNNER.json",
        "FULL_AUTO_SUMMARY.json", "PIPELINE_HEALTH.json", "REPLAY_RELIABILITY.json", "SUPER_OPERATOR_BRIEF.json",
    ]
    findings: list[ReplayFinding] = []
    total = 0
    seen = set()
    for name in sources:
        data = _read_json(reports_dir / name, None)
        if data is None:
            continue
        for row in _iter_dicts(data):
            total += 1
            blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:12000]
            if not any(x in blob for x in ("replay_failed", "replay_degraded", "targetclosed", "target page", "timeout", "no_browser_context", "failed to fetch")):
                continue
            cat, fb = _classify(row)
            if cat == "not_replay_problem":
                continue
            method, url = _endpoint(row)
            key = (cat, method, url, str(row.get("role") or row.get("source_role") or "unknown"), name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(ReplayFinding(
                category=cat,
                verdict=str(row.get("verdict") or row.get("status") or "REPLAY_PROBLEM"),
                endpoint=url,
                method=method,
                role=str(row.get("role") or row.get("source_role") or "unknown"),
                source_report=name,
                reason=str(row.get("reason") or row.get("error") or row.get("actual") or cat)[:500],
                suggested_fallback=fb,
                priority=_score(row, cat),
                evidence={"template": row.get("template"), "engine": row.get("engine"), "status": row.get("status"), "actual": row.get("actual")},
            ))
    findings.sort(key=lambda f: (-f.priority, f.category, f.endpoint))
    cats = Counter(f.category for f in findings)
    fbs = Counter(f.suggested_fallback for f in findings)
    result = ReplayDoctorResult(time.time(), total, len(findings), dict(cats), dict(fbs), findings[:500])
    (reports_dir / "REPLAY_DOCTOR.json").write_text(json.dumps(asdict(result), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Replay Doctor", "", "Classifies why replay degraded/failed and tells the executor which fallback to use next.", "", f"- rows_seen: **{total}**", f"- replay_problems: **{len(findings)}**", "", "## Categories"]
    for k, v in cats.most_common():
        lines.append(f"- **{k}**: {v}")
    lines += ["", "## Fallback pressure"]
    for k, v in fbs.most_common():
        lines.append(f"- **{k}**: {v}")
    lines += ["", "## Top replay blockers"]
    for f in findings[:80]:
        lines.append(f"- **{f.category}** priority={f.priority} `{f.method} {f.endpoint}` role=`{f.role}` from `{f.source_report}` → {f.suggested_fallback}")
    (reports_dir / "REPLAY_DOCTOR.md").write_text("\n".join(lines), encoding="utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(asdict(run_replay_doctor()), indent=2, ensure_ascii=False, default=str))
