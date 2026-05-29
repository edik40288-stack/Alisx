from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HIGH_IMPACT = ("account", "wallet", "balance", "transaction", "affiliate", "session", "kyc", "profile", "settings", "oauth", "token", "withdraw", "deposit", "graphql")
OWNER = ("owner", "userid", "user_id", "accountid", "account_id", "customer", "session", "affiliateprofile", "tenant")
NOISE = ("/_next/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "/rum", "cointelegraph", "/news")

@dataclass
class RootCauseThread:
    thread_id: str
    root_surface: str
    symptom: str
    suspected_root_cause: str
    missing_evidence: list[str]
    next_minimal_steps: list[str]
    confidence: int
    source_items: list[dict[str, Any]] = field(default_factory=list)

@dataclass
class RootCauseResult:
    generated_at: float
    thread_count: int
    threads: list[RootCauseThread]


def _read_json(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return default

def _iter_dicts(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values(): yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for v in obj: yield from _iter_dicts(v)

def _method_url(row: dict[str, Any]) -> tuple[str, str]:
    raw = str(row.get("endpoint") or row.get("target") or row.get("url") or row.get("root") or "").strip()
    method = str(row.get("method") or "GET").upper()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://.+)$", raw, re.I)
    if m: return m.group(1).upper(), m.group(2)
    return method, raw

def _key(url: str, method: str) -> str:
    if "graphql" in url.lower(): return method + " graphql"
    p = urlparse(url)
    return f"{method} {p.netloc}{p.path}"

def _score(rows: list[dict[str, Any]]) -> int:
    blob = json.dumps(rows, ensure_ascii=False, default=str).lower()[:30000]
    score = 0
    for t in HIGH_IMPACT:
        if t in blob: score += 8
    if "ownership_impact_confirmed" in blob or "impact_confirmed" in blob: score += 70
    if "ownership_access_strong" in blob or "access_proof" in blob: score += 50
    if "needs_owner_marker" in blob or "owner_actual" in blob: score += 20
    if "replay_failed" in blob or "replay_degraded" in blob: score -= 10
    return max(0, min(score, 100))

def run_root_cause_engine(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> RootCauseResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    sources = ["OWNERSHIP_PROOF_ENGINE.json", "TRUE_CONFIRMED_VERIFIER.json", "NEXUS_AUTO_ATTACK.json", "TASK_RUNNER.json", "FOCUSED_HUNT_MODE.json", "RELENTLESS_INVESTIGATOR.json", "REPLAY_DOCTOR.json"]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for name in sources:
        data = _read_json(reports_dir / name, None)
        if data is None: continue
        for row in _iter_dicts(data):
            method, url = _method_url(row)
            if not url.startswith("http") or any(n in url.lower() for n in NOISE): continue
            blob = json.dumps(row, ensure_ascii=False, default=str).lower()[:8000]
            if not any(x in blob for x in ("suspect", "confirmed", "ownership", "needs_owner", "replay", "impact")): continue
            x = dict(row); x["_source_report"] = name; grouped[_key(url, method)].append(x)
    threads: list[RootCauseThread] = []
    for idx, (k, rows) in enumerate(sorted(grouped.items(), key=lambda kv: _score(kv[1]), reverse=True)[:20], 1):
        score = _score(rows)
        if score < 20: continue
        blob = json.dumps(rows, ensure_ascii=False, default=str).lower()[:30000]
        missing = []
        if not any(o in blob for o in OWNER): missing.append("explicit owner/account/user marker")
        if "impact" not in blob and not any(t in blob for t in ("balance", "wallet", "kyc", "session", "token", "affiliate")): missing.append("business impact field")
        if "replay_failed" in blob or "replay_degraded" in blob: missing.append("stable fresh replay")
        symptom = "ownership boundary anomaly" if "ownership" in blob or "cross_role" in blob else "high-value replay/signal anomaly"
        suspected = "authorization scoped by frontend/session state rather than deterministic server-side object ownership" if "owner" in blob or "cross_role" in blob else "stateful business-flow mismatch that needs minimization"
        steps = [
            "replay correct-role baseline from live browser without page refresh",
            "replay opposite-role control with captured auth stripped and live session only",
            "extract owner/entity markers from adjacent profile/session/account endpoints",
            "minimize to smallest endpoint/field/value that flips access or owner evidence",
            "close as IMPACT_CONFIRMED only with owner/entity + business field; otherwise DISMISSED/NEEDS_MANUAL_CONTEXT",
        ]
        method_url = str(rows[0].get("endpoint") or rows[0].get("target") or k)
        threads.append(RootCauseThread(f"root_cause_{idx:02d}", method_url, symptom, suspected, missing, steps, score, rows[:12]))
    result = RootCauseResult(time.time(), len(threads), threads)
    (reports_dir / "ROOT_CAUSE_ENGINE.json").write_text(json.dumps(asdict(result), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Root Cause Engine", "", "Turns symptoms into minimal root-cause hypotheses and closure steps.", "", f"- threads: **{len(threads)}**", ""]
    for th in threads:
        lines += [f"## {th.thread_id} — confidence {th.confidence}", f"- root_surface: `{th.root_surface}`", f"- symptom: {th.symptom}", f"- suspected_root_cause: {th.suspected_root_cause}", "- missing_evidence:"]
        lines += [f"  - {m}" for m in th.missing_evidence] or ["  - none"]
        lines.append("- next_minimal_steps:")
        lines += [f"  - {s}" for s in th.next_minimal_steps]
        lines.append("")
    (reports_dir / "ROOT_CAUSE_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")
    return result

if __name__ == "__main__":
    print(json.dumps(asdict(run_root_cause_engine()), indent=2, ensure_ascii=False, default=str))
