from __future__ import annotations

"""Ownership Precision Filter.

Reduces ownership noise before proof convergence. It does not mark findings as
vulnerabilities. It classifies whether a thread has enough owner/entity/role
binding to be useful for bounded proof work.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
OWNER_WORDS = re.compile(r"(owner|user[_-]?id|account[_-]?id|customer[_-]?id|wallet[_-]?id|session[_-]?id|email|phone|sub\b|subject)", re.I)
NOISE_RE = re.compile(r"(_next/static|/static/|/cdn-cgi/rum|telemetry|analytics|\.js($|\?)|\.css($|\?)|\.png|\.svg|terms|privacy|fees)", re.I)
HIGH_VALUE_RE = re.compile(r"(graphql|wallet|withdraw|deposit|kyc|session|oauth|account|transaction|beneficiar|security|affiliate)", re.I)


def _read(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return default


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("results","findings","promoted_threads","elite_proof_threads","threads","boundary_threads","tasks","execution_steps"):
            if isinstance(data.get(key), list): return [x for x in data[key] if isinstance(x, dict)]
    return []


def _endpoint(x: dict[str, Any]) -> str:
    ep = str(x.get("endpoint") or x.get("target") or x.get("url") or x.get("root_surface") or "")
    if ep.startswith(("GET ","POST ","PUT ","PATCH ","DELETE ")): ep = ep.split(" ",1)[1]
    return ep


def _fingerprint(ep: str) -> str:
    ep = re.sub(r"[?&](state|code|token|authuser|prompt|scope|iss)=[^&]+", "", ep)
    ep = UUID_RE.sub("{uuid}", ep)
    return ep[:220]


@dataclass
class PrecisionRow:
    row_id: str
    source_report: str
    verdict: str
    endpoint: str
    precision_score: int
    owner_marker_strength: int
    role_binding_strength: int
    impact_strength: int
    status: str
    reason: str
    evidence_markers: list[str] = field(default_factory=list)
    original_verdict: str = ""


@dataclass
class PrecisionResult:
    generated_at: float
    input_count: int
    kept_count: int
    rejected_count: int
    duplicate_count: int
    rows: list[PrecisionRow]
    next_best_actions: list[str]


def _score(row: dict[str, Any], source: str) -> PrecisionRow:
    blob = json.dumps(row, ensure_ascii=False, default=str)
    low = blob.lower()
    ep = _endpoint(row)
    markers = []
    owner_hits = OWNER_WORDS.findall(blob)
    ids = UUID_RE.findall(blob)
    owner_strength = min(45, len(set(owner_hits)) * 7 + min(16, len(set(ids)) * 4))
    if row.get("owner_fields"): owner_strength += 25; markers.append("owner_fields")
    if row.get("lineage_score"): owner_strength += min(24, int(row.get("lineage_score") or 0)//4); markers.append("lineage_score")
    if str(row.get("status") or "").startswith("LINEAGE_STRONG"): owner_strength += 22; role_strength += 18; markers.append("lineage_strong")
    if row.get("ids"): owner_strength += 10; markers.append("ids")
    role_strength = 0
    if "attacker" in low and "victim" in low: role_strength += 35; markers.append("paired_roles")
    elif "role" in low: role_strength += 15; markers.append("role_context")
    if "protected" in low or "blocked" in low or "403" in low: role_strength += 8; markers.append("protected_boundary")
    impact_strength = 25 if HIGH_VALUE_RE.search(ep + " " + low) else 0
    if "sensitive" in low or "balance" in low or "kyc" in low or "withdraw" in low: impact_strength += 18; markers.append("sensitive_surface")
    if "state" in low or "capability" in low or "boundary" in low: impact_strength += 14; markers.append("state_capability_boundary")
    penalty = 0
    if NOISE_RE.search(ep): penalty += 55; markers.append("noise_endpoint")
    if "OWNERSHIP_NOISE" in blob: penalty += 25
    score = max(0, min(100, owner_strength + role_strength + impact_strength - penalty))
    if score >= 72 and owner_strength >= 25 and role_strength >= 20:
        status = "KEEP_DETERMINISTIC"
        reason = "owner/entity + paired role + high-value context are strong enough for convergence"
    elif score >= 55 and impact_strength >= 35:
        status = "KEEP_BOUNDARY_CANDIDATE"
        reason = "high-value boundary candidate; needs final owner marker or replay confirmation"
    elif score >= 42 and not NOISE_RE.search(ep):
        status = "REVIEW_ONLY"
        reason = "partial ownership/context signal; do not execute until paired evidence improves"
    else:
        status = "REJECT_NOISE"
        reason = "insufficient deterministic ownership evidence"
    return PrecisionRow("", source, str(row.get("verdict") or row.get("status") or row.get("confidence") or "UNKNOWN"), ep, score, min(100, owner_strength), min(100, role_strength), min(100, impact_strength), status, reason, sorted(set(markers)), str(row.get("source_verdict") or row.get("verdict") or ""))


def run_ownership_precision_filter(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> PrecisionResult:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    sources = ["OWNERSHIP_LINEAGE_ENGINE.json", "OWNERSHIP_PROOF_ENGINE.json", "ELITE_PROOF_THREADS.json", "PROOF_PROMOTION_ENGINE.json", "EXECUTION_PRIORITY_PLAN.json", "BOUNDARY_LADDER.json", "SAFE_CONFIRMATION_BOUNDARY.json"]
    scored: list[PrecisionRow] = []
    seen: set[str] = set(); dupes = 0
    for src in sources:
        for row in _rows(_read(reports_dir / src, [])):
            pr = _score(row, src)
            fp = _fingerprint(pr.endpoint) + ":" + pr.status
            if fp in seen:
                dupes += 1
                continue
            seen.add(fp)
            pr.row_id = f"ownership_precision_{len(scored)+1:03d}"
            scored.append(pr)
    scored.sort(key=lambda r: (r.status.startswith("REJECT"), -r.precision_score, r.endpoint))
    kept = [r for r in scored if r.status in {"KEEP_DETERMINISTIC", "KEEP_BOUNDARY_CANDIDATE"}]
    result = PrecisionResult(time.time(), len(scored)+dupes, len(kept), sum(1 for r in scored if r.status == "REJECT_NOISE"), dupes, scored, [
        "Use KEEP_DETERMINISTIC rows for proof convergence first.",
        "Use KEEP_BOUNDARY_CANDIDATE rows only with paired role comparison and safe-boundary stop.",
        "Do not feed REJECT_NOISE rows back into ownership proof loops.",
    ])
    payload = asdict(result)
    (reports_dir / "OWNERSHIP_PRECISION_FILTER.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines=["# ALIS X — Ownership Precision Filter", "", f"- input_count: **{result.input_count}**", f"- kept_count: **{result.kept_count}**", f"- rejected_count: **{result.rejected_count}**", f"- duplicate_count: **{result.duplicate_count}**", "", "## Top kept rows"]
    for r in kept[:40]:
        lines += [f"### {r.row_id} — {r.status}", f"- score: **{r.precision_score}** owner={r.owner_marker_strength} role={r.role_binding_strength} impact={r.impact_strength}", f"- endpoint: `{r.endpoint}`", f"- source: `{r.source_report}`", f"- reason: {r.reason}", ""]
    (reports_dir / "OWNERSHIP_PRECISION_FILTER.md").write_text("\n".join(lines), encoding="utf-8")
    return result
