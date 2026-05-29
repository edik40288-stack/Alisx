from __future__ import annotations

"""Ownership Lineage Engine.

Builds a deterministic owner/entity lineage graph from captured traffic and
existing proof reports. This is an execution-strength module, not another
brain: it gives the hands concrete owner/cross-role evidence to use before
claiming ownership/access-control impact.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9\-]+\.[a-zA-Z0-9.\-]+")
OWNER_KEYS = re.compile(r"(owner|user[_-]?id|account[_-]?id|customer[_-]?id|wallet[_-]?id|session[_-]?id|sub\b|subject|email|phone|beneficiar|kyc)", re.I)
HIGH_VALUE = ("graphql", "wallet", "withdraw", "deposit", "kyc", "session", "oauth", "account", "transaction", "beneficiar", "security", "affiliate")
NOISE_RE = re.compile(r"(_next/static|/static/|/cdn-cgi/rum|telemetry|analytics|\.js($|\?)|\.css($|\?)|\.png|\.svg)", re.I)


def _read(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _json(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, default=str)


def _endpoint(method: str, url: str) -> str:
    try:
        u = urlparse(url)
        return f"{method.upper()} {u.netloc}{u.path}"
    except Exception:
        return f"{method.upper()} {url[:220]}"


def _flatten(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            yield p, v
            yield from _flatten(v, p)
    elif isinstance(value, list):
        for i, item in enumerate(value[:80]):
            p = f"{prefix}[{i}]"
            yield p, item
            yield from _flatten(item, p)


def _extract_markers(*values: Any) -> dict[str, list[str]]:
    ids: set[str] = set(); emails: set[str] = set(); owner_fields: set[str] = set(); values_seen: set[str] = set()
    for v in values:
        blob = _json(v)
        ids.update(UUID_RE.findall(blob))
        emails.update(EMAIL_RE.findall(blob))
        for path, val in _flatten(v):
            if OWNER_KEYS.search(path):
                owner_fields.add(path[:120])
                if isinstance(val, (str, int, float, bool)) and str(val):
                    values_seen.add(f"{path}={str(val)[:100]}")
    return {"ids": sorted(ids)[:80], "emails": sorted(emails)[:40], "owner_fields": sorted(owner_fields)[:80], "owner_values": sorted(values_seen)[:80]}


def _family(blob: str) -> str:
    low = blob.lower()
    for f in HIGH_VALUE:
        if f in low:
            return "wallet" if f == "beneficiar" else f
    return "business_logic"


@dataclass
class LineageRow:
    row_id: str
    endpoint: str
    method: str
    family: str
    roles: list[str]
    lineage_score: int
    owner_marker_count: int
    shared_entity_count: int
    divergent_marker_count: int
    status: str
    reason: str
    owner_fields: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass
class OwnershipLineageResult:
    generated_at: float
    endpoint_count: int
    strong_count: int
    boundary_count: int
    rows: list[LineageRow]
    next_best_actions: list[str]


def run_ownership_lineage_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 120) -> OwnershipLineageResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    envs = load_dir(input_dir)
    agg: dict[str, dict[str, Any]] = {}
    for e in envs:
        ep = _endpoint(e.method, e.url)
        if NOISE_RE.search(ep):
            continue
        blob = f"{ep} {_json(e.body)[:1500]} {_json(e.response_body)[:2500]}"
        if not any(x in blob.lower() for x in HIGH_VALUE):
            continue
        role = getattr(e.role, "value", str(e.role)).lower()
        markers = _extract_markers(e.body, e.response_body, e.headers)
        rec = agg.setdefault(ep, {"method": e.method.upper(), "family": _family(blob), "roles": set(), "ids_by_role": {}, "fields": set(), "emails": set(), "sources": set(), "owner_values_by_role": {}})
        rec["roles"].add(role)
        rec["ids_by_role"].setdefault(role, set()).update(markers["ids"])
        rec["owner_values_by_role"].setdefault(role, set()).update(markers["owner_values"])
        rec["fields"].update(markers["owner_fields"])
        rec["emails"].update(markers["emails"])
        rec["sources"].add("capture")
    # Fold in existing proof/hunter signals so lineage can strengthen execution even if raw response is sparse.
    for src in ("OWNERSHIP_PRECISION_FILTER.json", "PROOF_PROMOTION_ENGINE.json", "PROOF_THREAD_STRENGTHENER.json", "BOUNDARY_LADDER.json", "SAFE_CONFIRMATION_BOUNDARY.json"):
        data = _read(reports_dir / src, {})
        rows = data if isinstance(data, list) else []
        if isinstance(data, dict):
            for k in ("rows", "promoted_threads", "elite_proof_threads", "threads", "boundary_threads", "ladders"):
                if isinstance(data.get(k), list):
                    rows.extend(x for x in data[k] if isinstance(x, dict))
        for row in rows:
            ep = str(row.get("endpoint") or row.get("target") or row.get("url") or row.get("root_surface") or "")
            if ep.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
                method, ep2 = ep.split(" ", 1); ep = ep2
            else:
                method = str(row.get("method") or "GET").upper()
            if not ep or NOISE_RE.search(ep):
                continue
            key = f"{method} {ep}" if not ep.startswith(method) else ep
            blob = _json(row)
            if not any(x in blob.lower()+key.lower() for x in HIGH_VALUE):
                continue
            markers = _extract_markers(row)
            rec = agg.setdefault(key, {"method": method, "family": _family(blob+key), "roles": set(), "ids_by_role": {}, "fields": set(), "emails": set(), "sources": set(), "owner_values_by_role": {}})
            for r in ("attacker", "victim"):
                if r in blob.lower(): rec["roles"].add(r)
            rec["fields"].update(markers["owner_fields"]); rec["emails"].update(markers["emails"]); rec["sources"].add(src)
            if markers["ids"]:
                rec["ids_by_role"].setdefault("unknown", set()).update(markers["ids"])
    out: list[LineageRow] = []
    for ep, rec in agg.items():
        roles = sorted(rec["roles"])
        all_ids = set().union(*rec["ids_by_role"].values()) if rec["ids_by_role"] else set()
        attacker_ids = rec["ids_by_role"].get("attacker", set())
        victim_ids = rec["ids_by_role"].get("victim", set())
        shared = len(attacker_ids & victim_ids) if attacker_ids and victim_ids else 0
        divergent = len(attacker_ids ^ victim_ids) if attacker_ids and victim_ids else 0
        marker_count = len(rec["fields"]) + len(all_ids) + len(rec["emails"])
        score = 10 + min(32, marker_count * 3) + (28 if {"attacker", "victim"}.issubset(roles) else 0) + min(22, divergent * 3) + min(14, shared * 2)
        if rec["family"] in {"wallet", "withdraw", "kyc", "session", "graphql", "account"}: score += 12
        score = max(0, min(100, score))
        if score >= 78 and {"attacker", "victim"}.issubset(roles):
            status = "LINEAGE_STRONG"
            reason = "paired roles plus owner/entity markers are strong enough for proof convergence"
        elif score >= 58:
            status = "LINEAGE_BOUNDARY_USABLE"
            reason = "lineage supports bounded proof but needs final deterministic delta"
        else:
            status = "LINEAGE_WEAK"
            reason = "not enough owner/role binding yet"
        out.append(LineageRow(f"lineage_{len(out)+1:03d}", ep, rec["method"], rec["family"], roles, score, marker_count, shared, divergent, status, reason, sorted(rec["fields"])[:60], sorted(all_ids)[:60], sorted(rec["emails"])[:30], sorted(rec["sources"])))
    out.sort(key=lambda r: (r.status == "LINEAGE_WEAK", -r.lineage_score, r.endpoint))
    out = out[:top]
    result = OwnershipLineageResult(time.time(), len(out), sum(1 for r in out if r.status == "LINEAGE_STRONG"), sum(1 for r in out if r.status in {"LINEAGE_STRONG", "LINEAGE_BOUNDARY_USABLE"}), out, [
        "Feed LINEAGE_STRONG rows into proof convergence before broad hunters.",
        "Use LINEAGE_BOUNDARY_USABLE rows only with paired role comparison and safe stop.",
        "If no owner marker appears, capture the same wallet/KYC/session screen in both roles.",
    ])
    payload = asdict(result)
    (reports_dir / "OWNERSHIP_LINEAGE_ENGINE.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# ALIS X — Ownership Lineage Engine", "", f"- endpoint_count: **{result.endpoint_count}**", f"- strong_count: **{result.strong_count}**", f"- boundary_count: **{result.boundary_count}**", "", "## Top lineage rows"]
    for r in out[:60]:
        lines += [f"### {r.row_id} — {r.status}", f"- score: **{r.lineage_score}**", f"- endpoint: `{r.endpoint}`", f"- family: `{r.family}` roles={r.roles}", f"- markers: owner={r.owner_marker_count} shared={r.shared_entity_count} divergent={r.divergent_marker_count}", f"- reason: {r.reason}", ""]
    (reports_dir / "OWNERSHIP_LINEAGE_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")
    return result
