from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.legacy_proof_migration import migrate_legacy_proof_status

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
OWNER_KEYS = ("userId","user_id","ownerId","owner_id","accountId","account_id","customerId","customer_id","affiliateProfile.userId")
IMPACT = ("email","phone","kyc","wallet","balance","session","token","refresh_token","access_token","id_token","affiliate","account","payment","withdraw","deposit","transaction","pnl","api_key","beneficiary","security","oauth")
HIGH_VALUE_SURFACES = ("graphql","kyc","wallet","balance","session","security","oauth","affiliate","profile","account","withdraw","deposit","transaction","beneficiary")
NOISE = ("/_next/", ".js", ".css", "/cdn", "/rum", "/terms", "/privacy", "/fees")

@dataclass
class OwnershipProof:
    verdict: str
    source_report: str
    source_verdict: str
    template: str
    endpoint: str
    method: str
    confidence: int
    reason: str
    impact_terms: list[str] = field(default_factory=list)
    owner_fields: dict[str, Any] = field(default_factory=dict)
    ids: list[str] = field(default_factory=list)
    command: str = ""


def _read_json(path: Path, fallback: Any) -> Any:
    try: return json.loads(path.read_text(encoding="utf-8"))
    except Exception: return fallback


def _flatten(x: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(x, dict):
        for k,v in x.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(x, list):
        for i,v in enumerate(x[:30]): out.update(_flatten(v, f"{prefix}[{i}]"))
    else:
        if prefix: out[prefix] = x
    return out


def _blob(x: Any) -> str:
    return json.dumps(x, ensure_ascii=False, default=str)


def _source_items(reports_dir: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for name in ("NEXUS_AUTO_ATTACK.json", "TASK_RUNNER.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json", "TRUE_CONFIRMED_VERIFIER.json"):
        data = _read_json(reports_dir / name, [])
        if isinstance(data, dict):
            data = data.get("results") or data.get("findings") or data.get("proofs") or []
        if isinstance(data, list):
            for it in data:
                if isinstance(it, dict):
                    it = dict(it)
                    it["_source_report"] = name
                    items.append(it)
    return items


def _classify(item: dict[str, Any]) -> OwnershipProof:
    text = _blob(item)
    low = text.lower()
    endpoint = str(item.get("endpoint") or item.get("target") or "")
    method = str(item.get("method") or "")
    template = str(item.get("template") or item.get("name") or "unknown")
    src = str(item.get("verdict") or item.get("source_verdict") or "UNKNOWN")
    source_report = str(item.get("_source_report") or item.get("source_report") or "unknown")
    flat = _flatten(item)
    owner_fields = {k: v for k,v in flat.items() if any(ok.lower().replace("_","") in k.lower().replace("_","") for ok in OWNER_KEYS)}
    ids = sorted(set(UUID_RE.findall(text)))[:20]
    impact_terms = [x for x in IMPACT if x in low]
    confidence = 0
    high_value_surface = any(x in (endpoint + " " + low).lower() for x in HIGH_VALUE_SURFACES)
    deterministic_owner = bool(owner_fields) or bool(ids)
    if src.startswith("CONFIRMED") or src in {"ACCESS_PROOF_STRONG", "IMPACT_CONFIRMED"}: confidence += 28
    if "cross_role" in template or "cross_role" in low or "same_request" in low: confidence += 22
    if "ownership" in low or "owner" in low: confidence += 18
    if owner_fields: confidence += 28
    if ids: confidence += 12
    if high_value_surface: confidence += 16
    confidence += min(30, len(impact_terms)*6)
    if any(n in endpoint.lower() for n in NOISE): confidence -= 60
    confidence = max(0, min(100, confidence))
    command = str(item.get("command") or "")
    confirmed_threshold = int(os.getenv("ALISX_OWNERSHIP_CONFIRMED_SCORE", "78"))
    if confidence >= confirmed_threshold and deterministic_owner and impact_terms:
        verdict = migrate_legacy_proof_status("OWNERSHIP_IMPACT_CONFIRMED").migrated_status
        reason = "legacy ownership proof downgraded to evidence signal; canonical DecisionEngine must decide"
    elif confidence >= max(62, confirmed_threshold - 12) and deterministic_owner and (impact_terms or high_value_surface):
        verdict = migrate_legacy_proof_status("OWNERSHIP_ACCESS_STRONG").migrated_status
        reason = "legacy ownership access proof downgraded to evidence signal"
    elif confidence >= 45 and high_value_surface:
        verdict = "OWNERSHIP_BOUNDARY_CANDIDATE"
        reason = "high-value ownership surface needs final deterministic owner marker; push into safe-boundary/focused hunt"
    elif confidence >= 45:
        verdict = "OWNERSHIP_REVIEW_REQUIRED"
        reason = "partial owner/entity signals, needs business-impact confirmation"
    else:
        verdict = "OWNERSHIP_NOISE"
        reason = "insufficient deterministic ownership evidence"
    return OwnershipProof(verdict, source_report, src, template, endpoint, method, confidence, reason, impact_terms, owner_fields, ids, command)


def run_ownership_proof_engine(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> list[OwnershipProof]:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    results = [_classify(x) for x in _source_items(reports_dir)]
    order = {"LEGACY_OWNERSHIP_IMPACT_SIGNAL":0,"LEGACY_OWNERSHIP_SIGNAL":1,"OWNERSHIP_BOUNDARY_CANDIDATE":2,"OWNERSHIP_REVIEW_REQUIRED":3,"OWNERSHIP_NOISE":4}
    results.sort(key=lambda r: (order.get(r.verdict, 9), -r.confidence))
    (reports_dir / "OWNERSHIP_PROOF_ENGINE.json").write_text(json.dumps([asdict(x) for x in results], indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str,int] = {}
    for r in results: counts[r.verdict] = counts.get(r.verdict,0)+1
    lines = ["# ALIS X — Ownership Proof Engine", "", "Deprecated adapter: converts old ownership proof labels into evidence signals only; it never issues final CONFIRMED.", "", "## Counts"]
    for k,v in sorted(counts.items()): lines.append(f"- **{k}**: {v}")
    lines += ["", "## Top ownership proofs"]
    for i,r in enumerate(results[:50],1):
        lines += [f"### {i}. {r.verdict} — {r.template}", f"- endpoint: `{r.method} {r.endpoint}`", f"- confidence: **{r.confidence}**", f"- source: `{r.source_report}` / `{r.source_verdict}`", f"- reason: {r.reason}", f"- impact_terms: `{r.impact_terms}`", f"- ids: `{r.ids[:8]}`"]
        if r.owner_fields: lines.append(f"- owner_fields: `{dict(list(r.owner_fields.items())[:8])}`")
        if r.command: lines += ["- verify:", "```powershell", r.command, "```"]
        lines.append("")
    (reports_dir / "OWNERSHIP_PROOF_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")
    return results
