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
IMPACT_TERMS = ("email","phone","kyc","wallet","balance","session","token","refresh_token","access_token","id_token","affiliate","account","payment","withdraw","deposit","transaction")
NOISE_TERMS = ("/_next/",".js",".css","/cdn-cgi/rum","/terms","/privacy","/fees","/market-trading-rules")

@dataclass
class VerifiedImpact:
    verdict: str
    source_verdict: str
    template: str
    endpoint: str
    method: str
    reason: str
    impact: str
    confidence: int
    owner_expected: str = "unknown"
    owner_actual: str = "unknown"
    deterministic_evidence: dict[str, Any] = field(default_factory=dict)
    command: str = ""


def _read_json(path: Path, fallback: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return fallback


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten(v, key))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            key = f"{prefix}[{i}]"
            out.update(_flatten(v, key))
    else:
        out[prefix] = obj
    return out


def _blob(x: Any) -> str:
    return json.dumps(x, ensure_ascii=False, default=str).lower()


def _ids(x: Any) -> set[str]:
    return set(UUID_RE.findall(json.dumps(x, ensure_ascii=False, default=str)))


def _impact_score(item: dict[str, Any]) -> tuple[int, list[str]]:
    text = _blob(item)
    hits = [t for t in IMPACT_TERMS if t in text]
    score = len(hits) * 12
    endpoint = str(item.get("endpoint") or item.get("target") or "").lower()
    if any(t in endpoint for t in ("graphql","kyc","wallet","account","affiliate","session","customer")):
        score += 25
    if any(n in endpoint for n in NOISE_TERMS):
        score -= 50
    if item.get("verdict", "").startswith("CONFIRMED"):
        score += 30
    return max(0, min(100, score)), hits


def _owner_signal(item: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    expected = str(evidence.get("expected_owner") or evidence.get("source_role") or item.get("role") or "unknown")
    actual = str(evidence.get("actual_owner") or evidence.get("replay_role") or "unknown")
    flat = _flatten(evidence)
    for k, v in flat.items():
        lk = k.lower()
        if any(ok.lower().replace("_","") in lk.replace("_","") for ok in OWNER_KEYS):
            actual = str(v)[:120]
            break
    return expected, actual, {"owner_fields": {k: v for k, v in flat.items() if any(s in k.lower() for s in ("owner", "userid", "user_id", "accountid", "account_id"))}}


def _classify(item: dict[str, Any]) -> VerifiedImpact:
    score, hits = _impact_score(item)
    expected, actual, det = _owner_signal(item)
    endpoint = str(item.get("endpoint") or item.get("target") or "")
    method = str(item.get("method") or "")
    template = str(item.get("template") or item.get("name") or "unknown")
    src_verdict = str(item.get("verdict") or "UNKNOWN")
    reason = str(item.get("reason") or item.get("evidence") or "")[:500]
    command = str(item.get("command") or "")
    text = _blob(item)
    ids = _ids(item)

    deterministic = bool(ids) or bool(det.get("owner_fields")) or ("same private-looking response" in text and hits)
    owner_mismatch = expected != "unknown" and actual != "unknown" and expected != actual

    src_up = src_verdict.upper()
    if "SAFE_BOUNDARY_CONFIRMED" in src_up:
        legacy_candidate = "SAFE_BOUNDARY_CONFIRMED"
    elif src_verdict.startswith("CONFIRMED") and deterministic and score >= int(os.getenv("ALISX_TRUE_CONFIRMED_MIN_IMPACT", "35")):
        legacy_candidate = "IMPACT_CONFIRMED" if owner_mismatch else "ACCESS_PROOF_STRONG"
    elif src_verdict.startswith("CONFIRMED"):
        legacy_candidate = "NEEDS_IMPACT_REVIEW"
    elif (src_verdict == "SUSPECT" or "HIGH_VALUE" in src_up or "BOUNDARY" in src_up) and score >= int(os.getenv("ALISX_HIGH_VALUE_SUSPECT_MIN_SCORE", "35")):
        legacy_candidate = "HIGH_VALUE_SUSPECT"
    else:
        legacy_candidate = "NOISE_OR_LOW_IMPACT"
    verdict = migrate_legacy_proof_status(legacy_candidate).migrated_status

    impact = ", ".join(hits[:8]) if hits else "no deterministic business-impact term"
    return VerifiedImpact(verdict, src_verdict, template, endpoint, method, reason, impact, score, expected, actual, {**det, "ids": sorted(ids)[:12], "impact_terms": hits}, command)


def run_true_confirmed_verifier(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> list[VerifiedImpact]:
    reports_dir = Path(reports_dir); proofs_dir = Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    sources: list[dict[str, Any]] = []
    for name in ("NEXUS_AUTO_ATTACK.json", "PRECISION_HUNTER.json", "WIDE_HUNTER_MATRIX.json", "NEXUS_VERIFIED.json"):
        data = _read_json(reports_dir / name, [])
        if isinstance(data, dict):
            data = data.get("results") or data.get("findings") or []
        if isinstance(data, list):
            for x in data:
                if isinstance(x, dict):
                    x["_source_report"] = name
                    sources.append(x)
    results = [_classify(x) for x in sources]
    order = {"LEGACY_IMPACT_SIGNAL":0,"LEGACY_ACCESS_SIGNAL":1,"LEGACY_BOUNDARY_SIGNAL":2,"NEEDS_IMPACT_REVIEW":3,"HIGH_VALUE_SUSPECT":4,"NOISE_OR_LOW_IMPACT":5}
    results.sort(key=lambda r: (order.get(r.verdict,9), -r.confidence))
    (reports_dir / "TRUE_CONFIRMED_VERIFIER.json").write_text(json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str,int] = {}
    for r in results: counts[r.verdict] = counts.get(r.verdict,0)+1
    lines=["# ALIS X — True Confirmed Verifier", "", "Deprecated adapter: legacy proof labels are downgraded to evidence signals. Final CONFIRMED comes only from alisx.decisions.decision_engine.", "", "## Counts"]
    for k,v in sorted(counts.items()): lines.append(f"- **{k}**: {v}")
    lines += ["", "## Top deterministic candidates"]
    for i,r in enumerate(results[:40],1):
        lines += [f"### {i}. {r.verdict} — {r.template}", f"- endpoint: `{r.method} {r.endpoint}`", f"- source_verdict: `{r.source_verdict}`", f"- confidence: **{r.confidence}**", f"- owner_expected: `{r.owner_expected}`", f"- owner_actual: `{r.owner_actual}`", f"- impact: {r.impact}", f"- reason: {r.reason}"]
        if r.command: lines += ["- verify:", "```powershell", r.command, "```"]
        lines.append("")
    (reports_dir / "TRUE_CONFIRMED_VERIFIER.md").write_text("\n".join(lines), encoding="utf-8")
    return results
