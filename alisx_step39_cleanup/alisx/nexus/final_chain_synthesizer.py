from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

STATIC_RE = re.compile(r"(_next/|/static/|/assets/|/cdn/|/cdn-cgi/|\.js$|\.css$|\.png|\.jpg|\.svg|\.ico|charting_library|sentry|analytics|rum)", re.I)
HIGH_VALUE_RE = re.compile(r"(graphql|kyc|wallet|account|transaction|balance|withdraw|deposit|affiliate|referral|session|security|mfa|settings|profile|api.?key|billing|payment|customer|user.?management)", re.I)
PRIVATE_RE = re.compile(r"(email|phone|user[_-]?id|account[_-]?id|wallet[_-]?id|owner|kyc|balance|transaction|payment|session|mfa|api[_-]?key|secret|status|fee_group|notification|affiliateProfile|commissionPlan)", re.I)


@dataclass
class FinalChain:
    chain_id: str
    status: str
    score: int
    family: str
    story: str
    endpoints: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    evidence_ready: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)
    source: str = ""


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _is_noise(endpoint: str) -> bool:
    return bool(STATIC_RE.search(endpoint or "")) and not bool(HIGH_VALUE_RE.search(endpoint or ""))


def _has_private_markers(value: Any) -> bool:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        text = str(value)
    return bool(PRIVATE_RE.search(text))


def _unique(seq: list[Any]) -> list[str]:
    out: list[str] = []
    seen = set()
    for x in seq or []:
        s = str(x)
        if not s or s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def _audit_signals(reports_dir: Path) -> dict[str, Any]:
    audit = _load(reports_dir / "PIPELINE_AUDIT.json", {})
    precision = _load(reports_dir / "PRECISION_HUNTER.json", {})
    nxv = _load(reports_dir / "NEXUS_VERIFIED.json", [])
    gql = _load(reports_dir / "GRAPHQL_OPERATION_INVENTORY.json", {})
    precision_summary = precision.get("summary", {}) if isinstance(precision, dict) else {}
    replay_failed = int(precision_summary.get("REPLAY_FAILED", 0) or 0)
    checked = int(precision_summary.get("CHECKED", 0) or 0)
    return {
        "audit": audit,
        "precision_summary": precision_summary,
        "verified_count": len(nxv) if isinstance(nxv, list) else len(nxv.get("findings", [])) if isinstance(nxv, dict) else 0,
        "graphql_count": len(gql.get("operations", [])) if isinstance(gql, dict) else 0,
        "replay_failed": replay_failed,
        "checked": checked,
        "replay_health": "good" if checked and replay_failed <= max(5, checked // 20) else "weak" if replay_failed else "unknown",
    }


def _from_impact(reports_dir: Path) -> list[FinalChain]:
    data = _load(reports_dir / "IMPACT_CHAINS.json", {})
    out: list[FinalChain] = []
    for idx, c in enumerate(data.get("chains", []) if isinstance(data, dict) else [], 1):
        endpoints = [e for e in c.get("endpoints", []) if not _is_noise(e)]
        if not endpoints:
            continue
        blockers = _unique(c.get("blockers", []))
        roles = _unique(c.get("roles", []))
        evidence = []
        if roles and len(roles) >= 2:
            evidence.append("paired_roles")
        if c.get("object_refs"):
            evidence.append("entity_refs")
        if c.get("private_markers"):
            evidence.append("private_markers")
        if any("graphql" in e.lower() for e in endpoints):
            evidence.append("graphql_surface")
        score = int(c.get("score", 0) or 0)
        score += 8 * len(evidence)
        if blockers:
            score -= min(25, 8 * len(blockers))
        if any(HIGH_VALUE_RE.search(e) for e in endpoints):
            score += 10
        score = max(0, min(100, score))
        status = "READY_TO_VALIDATE" if score >= 75 and not blockers else "NEEDS_PAIRING" if any("paired" in b.lower() for b in blockers) else "NEEDS_MORE_SIGNAL" if score < 60 else "REVIEW_FIRST"
        out.append(FinalChain(
            chain_id=f"final_impact_{idx:03d}",
            status=status,
            score=score,
            family=str(c.get("family", "impact")),
            story=str(c.get("story") or c.get("weak_signal") or "Impact chain candidate"),
            endpoints=endpoints[:10],
            roles=roles,
            evidence_ready=evidence,
            blockers=blockers,
            next_actions=_next_actions(status, endpoints, roles, evidence, blockers),
            source="impact_chain_engine",
        ))
    return out


def _from_high_order(reports_dir: Path) -> list[FinalChain]:
    data = _load(reports_dir / "HIGH_ORDER_BUSINESS_CHAINS.json", {})
    chains = data.get("chains", []) if isinstance(data, dict) else []
    out: list[FinalChain] = []
    for idx, c in enumerate(chains, 1):
        endpoints = [e for e in c.get("endpoints", []) if not _is_noise(e)]
        if not endpoints:
            for s in c.get("steps", []) or []:
                e = s.get("endpoint")
                if e and not _is_noise(e):
                    endpoints.append(e)
        endpoints = _unique(endpoints)[:10]
        if not endpoints:
            continue
        blockers = _unique(c.get("blockers", []))
        roles = _unique(c.get("roles", []))
        evidence = []
        if _has_private_markers(c):
            evidence.append("semantic_private_markers")
        if len(endpoints) >= 2:
            evidence.append("cross_endpoint")
        if c.get("state_transitions") or "state" in json.dumps(c, default=str).lower():
            evidence.append("state_reasoning")
        if any("graphql" in e.lower() for e in endpoints):
            evidence.append("graphql_boundary")
        score = int(c.get("score", 50) or 50) + 10 * len(evidence)
        if blockers:
            score -= min(20, 6 * len(blockers))
        score = max(0, min(100, score))
        status = "READY_TO_VALIDATE" if score >= 78 and not blockers else "REVIEW_FIRST" if score >= 62 else "NEEDS_MORE_SIGNAL"
        out.append(FinalChain(
            chain_id=f"final_hob_{idx:03d}",
            status=status,
            score=score,
            family=str(c.get("family", "business")),
            story=str(c.get("story") or c.get("impact_hypothesis") or "High-order business chain"),
            endpoints=endpoints,
            roles=roles,
            evidence_ready=evidence,
            blockers=blockers,
            next_actions=_next_actions(status, endpoints, roles, evidence, blockers),
            source="high_order_business_logic",
        ))
    return out


def _next_actions(status: str, endpoints: list[str], roles: list[str], evidence: list[str], blockers: list[str]) -> list[str]:
    actions: list[str] = []
    if not endpoints:
        actions.append("Capture at least one high-value endpoint for this flow.")
    if len(roles) < 2:
        actions.append("Repeat the same flow in both attacker and victim Chrome sessions to create paired traffic.")
    if not any("private" in x or "marker" in x for x in evidence):
        actions.append("Open a page/flow that returns user-specific markers: email, account id, KYC status, session id, affiliateProfile.userId, balance, transaction id.")
    if any("graphql" in e.lower() for e in endpoints) and "graphql_boundary" not in evidence and "graphql_surface" not in evidence:
        actions.append("Capture the GraphQL request with operationName and variables; avoid only landing-page traffic.")
    if blockers:
        actions.append("Resolve blocker first: " + blockers[0])
    if status == "READY_TO_VALIDATE":
        actions.append("Run precision/full-auto with live Chrome CDP and confirm only if proof contract returns cross-role private marker.")
    return actions[:6]


def build_final_chain_synthesis(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int | None = None) -> list[FinalChain]:
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    top = top or int(os.getenv("ALISX_FINAL_CHAIN_TOP", "40"))
    chains = _from_impact(reports) + _from_high_order(reports)
    # Dedupe by endpoint family/status; keep strongest story.
    best: dict[tuple[str, str], FinalChain] = {}
    for c in chains:
        key = (c.family, c.endpoints[0] if c.endpoints else c.chain_id)
        if key not in best or c.score > best[key].score:
            best[key] = c
    chains = sorted(best.values(), key=lambda c: c.score, reverse=True)[:top]
    _write(chains, reports, _audit_signals(reports))
    return chains


def _write(chains: list[FinalChain], reports: Path, signals: dict[str, Any]) -> None:
    data = {"chains": [asdict(c) for c in chains], "signals": signals, "count": len(chains)}
    (reports / "FINAL_CHAIN_SYNTHESIS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    ready = [c for c in chains if c.status == "READY_TO_VALIDATE"]
    review = [c for c in chains if c.status != "READY_TO_VALIDATE"]
    lines = [
        "# ALIS X — Final Chain Synthesis",
        "",
        "This is the operator-facing final chain layer. It converts separate reports into ranked proof stories.",
        "It does not confirm a bug by theory; it shows which chains have enough evidence to validate next.",
        "",
        f"- chains: **{len(chains)}**",
        f"- ready_to_validate: **{len(ready)}**",
        f"- replay_health: **{signals.get('replay_health')}**",
        f"- precision_summary: `{signals.get('precision_summary')}`",
        "",
        "## Ready / strongest chains",
    ]
    for c in chains[:20]:
        lines += [
            f"### {c.chain_id} — {c.family}",
            f"- status: **{c.status}**",
            f"- score: **{c.score}/100**",
            f"- source: `{c.source}`",
            f"- story: {c.story}",
            f"- roles: `{', '.join(c.roles) or 'unknown'}`",
            f"- evidence ready: `{', '.join(c.evidence_ready) or 'none'}`",
            f"- endpoints: `{len(c.endpoints)}`",
        ]
        for e in c.endpoints[:5]:
            lines.append(f"  - `{e}`")
        if c.blockers:
            lines.append("- blockers: " + "; ".join(c.blockers[:5]))
        if c.next_actions:
            lines.append("- next actions:")
            for a in c.next_actions[:5]:
                lines.append(f"  - {a}")
        lines.append("")
    lines += ["## Why a chain may not be ready", ""]
    if review:
        for c in review[:10]:
            lines.append(f"- `{c.chain_id}`: {c.status}; {', '.join(c.next_actions[:2])}")
    else:
        lines.append("- All ranked chains are ready or no chains were generated.")
    (reports / "FINAL_CHAIN_SYNTHESIS.md").write_text("\n".join(lines), encoding="utf-8")

    op = ["# ALIS X — Operator Next Actions", ""]
    if ready:
        op.append("Run validation on these chains first:")
        for c in ready[:8]:
            op.append(f"- `{c.chain_id}` score={c.score}: {c.family} → {c.endpoints[0] if c.endpoints else '-'}")
    else:
        op.append("No chain is ready for strong validation yet. Improve capture quality first:")
        suggested: list[str] = []
        for c in chains[:8]:
            suggested.extend(c.next_actions)
        for a in _unique(suggested)[:10]:
            op.append(f"- {a}")
    (reports / "OPERATOR_NEXT_ACTIONS.md").write_text("\n".join(op), encoding="utf-8")


def run_final_chain_synthesis(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int | None = None) -> list[FinalChain]:
    return build_final_chain_synthesis(input_dir, reports_dir, proofs_dir, top)
