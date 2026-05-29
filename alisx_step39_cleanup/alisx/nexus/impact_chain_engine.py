from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PUBLIC_NOISE_RE = re.compile(r"(?i)(/_next/|/static/|\.js$|\.css$|/cdn-cgi/|/rum|/countries|/currencies|/news|charting_library|cointelegraph|favicon|\.png|\.jpg|\.svg|\.woff)")
HIGH_VALUE_RE = re.compile(r"(?i)(kyc|session|security|mfa|profile|settings|wallet|account|transaction|balance|affiliate|referral|api[_-]?key|developer|billing|subscription|withdraw|deposit|graphql)")
PRIVATE_MARKER_RE = re.compile(r"(?i)(email|userId|user_id|customerId|customer_id|accountId|account_id|walletId|wallet_id|kyc|session|mfa|anti_phishing|api[_-]?key|balance|transaction|beneficiary|routing|bank|address|phone|status|fee_group|notification_settings)")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")

@dataclass
class ImpactChainTask:
    task_id: str
    stage: str
    mode: str
    role: str
    method: str
    endpoint: str
    contract: str
    expected: str
    reason: str
    evidence_needed: list[str] = field(default_factory=list)
    mutation_plan: dict[str, Any] = field(default_factory=dict)

@dataclass
class ImpactChain:
    chain_id: str
    family: str
    score: int
    status: str
    story: str
    weak_signal: str
    impact_goal: str
    roles: list[str]
    endpoints: list[str]
    object_refs: list[str]
    private_markers: list[str]
    blockers: list[str] = field(default_factory=list)
    tasks: list[ImpactChainTask] = field(default_factory=list)

def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default

def _endpoint_of(item: dict[str, Any]) -> str:
    return item.get("endpoint") or item.get("url") or item.get("target") or ""

def _is_noise(endpoint: str) -> bool:
    return bool(PUBLIC_NOISE_RE.search(endpoint or ""))

def _family(endpoint: str, blob: str = "") -> str:
    text = f"{endpoint} {blob}".lower()
    for name in ("kyc", "session", "security", "profile", "settings", "wallet", "account", "transaction", "affiliate", "referral", "graphql", "api_key", "billing", "developer", "deposit", "withdraw"):
        if name in text:
            return name
    if "mfa" in text:
        return "security"
    return "business"

def _refs_from_blob(blob: Any) -> list[str]:
    text = json.dumps(blob, ensure_ascii=False, default=str)
    refs = set(UUID_RE.findall(text))
    return sorted(r for r in refs if 4 <= len(r) <= 80 and not r.lower().startswith("data:image"))[:40]

def _markers_from_blob(blob: Any) -> list[str]:
    text = json.dumps(blob, ensure_ascii=False, default=str)[:30000]
    return sorted(set(m.group(0) for m in PRIVATE_MARKER_RE.finditer(text)))[:40]

def _collect_candidates(reports_dir: Path) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    chains = _load_json(reports_dir / "CHAIN_BUILDER.json", [])
    for c in chains if isinstance(chains, list) else []:
        eps = c.get("endpoints") or []
        endpoint = next((e for e in eps if not _is_noise(e) and HIGH_VALUE_RE.search(e)), eps[0] if eps else "")
        if not endpoint or _is_noise(endpoint):
            continue
        candidates.append({"source":"chain_builder","family":c.get("flow") or _family(endpoint),"score":int(c.get("score") or 0),"roles":c.get("roles") or [],"endpoint":endpoint,"endpoints":[e for e in eps if not _is_noise(e)][:12],"object_refs":c.get("object_refs") or [],"private_markers":_markers_from_blob(c),"blockers":c.get("blockers") or [],"tasks":c.get("tasks") or []})
    guided = _load_json(reports_dir / "GUIDED_THINKING_CASES.json", [])
    if isinstance(guided, dict):
        guided = guided.get("cases") or []
    for g in guided if isinstance(guided, list) else []:
        endpoint = _endpoint_of(g)
        if not endpoint or _is_noise(endpoint):
            continue
        candidates.append({"source":"guided_thinking","family":g.get("category") or _family(endpoint, json.dumps(g, default=str)),"score":int(g.get("priority") or 0),"roles":g.get("roles") or g.get("roles_seen") or [],"endpoint":endpoint,"endpoints":[endpoint],"object_refs":_refs_from_blob(g),"private_markers":_markers_from_blob(g),"blockers":[],"guided_case":g})
    plan = _load_json(reports_dir / "NEXUS_PLAN.json", [])
    if isinstance(plan, dict):
        plan = plan.get("hypotheses") or plan.get("plans") or []
    for p in plan if isinstance(plan, list) else []:
        endpoint = _endpoint_of(p)
        if not endpoint or _is_noise(endpoint):
            continue
        if not HIGH_VALUE_RE.search(endpoint) and not p.get("required_evidence"):
            continue
        candidates.append({"source":"nexus_plan","family":p.get("kind") or _family(endpoint),"score":int(p.get("priority") or 0),"roles":p.get("roles") or [],"endpoint":endpoint,"endpoints":[endpoint],"object_refs":_refs_from_blob(p),"private_markers":_markers_from_blob(p),"blockers":p.get("blockers") or [],"plan":p})
    return candidates

def _build_tasks(chain_id: str, c: dict[str, Any]) -> list[ImpactChainTask]:
    endpoint = c["endpoint"]
    roles = c.get("roles") if isinstance(c.get("roles"), list) else []
    role = roles[0] if roles else "attacker"
    method = "POST" if "graphql" in endpoint.lower() else "GET"
    refs = [r for r in (c.get("object_refs") or []) if isinstance(r, str) and 4 <= len(r) <= 90 and not r.startswith("data:image")]
    tasks = [
        ImpactChainTask(f"{chain_id}_baseline", "baseline", "auto_safe", role, method, endpoint, "authenticated_control", "same-status and same private semantic shape as captured control", "First prove the original request/operation is replayable before chain expansion.", ["control_status","control_private_markers","control_owner_markers"]),
        ImpactChainTask(f"{chain_id}_auth_boundary", "boundary", "auto_safe", role, method, endpoint, "no_auth_bad_auth_scope", "deny/sanitize or public-only response", "A weak auth boundary is the smallest signal that can start a larger chain.", ["anonymous_response","bad_auth_response","semantic_diff_vs_control"], {"drop_auth": True, "bad_auth": True}),
    ]
    if refs:
        tasks.append(ImpactChainTask(f"{chain_id}_xrole_entity", "ownership_bridge", "auto_safe", role, method, endpoint, "cross_role_entity_substitution", "403/404/sanitized/current-user-only", "Use captured attacker/victim entity pairs to test whether a small ID swap expands into object access.", ["attacker_control","victim_control","attacker_on_victim","victim_unique_marker"], {"entity_substitution": True, "refs": refs[:8]}))
    if "graphql" in endpoint.lower():
        tasks.append(ImpactChainTask(f"{chain_id}_graphql_semantic", "graphql_expansion", "auto_safe", role, "POST", endpoint, "graphql_operation_semantic_boundary", "operation scoped to current role/user only", "GraphQL needs operation/variables-level proof, not endpoint-level proof.", ["operationName","variables","owner paths","field-level semantic diff"], {"graphql_smart": True, "variables_entity_swap": bool(refs), "field_boundary": True}))
    tasks.append(ImpactChainTask(f"{chain_id}_impact_readback", "impact_readback", "auto_safe", role, method, endpoint, "minimal_impact_readback", "no non-public marker outside current user scope", "If a weak signal appears, chain it into a minimal read-only impact proof instead of stopping at a single check.", ["non_public_marker","scope_mismatch","readback_from_independent_endpoint"], {"impact_readback": True}))
    return tasks

def build_impact_chains(reports_dir: str | Path = "data/reports", top: int | None = None) -> list[ImpactChain]:
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    top = top or int(os.getenv("ALISX_IMPACT_CHAIN_TOP", "80"))
    grouped: dict[str, dict[str, Any]] = {}
    for c in _collect_candidates(reports):
        fam = str(c.get("family") or _family(c.get("endpoint", ""))).lower()
        if fam in {"graphql_read","ownership_read","auth_boundary"}:
            fam = _family(c.get("endpoint", ""), json.dumps(c, default=str))
        key = f"{fam}:{c.get('endpoint')}"
        g = grouped.setdefault(key, {"family": fam, "endpoint": c.get("endpoint"), "endpoints": set(), "roles": set(), "object_refs": set(), "private_markers": set(), "score": 0, "sources": set(), "blockers": []})
        g["score"] = max(int(g["score"]), int(c.get("score") or 0)); g["sources"].add(c.get("source", "unknown"))
        for e in c.get("endpoints") or [c.get("endpoint")]:
            if e and not _is_noise(e): g["endpoints"].add(e)
        for r in c.get("roles") or []: g["roles"].add(str(r))
        for r in c.get("object_refs") or []:
            if isinstance(r, str) and 4 <= len(r) <= 90 and not r.startswith("data:image"): g["object_refs"].add(r)
        for m in c.get("private_markers") or []: g["private_markers"].add(str(m))
        for b in c.get("blockers") or []: g["blockers"].append(str(b))
    chains: list[ImpactChain] = []
    for idx, g in enumerate(grouped.values(), 1):
        endpoint = str(g["endpoint"]); refs=sorted(g["object_refs"])[:30]; markers=sorted(g["private_markers"])[:30]; roles=sorted(g["roles"]) or ["attacker"]
        score = int(g["score"])
        if len(roles) >= 2: score += 15
        if refs: score += min(20, len(refs)*3)
        if markers: score += min(20, len(markers)*3)
        if HIGH_VALUE_RE.search(endpoint): score += 15
        score = min(score, 100)
        cid=f"impact_{g['family']}_{idx:03d}"; blockers=sorted(set(g["blockers"]))[:10]
        status = "READY_FOR_CHAIN_VALIDATION" if score >= 50 and not blockers else "NEEDS_BETTER_PAIRING" if blockers else "LOW_SIGNAL"
        chain=ImpactChain(cid,str(g["family"]),score,status,f"Weak signal on {endpoint} should be expanded into a proof chain: baseline → auth boundary → ownership bridge → semantic impact readback.",", ".join(sorted(g["sources"]))+(f"; refs={len(refs)}" if refs else ""),"minimal read-only proof of cross-role data exposure or scope mismatch; stop at first concrete marker",roles,sorted(g["endpoints"])[:12],refs,markers,blockers,[])
        chain.tasks=_build_tasks(cid,{"endpoint":endpoint,"roles":roles,"object_refs":refs})
        chains.append(chain)
    chains.sort(key=lambda c:c.score, reverse=True); chains=chains[:top]
    _write(chains,reports); return chains

def _write(chains: list[ImpactChain], reports: Path) -> None:
    (reports/"IMPACT_CHAINS.json").write_text(json.dumps({"chains":[asdict(c) for c in chains],"count":len(chains)},indent=2,ensure_ascii=False),encoding="utf-8")
    lines=["# ALIS X — Impact Chain Engine","","This report connects weak signals into end-to-end proof chains. It is not a list of isolated checks.","Each chain is baseline → boundary → ownership bridge → semantic impact readback, with safety gates preserved.","",f"- chains: **{len(chains)}**",""]
    for c in chains[:60]:
        lines += [f"## {c.chain_id} — {c.family}",f"- score: **{c.score}/100**",f"- status: **{c.status}**",f"- story: {c.story}",f"- weak signal: {c.weak_signal}",f"- impact goal: {c.impact_goal}",f"- roles: `{', '.join(c.roles)}`",f"- endpoints: `{len(c.endpoints)}`",f"- object refs: `{len(c.object_refs)}`",f"- private markers: `{', '.join(c.private_markers[:10]) or 'none'}`"]
        if c.blockers: lines.append("- blockers: "+"; ".join(c.blockers[:5]))
        lines.append("- chain tasks:")
        for t in c.tasks: lines.append(f"  - `{t.stage}` `{t.contract}` mode=`{t.mode}` target=`{t.method} {t.endpoint}`")
        lines.append("")
    (reports/"IMPACT_CHAINS.md").write_text("\n".join(lines),encoding="utf-8")

def run_impact_chain_engine(reports_dir: str | Path = "data/reports", top: int | None = None) -> list[ImpactChain]:
    return build_impact_chains(reports_dir, top)
