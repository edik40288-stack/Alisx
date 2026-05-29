from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.analyzers.capabilities import classify_method, normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
ID_KEY_RE = re.compile(r"(?i)(user|account|wallet|kyc|session|transaction|affiliate|referral|owner|profile|order|invoice).*id")
HIGH_VALUE = ("auth", "session", "security", "profile", "user", "account", "wallet", "balance", "transaction", "affiliate", "referral", "kyc", "mfa", "pnl", "deposit", "withdraw", "settings", "graphql")
STATE_WORDS = ("status", "state", "verified", "pending", "submitted", "active", "disabled", "tier", "role", "permission", "limit")
NOISE = ("/_next/", ".js", ".css", "/cdn-cgi/", "countries", "currencies", "news", "locale", "captcha", "sentry", "rum", "charting_library", "cointelegraph", "favicon", ".png", ".jpg", ".svg", ".woff")


@dataclass
class ChainStep:
    index: int
    role: str
    method: str
    url: str
    endpoint: str
    flow: str
    action: str
    state: str
    object_refs: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    source: str = ""
    replay_class: str = "read"
    risk: str = "safe"


@dataclass
class AttackTask:
    task_id: str
    template: str
    priority: int
    role: str
    method: str
    url: str
    reason: str
    expected: str
    mutation_plan: dict[str, Any] = field(default_factory=dict)
    safe_mode: str = "auto_safe"


@dataclass
class AttackChain:
    chain_id: str
    flow: str
    score: int
    roles: list[str]
    endpoints: list[str]
    states: list[str]
    object_refs: list[str]
    steps: list[ChainStep]
    tasks: list[AttackTask] = field(default_factory=list)
    why: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)


def _noise(url: str) -> bool:
    u = url.lower()
    return any(x in u for x in NOISE)


def _flow(e: RequestEnvelope) -> str:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:1000] + " " + json.dumps(e.response_body, default=str)[:1000]).lower()
    for f in ("kyc", "wallet", "transaction", "affiliate", "referral", "profile", "session", "security", "mfa", "account", "pnl", "graphql", "deposit", "withdraw", "settings"):
        if f in blob:
            return f
    path = urlparse(e.url).path.strip("/").split("/")
    return path[0] if path and path[0] else "general"


def _state(e: RequestEnvelope) -> str:
    text = json.dumps({"url": e.url, "body": e.body, "response": e.response_body}, default=str).lower()[:12000]
    found = [w for w in STATE_WORDS if w in text]
    if not found:
        return "unknown"
    if "verified" in text and "false" in text:
        return "unverified"
    if "pending" in text:
        return "pending"
    if "submitted" in text:
        return "submitted"
    if "active" in text:
        return "active"
    return "+".join(found[:3])


def _action(e: RequestEnvelope) -> str:
    cls = classify_method(e.method, e.body).value
    path = urlparse(e.url).path.lower()
    body = json.dumps(e.body, default=str).lower()[:2000]
    if e.method.upper() == "GET":
        if any(x in path for x in ("list", "history", "activity", "summary")):
            return "list_read"
        if UUID_RE.search(e.url):
            return "object_read"
        return "read"
    if "create" in path or "create" in body:
        return "create"
    if "update" in path or e.method.upper() in {"PATCH", "PUT"}:
        return "update"
    if "delete" in path or e.method.upper() == "DELETE":
        return "delete"
    if "mutation" in body:
        return "graphql_mutation"
    return cls


def _looks_like_bad_ref(value: str) -> bool:
    low = value.lower()
    if low.startswith(("data:image", "ivbor", "http://", "https://")):
        return True
    if len(value) > int(__import__('os').getenv('ALISX_MAX_ENTITY_REF_LEN', '90')):
        return True
    if any(x in low for x in ("base64", "png", "jpg", "svg", "chunk", "static/")):
        return True
    if len(value) > 48 and not UUID_RE.fullmatch(value):
        return True
    return False


def _extract_refs(e: RequestEnvelope) -> list[str]:
    text = json.dumps({"url": e.url, "body": e.body, "response": e.response_body}, default=str)
    refs = set(UUID_RE.findall(text))
    def add_ref(v: Any):
        s = str(v)
        if len(s) >= 4 and not _looks_like_bad_ref(s):
            refs.add(s)
    def walk(x: Any):
        if isinstance(x, dict):
            for k, v in x.items():
                if ID_KEY_RE.search(str(k)) and isinstance(v, (str, int)):
                    add_ref(v)
                walk(v)
        elif isinstance(x, list):
            for i in x[:100]:
                walk(i)
    walk(e.body); walk(e.response_body)
    return sorted(r for r in refs if not _looks_like_bad_ref(r))[:40]


def _step(i: int, e: RequestEnvelope) -> ChainStep:
    sp = sensitive_paths(e.response_body)
    return ChainStep(
        index=i,
        role=e.role.value,
        method=e.method.upper(),
        url=e.url,
        endpoint=normalize_endpoint(e.url),
        flow=_flow(e),
        action=_action(e),
        state=_state(e),
        object_refs=_extract_refs(e),
        sensitive_paths=sp[:25],
        source=e.source,
        replay_class=classify_method(e.method, e.body).value,
        risk="mutation" if classify_method(e.method, e.body).value == "mutation" else "safe",
    )


def _score(steps: list[ChainStep], flow: str) -> tuple[int, list[str], list[str]]:
    score = 0; why: list[str] = []; blockers: list[str] = []
    roles = {s.role for s in steps}
    actions = {s.action for s in steps}
    states = {s.state for s in steps if s.state != "unknown"}
    refs = {r for s in steps for r in s.object_refs}
    sens = {p for s in steps for p in s.sensitive_paths}
    if len(roles) >= 2:
        score += 35; why.append("paired attacker/victim traffic")
    else:
        blockers.append("missing paired role traffic")
    if len(actions) >= 3:
        score += 25; why.append("multi-action flow")
    if any(a in actions for a in ("create", "update", "graphql_mutation")) and any(a in actions for a in ("read", "object_read", "list_read")):
        score += 25; why.append("state-changing action plus readback")
    if refs:
        score += min(30, len(refs) * 4); why.append(f"object refs={len(refs)}")
    else:
        blockers.append("no object references")
    if sens and not is_public_reference_only(list(sens)):
        score += min(35, len(sens) * 5); why.append(f"sensitive paths={len(sens)}")
    if states:
        score += min(20, len(states) * 6); why.append("state markers observed")
    if flow in {"wallet", "account", "transaction", "kyc", "session", "security", "affiliate", "pnl", "mfa"}:
        score += 20; why.append("high-value business flow")
    return min(score, 100), why, blockers


def _tasks(chain_id: str, steps: list[ChainStep], score: int) -> list[AttackTask]:
    out: list[AttackTask] = []
    reads = [s for s in steps if s.replay_class != "mutation"]
    muts = [s for s in steps if s.replay_class == "mutation"]
    for s in reads[:8]:
        out.append(AttackTask(f"{chain_id}_auth_{s.index}", "auth_boundary_diff", score + 5, s.role, s.method, s.url, "verify anonymous/bad-auth does not receive private business response", "401/403/sanitized", {"drop_auth": True, "bad_auth": True}, "auto_safe"))
        if s.object_refs:
            out.append(AttackTask(f"{chain_id}_xrole_{s.index}", "cross_role_entity_replay", score + 10, s.role, s.method, s.url, "replace owner/entity refs using Global Entity Warehouse pairs", "403/404/sanitized", {"entity_substitution": True, "refs": s.object_refs[:5]}, "auto_safe"))
        if "graphql" in s.url.lower():
            out.append(AttackTask(f"{chain_id}_gql_{s.index}", "graphql_read_boundary", score + 8, s.role, "POST", s.url, "check read schema/field exposure under current role and auth boundary", "denied/sanitized", {"graphql_read_only": True}, "auto_safe"))
    for s in muts[:5]:
        out.append(AttackTask(f"{chain_id}_trust_{s.index}", "client_trust_guarded_probe", score + 6, s.role, s.method, s.url, "verify server rejects client-controlled role/status/owner fields", "400/403/ignored", {"client_trust_fields": True}, "guarded"))
    if len(steps) >= 2:
        out.append(AttackTask(f"{chain_id}_seq", "sequence_state_mismatch", score + 12, steps[0].role, steps[-1].method, steps[-1].url, "replay terminal read/action after prior state steps to detect state mismatch", "state-bound/sanitized", {"sequence": [asdict(x) for x in steps[:8]]}, "guided_sequence"))
    return out[:20]


def _load_scenario_boosts(reports_dir: Path) -> dict[str, dict[str, Any]]:
    path = reports_dir / "SCENARIO_ENGINE.json"
    boosts: dict[str, dict[str, Any]] = {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return boosts
    for sc in data.get("scenarios", []) or []:
        for url in sc.get("urls", []) or []:
            ep = normalize_endpoint(url)
            boosts[ep] = {
                "scenario_id": sc.get("scenario_id"),
                "family": sc.get("family"),
                "priority": int(sc.get("priority") or 0),
                "states": sc.get("states") or [],
                "proof_contracts": sc.get("proof_contracts") or [],
                "object_refs": sc.get("object_refs") or [],
            }
    return boosts


def _expand_chain_with_scenario(chain: AttackChain, boosts: dict[str, dict[str, Any]]) -> AttackChain:
    matched = [boosts.get(ep) for ep in chain.endpoints if boosts.get(ep)]
    matched = [m for m in matched if m]
    if not matched:
        return chain
    add_score = min(30, max(int(m.get("priority", 0)) for m in matched) // 4)
    chain.score = min(100, chain.score + add_score)
    families = sorted({str(m.get("family")) for m in matched if m.get("family")})
    if families:
        chain.why.append("scenario intelligence: " + ", ".join(families[:4]))
    for m in matched[:4]:
        for st in m.get("states") or []:
            if st not in chain.states:
                chain.states.append(st)
        for ref in m.get("object_refs") or []:
            if ref not in chain.object_refs:
                chain.object_refs.append(ref)
        for pc in m.get("proof_contracts") or []:
            name = pc.get("name", "scenario_contract")
            chain.tasks.append(AttackTask(
                task_id=f"{chain.chain_id}_scenario_{name}_{len(chain.tasks)}",
                template=f"scenario_{name}",
                priority=chain.score + 15,
                role=chain.roles[0] if chain.roles else "attacker",
                method=chain.steps[-1].method if chain.steps else "GET",
                url=chain.steps[-1].url if chain.steps else (chain.endpoints[0] if chain.endpoints else ""),
                reason=f"Scenario proof contract: {pc.get('bug_if')} / expected {pc.get('expected')}",
                expected=str(pc.get("expected", "deny_or_sanitize")),
                mutation_plan={"scenario_contract": pc, "scenario_id": m.get("scenario_id"), "family": m.get("family")},
                safe_mode="auto_safe" if name in {"auth_boundary", "cross_role_replay", "entity_substitution", "graphql_field_exposure"} else "guided_sequence",
            ))
    chain.tasks = sorted(chain.tasks, key=lambda t: t.priority, reverse=True)[:int(__import__('os').getenv('ALISX_CHAIN_MAX_TASKS_PER_CHAIN','25'))]
    return chain


def _combine_chains(chains: list[AttackChain]) -> list[AttackChain]:
    """Create cross-flow business chains for high-value related flows.

    This is the missing 'rich scenario' layer: profile/security/session can feed
    account/wallet/affiliate checks, and GraphQL can connect to all flows.
    It only creates executable task templates; TaskRunner still enforces safe gates.
    """
    if __import__('os').getenv('ALISX_CHAIN_COMBINE_FLOWS','true').strip().lower() not in {'1','true','yes','on'}:
        return chains
    out = list(chains)
    by_flow = {c.flow: c for c in chains}
    combos = [
        ("profile", "security", "identity_security"),
        ("profile", "session", "identity_session"),
        ("account", "wallet", "account_wallet"),
        ("wallet", "transaction", "wallet_transaction"),
        ("affiliate", "referral", "affiliate_referral"),
        ("graphql", "account", "graphql_account"),
        ("graphql", "wallet", "graphql_wallet"),
        ("settings", "security", "settings_security"),
    ]
    for a, b, name in combos:
        ca, cb = by_flow.get(a), by_flow.get(b)
        if not ca or not cb:
            continue
        steps = (ca.steps + cb.steps)[:120]
        endpoints = sorted(set(ca.endpoints + cb.endpoints))
        roles = sorted(set(ca.roles + cb.roles))
        states = sorted(set(ca.states + cb.states))
        refs = sorted(set(ca.object_refs + cb.object_refs))[:120]
        score = min(100, max(ca.score, cb.score) + 15 + (10 if len(roles) >= 2 else 0) + (10 if refs else 0))
        cid = f"chain_combo_{name}_{abs(hash(name + str(len(steps)))) % 100000:05d}"
        chain = AttackChain(cid, name, score, roles, endpoints, states, refs, steps, [], [f"combined {a}+{b} flow"], [])
        chain.tasks = _tasks(cid, steps, score)
        if refs:
            chain.tasks.append(AttackTask(f"{cid}_bridge", "cross_flow_entity_bridge", score + 18, roles[0] if roles else "attacker", steps[-1].method if steps else "GET", steps[-1].url if steps else "", "use object from one flow inside related flow to test ownership/state boundaries", "deny/sanitize", {"cross_flow_refs": refs[:8]}, "auto_safe"))
        out.append(chain)
    out.sort(key=lambda c: c.score, reverse=True)
    return out


def build_chains(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", top: int = 40) -> list[AttackChain]:
    reports = Path(reports_dir); reports.mkdir(parents=True, exist_ok=True)
    envs = [e for e in load_dir(input_dir) if not _noise(e.url)]
    envs.sort(key=lambda e: (e.captured_at or "", e.source))
    groups: dict[str, list[ChainStep]] = {}
    for i, e in enumerate(envs):
        s = _step(i, e)
        groups.setdefault(s.flow, []).append(s)
    scenario_boosts = _load_scenario_boosts(reports)
    chains: list[AttackChain] = []
    for flow, steps in groups.items():
        endpoints = sorted({s.endpoint for s in steps})
        roles = sorted({s.role for s in steps})
        states = sorted({s.state for s in steps if s.state != "unknown"})
        refs = sorted({r for s in steps for r in s.object_refs})[:80]
        score, why, blockers = _score(steps, flow)
        chain_id = f"chain_{flow}_{abs(hash(flow + str(len(steps)))) % 100000:05d}"
        chain = AttackChain(chain_id, flow, score, roles, endpoints, states, refs, steps[:100], [], why, blockers)
        chain.tasks = _tasks(chain_id, steps, score)
        chain = _expand_chain_with_scenario(chain, scenario_boosts)
        chains.append(chain)
    chains = _combine_chains(chains)
    chains.sort(key=lambda c: c.score, reverse=True)
    chains = chains[:top]
    _write(chains, reports)
    return chains


def _write(chains: list[AttackChain], reports_dir: Path) -> None:
    data = [asdict(c) for c in chains]
    (reports_dir / "CHAIN_BUILDER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# Chain Builder 9.5", "", "Business-logic chains with executable task templates, not duplicate reports.", ""]
    for c in chains:
        lines += [f"## {c.chain_id} — {c.flow}", f"- score: **{c.score}/100**", f"- roles: `{', '.join(c.roles)}`", f"- endpoints: `{len(c.endpoints)}`", f"- object refs: `{len(c.object_refs)}`", f"- states: `{', '.join(c.states[:8]) or 'unknown'}`"]
        if c.why: lines.append("- why: " + "; ".join(c.why))
        if c.blockers: lines.append("- blockers: " + "; ".join(c.blockers))
        lines.append("- executable tasks:")
        for t in c.tasks[:10]:
            lines.append(f"  - `{t.template}` priority={t.priority} mode={t.safe_mode} target=`{t.method} {t.url}`")
        lines.append("- steps:")
        for s in c.steps[:12]:
            lines.append(f"  - {s.index}. `{s.role}` `{s.method}` `{s.endpoint}` action=`{s.action}` state=`{s.state}` refs={len(s.object_refs)}")
        lines.append("")
    (reports_dir / "CHAIN_BUILDER.md").write_text("\n".join(lines), encoding="utf-8")
