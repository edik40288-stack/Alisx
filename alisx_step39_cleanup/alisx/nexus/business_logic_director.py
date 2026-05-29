from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    from alisx.analyzers.capabilities import normalize_endpoint
except Exception:  # pragma: no cover
    def normalize_endpoint(url: str) -> str:
        return url.split('?', 1)[0]

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
STATE_WORDS = ("verified", "unverified", "pending", "submitted", "active", "disabled", "owner", "admin", "member", "guest", "paid", "free", "invited", "accepted", "rejected", "limited", "locked")
PRIVATE_WORDS = ("email", "phone", "balance", "wallet", "session", "mfa", "kyc", "api_key", "token", "secret", "pnl", "commission", "invoice", "subscription", "role", "permission")

FAMILY_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "identity_security": {
        "match": ("security", "session", "mfa", "password", "device", "login"),
        "risk": "account-boundary",
        "contracts": ["auth_boundary", "cross_role_same_request", "session_scope_diff", "state_gate"],
        "states": ["logged_in", "mfa_enabled", "mfa_disabled", "device_bound"],
    },
    "profile_privacy": {
        "match": ("profile", "settings", "me", "user", "privacy"),
        "risk": "private-profile",
        "contracts": ["auth_boundary", "owner_diff", "safe_client_trust", "field_leak"],
        "states": ["public", "private", "verified", "unverified"],
    },
    "wallet_accounting": {
        "match": ("wallet", "balance", "deposit", "withdraw", "pnl", "asset", "transaction", "account"),
        "risk": "financial-metadata",
        "contracts": ["auth_boundary", "cross_role_entity_replay", "metadata_scope", "state_gate"],
        "states": ["empty", "funded", "pending", "disabled", "verified_only"],
    },
    "affiliate_referral": {
        "match": ("affiliate", "referral", "invite", "partner", "commission"),
        "risk": "ownership-stats",
        "contracts": ["owner_diff", "stats_scope", "safe_client_trust", "role_matrix"],
        "states": ["active", "pending", "invited", "accepted"],
    },
    "org_team_roles": {
        "match": ("team", "member", "organization", "org", "role", "permission", "workspace"),
        "risk": "role-permission",
        "contracts": ["role_matrix", "member_owner_diff", "invite_state_gate", "auth_boundary"],
        "states": ["owner", "admin", "member", "guest", "invited", "removed"],
    },
    "billing_subscription": {
        "match": ("billing", "subscription", "invoice", "plan", "payment", "trial"),
        "risk": "billing-boundary",
        "contracts": ["role_matrix", "paid_free_state", "invoice_scope", "auth_boundary"],
        "states": ["free", "paid", "trial", "cancelled", "past_due"],
    },
    "developer_api": {
        "match": ("developer", "api", "key", "app", "oauth", "client", "token"),
        "risk": "integration-secret",
        "contracts": ["secret_redaction", "app_owner_diff", "token_scope", "auth_boundary"],
        "states": ["created", "revoked", "active", "limited"],
    },
    "graphql_surface": {
        "match": ("graphql", "gql"),
        "risk": "field-exposure",
        "contracts": ["field_auth_diff", "operation_role_diff", "typename_probe", "fragment_scope"],
        "states": ["field_null", "field_denied", "field_visible"],
    },
}


@dataclass
class DirectedTask:
    task_id: str
    playbook: str
    contract: str
    priority: int
    role: str
    method: str
    url: str
    mode: str
    reason: str
    expected: str
    mutation_plan: dict[str, Any] = field(default_factory=dict)
    prerequisites: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessDirective:
    directive_id: str
    playbook: str
    priority: int
    risk: str
    endpoints: list[str]
    roles: list[str]
    states: list[str]
    entity_refs: list[str]
    contracts: list[str]
    tasks: list[DirectedTask]
    coverage_debt: list[str] = field(default_factory=list)
    reason: str = ""


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _contains_any(text: str, words: tuple[str, ...]) -> bool:
    text = text.lower()
    return any(w in text for w in words)


def _ids(text: str) -> list[str]:
    refs = set(UUID_RE.findall(text or ""))
    refs.update(re.findall(r"(?<!\d)\d{5,}(?!\d)", text or ""))
    return sorted(refs)[:60]


class BusinessLogicDirector:
    """Scenario-to-action director for high-level business logic.

    This layer does not add destructive exploitation. It makes the existing safe
    executor much smarter by translating scenarios/chains/entities into explicit
    proof tasks with contracts, prerequisites and failure branches. The output is
    consumed by TaskRunner and by reports for management review.
    """

    def __init__(self, reports_dir: str | Path = "data/reports"):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")

    def run(self) -> list[BusinessDirective]:
        scenario_data = _load_json(self.reports_dir / "SCENARIO_ENGINE.json", {})
        chain_data = _load_json(self.reports_dir / "CHAIN_BUILDER.json", [])
        adaptive_data = _load_json(self.reports_dir / "ADAPTIVE_ATTACK_PLANNER.json", [])
        warehouse_data = _load_json(self.reports_dir / "ENTITY_WAREHOUSE.json", {})
        directives = self.build(scenario_data, chain_data, adaptive_data, warehouse_data)
        self.write(directives)
        return directives

    def build(self, scenario_data: dict[str, Any], chain_data: Any, adaptive_data: Any, warehouse_data: Any) -> list[BusinessDirective]:
        scenarios = scenario_data.get("scenarios", []) if isinstance(scenario_data, dict) else []
        chains = chain_data if isinstance(chain_data, list) else chain_data.get("chains", []) if isinstance(chain_data, dict) else []
        plans = adaptive_data if isinstance(adaptive_data, list) else []
        entity_text = json.dumps(warehouse_data, default=str)
        global_entities = _ids(entity_text)

        buckets: dict[str, dict[str, Any]] = {}
        for sc in scenarios:
            blob = json.dumps(sc, default=str).lower()
            playbook = self.match_playbook(blob, sc.get("family"))
            b = buckets.setdefault(playbook, {"scenarios": [], "chains": [], "plans": [], "endpoints": set(), "roles": set(), "states": set(), "refs": set()})
            b["scenarios"].append(sc)
            b["endpoints"].update(sc.get("urls") or [])
            b["roles"].update(sc.get("roles") or [])
            b["states"].update(sc.get("states") or [])
            b["refs"].update(sc.get("object_refs") or [])
        for ch in chains:
            blob = json.dumps(ch, default=str).lower()
            playbook = self.match_playbook(blob, ch.get("flow") if isinstance(ch, dict) else None)
            b = buckets.setdefault(playbook, {"scenarios": [], "chains": [], "plans": [], "endpoints": set(), "roles": set(), "states": set(), "refs": set()})
            b["chains"].append(ch)
            b["endpoints"].update(ch.get("endpoints") or [])
            b["roles"].update(ch.get("roles") or [])
            b["states"].update(ch.get("states") or [])
            b["refs"].update(ch.get("object_refs") or [])
        for pl in plans:
            blob = json.dumps(pl, default=str).lower()
            playbook = self.match_playbook(blob, pl.get("flow") if isinstance(pl, dict) else None)
            b = buckets.setdefault(playbook, {"scenarios": [], "chains": [], "plans": [], "endpoints": set(), "roles": set(), "states": set(), "refs": set()})
            b["plans"].append(pl)
            for t in pl.get("tasks", []) or []:
                if t.get("url"):
                    b["endpoints"].add(t["url"])
                if t.get("role"):
                    b["roles"].add(t["role"])
                b["refs"].update(t.get("mutation_plan", {}).get("refs", []) if isinstance(t.get("mutation_plan"), dict) else [])

        directives: list[BusinessDirective] = []
        for playbook, data in buckets.items():
            spec = FAMILY_PLAYBOOKS.get(playbook, FAMILY_PLAYBOOKS["profile_privacy"])
            endpoints = sorted(data["endpoints"], key=lambda u: (0 if _contains_any(u, ("api", "graphql")) else 1, len(u)))[:50]
            roles = sorted(data["roles"] or {"attacker"})
            states = sorted(set(data["states"]) | {s for s in STATE_WORDS if s in json.dumps(data, default=str).lower()})[:40]
            refs = sorted(set(data["refs"]) | set(global_entities[:20]))[:80]
            tasks = self.tasks_for(playbook, spec, endpoints, roles, states, refs, data)
            debt = []
            if len(roles) < 2:
                debt.append("need paired attacker/victim for strong ownership proof")
            if not refs:
                debt.append("need concrete entity IDs for substitution proof")
            if not states:
                debt.append("need visible state markers for state-gate proof")
            priority = self.priority(spec, endpoints, roles, states, refs, data)
            directives.append(BusinessDirective(
                directive_id=f"bd_{playbook}_{abs(hash(playbook + str(len(endpoints)))) % 100000:05d}",
                playbook=playbook,
                priority=priority,
                risk=spec["risk"],
                endpoints=endpoints,
                roles=roles,
                states=states,
                entity_refs=refs,
                contracts=list(spec["contracts"]),
                tasks=tasks,
                coverage_debt=debt,
                reason=self.reason(playbook, data, priority),
            ))
        directives.sort(key=lambda d: d.priority, reverse=True)
        return directives[: int(os.getenv("ALISX_BUSINESS_DIRECTOR_TOP", "40"))]

    def match_playbook(self, blob: str, hint: Any = None) -> str:
        seed = f"{hint or ''} {blob}".lower()
        best = ("profile_privacy", 0)
        for name, spec in FAMILY_PLAYBOOKS.items():
            score = sum(1 for w in spec["match"] if w in seed)
            if score > best[1]:
                best = (name, score)
        return best[0]

    def priority(self, spec: dict[str, Any], endpoints: list[str], roles: set[str], states: set[str], refs: set[str], data: dict[str, Any]) -> int:
        score = 35
        if len(roles) >= 2:
            score += 18
        if refs:
            score += min(18, len(refs) * 2)
        if states:
            score += min(15, len(states) * 3)
        if endpoints:
            score += min(12, len(endpoints))
        if spec["risk"] in {"financial-metadata", "role-permission", "integration-secret", "account-boundary"}:
            score += 12
        if data.get("plans"):
            score += 8
        return min(100, score)

    def reason(self, playbook: str, data: dict[str, Any], priority: int) -> str:
        return f"{playbook} priority={priority}; scenarios={len(data.get('scenarios', []))}; chains={len(data.get('chains', []))}; plans={len(data.get('plans', []))}"

    def tasks_for(self, playbook: str, spec: dict[str, Any], endpoints: list[str], roles: list[str], states: list[str], refs: list[str], data: dict[str, Any]) -> list[DirectedTask]:
        out: list[DirectedTask] = []
        max_per = int(os.getenv("ALISX_BUSINESS_DIRECTOR_TASKS_PER_PLAYBOOK", "32"))
        role = roles[0] if roles else "attacker"
        endpoints = [u for u in endpoints if u and not any(x in u.lower() for x in (".js", ".css", "cdn-cgi", "sentry", "rum"))]
        if not endpoints:
            return out
        for url in endpoints[:12]:
            norm = normalize_endpoint(url)
            out.append(DirectedTask(
                task_id=f"{playbook}_auth_{len(out)}",
                playbook=playbook,
                contract="auth_boundary",
                priority=88 if spec["risk"] in {"account-boundary", "financial-metadata", "integration-secret"} else 72,
                role=role,
                method="POST" if "graphql" in url.lower() else "GET",
                url=url,
                mode="auto_safe",
                reason=f"Business auth boundary for {spec['risk']} at {norm}",
                expected="anonymous/bad-auth denied or sanitized",
                mutation_plan={"drop_auth": True, "bad_auth": True, "semantic_contract": spec["risk"]},
                prerequisites=["original_validation"],
                evidence={"states": states[:8], "refs": refs[:8]},
            ))
            if refs:
                out.append(DirectedTask(
                    task_id=f"{playbook}_entity_{len(out)}",
                    playbook=playbook,
                    contract="entity_substitution",
                    priority=90,
                    role=role,
                    method="POST" if "graphql" in url.lower() else "GET",
                    url=url,
                    mode="auto_safe",
                    reason="Use Global Entity Warehouse pairs to prove owner scoping on business object",
                    expected="403/404/scoped response",
                    mutation_plan={"entity_substitution": True, "refs": refs[:12], "semantic_contract": "owner_scope"},
                    prerequisites=["entity_warehouse", "paired_roles"],
                    evidence={"entity_refs": refs[:12]},
                ))
            if states:
                out.append(DirectedTask(
                    task_id=f"{playbook}_state_{len(out)}",
                    playbook=playbook,
                    contract="state_gate",
                    priority=84,
                    role=role,
                    method="GET",
                    url=url,
                    mode="auto_safe",
                    reason="Check whether state/role markers remain scoped across business flow",
                    expected="state-bound response",
                    mutation_plan={"state_markers": states[:12], "semantic_contract": "state_gate"},
                    prerequisites=["before_after_state_snapshot"],
                    evidence={"states": states[:12]},
                ))
            if "graphql" in url.lower():
                out.append(DirectedTask(
                    task_id=f"{playbook}_gql_{len(out)}",
                    playbook=playbook,
                    contract="graphql_field_scope",
                    priority=86,
                    role=role,
                    method="POST",
                    url=url,
                    mode="auto_safe",
                    reason="GraphQL safe typename/field-scope proof for business data exposure",
                    expected="denied/null/scoped fields",
                    mutation_plan={"graphql_read_probe": True, "query": "query KraevedBusinessProbe { __typename }"},
                    prerequisites=["graphql_original_validation"],
                    evidence={"risk": spec["risk"]},
                ))
            if len(out) >= max_per:
                break
        return out[:max_per]

    def write(self, directives: list[BusinessDirective]) -> None:
        data = {"operator": self.operator, "generated_at": time.time(), "directives": [asdict(d) for d in directives]}
        (self.reports_dir / "BUSINESS_LOGIC_DIRECTOR.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = ["# Business Logic Director 10x", "", "This layer converts scenarios/chains/entities into explicit safe proof tasks for TaskRunner/executor.", "", f"Operator: `{self.operator}`", ""]
        for d in directives:
            lines += [f"## {d.directive_id} — {d.playbook}", f"- priority: **{d.priority}/100**", f"- risk: `{d.risk}`", f"- roles: `{', '.join(d.roles)}`", f"- states: `{', '.join(d.states[:12])}`", f"- endpoints: **{len(d.endpoints)}**", f"- entity refs: **{len(d.entity_refs)}**", f"- reason: {d.reason}"]
            if d.coverage_debt:
                lines.append("- coverage debt: " + "; ".join(d.coverage_debt))
            lines.append("- top tasks:")
            for t in d.tasks[:10]:
                lines.append(f"  - `{t.contract}` priority={t.priority} mode={t.mode} target=`{t.method} {t.url}` reason={t.reason}")
            lines.append("")
        (self.reports_dir / "BUSINESS_LOGIC_DIRECTOR.md").write_text("\n".join(lines), encoding="utf-8")


def build_business_logic_director(reports_dir: str | Path = "data/reports") -> list[BusinessDirective]:
    return BusinessLogicDirector(reports_dir).run()
