from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role

SAFE_FLOW_KEYWORDS = {
    "profile": ("profile", "settings", "me", "user"),
    "security_session": ("security", "session", "sessions", "mfa", "password", "device"),
    "affiliate_referral": ("affiliate", "referral", "invite", "partner"),
    "wallet_metadata": ("wallet", "balance", "deposit", "asset", "currency"),
    "account_activity": ("account", "activity", "history", "transaction", "pnl"),
    "graphql_surface": ("graphql", "gql"),
    "notification_privacy": ("notification", "privacy", "preference", "settings"),
    "developer_api": ("api", "developer", "key", "token", "app"),
    "billing_subscription": ("billing", "subscription", "invoice", "plan", "payment"),
    "org_team_role": ("team", "member", "organization", "org", "role", "permission"),
}

UNSAFE_TERMS = (
    "withdraw", "transfer", "delete", "remove", "close", "disable", "revoke", "trade", "sell", "buy",
    "payout", "payment/confirm", "kyc/submit", "password/change", "email/change", "admin/delete",
)
STATIC_NOISE = ("/_next/", ".js", ".css", ".png", ".jpg", ".svg", "/cdn-cgi/", "/assets/", "sentry", "rum")
OPERATOR = lambda: os.getenv("ALISX_OPERATOR_ID", "kraeved")


@dataclass
class ScenarioStep:
    index: int
    role: str
    action: str
    url: str
    method: str = "GET"
    source: str = "captured"
    risk: str = "safe"
    expected_state: str = "observed"
    creates_state: list[str] = field(default_factory=list)
    consumes_state: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessScenario:
    scenario_id: str
    family: str
    title: str
    priority: int
    roles: list[str]
    urls: list[str]
    states: list[str]
    object_refs: list[str]
    steps: list[ScenarioStep]
    proof_contracts: list[dict[str, Any]] = field(default_factory=list)
    missing_coverage: list[str] = field(default_factory=list)
    execution_mode: str = "safe_auto_or_guided"


@dataclass
class ScenarioAction:
    scenario_id: str
    role: str
    action: str
    url: str
    verdict: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _safe_url(url: str) -> bool:
    u = (url or "").lower()
    if not url or any(x in u for x in STATIC_NOISE):
        return False
    if any(x in u for x in UNSAFE_TERMS):
        return False
    return True


def _family(e: RequestEnvelope) -> str:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:1200] + " " + json.dumps(e.response_body, default=str)[:1600]).lower()
    for family, keys in SAFE_FLOW_KEYWORDS.items():
        if any(k in blob for k in keys):
            return family
    return "general_business"


def _state_markers(e: RequestEnvelope) -> list[str]:
    text = json.dumps({"url": e.url, "body": e.body, "response": e.response_body}, default=str).lower()[:20000]
    markers = []
    for k in ("verified", "unverified", "pending", "submitted", "active", "disabled", "role", "owner", "limit", "tier", "paid", "free", "invited", "accepted", "rejected"):
        if k in text:
            markers.append(k)
    return sorted(set(markers))[:20]


def _object_refs(e: RequestEnvelope) -> list[str]:
    text = json.dumps({"url": e.url, "body": e.body, "response": e.response_body}, default=str)
    refs = set(re.findall(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text))
    refs.update(re.findall(r"(?<!\d)\d{5,}(?!\d)", text))
    return sorted(refs)[:50]


def _normalize_route(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


def _score_scenario(family: str, envs: list[RequestEnvelope], roles: set[str], states: set[str], refs: set[str]) -> int:
    score = 20
    if len(roles) >= 2:
        score += 25
    if refs:
        score += min(25, len(refs) * 3)
    if states:
        score += min(20, len(states) * 4)
    if len(envs) >= 4:
        score += 15
    if any(e.method.upper() in {"POST", "PUT", "PATCH"} for e in envs):
        score += 10
    if family in {"security_session", "affiliate_referral", "wallet_metadata", "account_activity", "developer_api", "org_team_role", "billing_subscription"}:
        score += 15
    return min(score, 100)


class ScenarioEngine:
    """Business-scenario intelligence layer.

    It turns raw captured traffic into high-level scenarios and optional safe UI
    exploration actions. This is not an exploit engine; it creates the missing
    business context that ChainBuilder/AdaptivePlanner/TaskRunner need.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.attacker_cdp = attacker_cdp or os.getenv("ALISX_ATTACKER_CDP", "http://127.0.0.1:9222")
        self.victim_cdp = victim_cdp or os.getenv("ALISX_VICTIM_CDP", "http://127.0.0.1:9333")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def build(self, top: int | None = None) -> list[BusinessScenario]:
        envs = [e for e in load_dir(self.input_dir) if _safe_url(e.url)]
        envs.sort(key=lambda e: (e.captured_at or "", e.source))
        groups: dict[str, list[RequestEnvelope]] = {}
        for e in envs:
            groups.setdefault(_family(e), []).append(e)
        scenarios: list[BusinessScenario] = []
        for family, items in groups.items():
            roles = {e.role.value for e in items}
            states = {s for e in items for s in _state_markers(e)}
            refs = {r for e in items for r in _object_refs(e)}
            routes = []
            seen = set()
            for e in items:
                route = _normalize_route(e.url)
                if route not in seen:
                    seen.add(route); routes.append(route)
            steps = []
            for i, e in enumerate(items[:80]):
                meth = e.method.upper()
                action = "observe_read" if meth == "GET" else "observe_state_change" if meth in {"POST", "PUT", "PATCH"} else "observe_other"
                steps.append(ScenarioStep(
                    index=i, role=e.role.value, action=action, url=e.url, method=meth, source=e.source,
                    risk="guarded" if meth not in {"GET", "HEAD", "OPTIONS"} else "safe",
                    expected_state="role_scoped_response",
                    creates_state=_state_markers(e) if meth not in {"GET", "HEAD", "OPTIONS"} else [],
                    consumes_state=_object_refs(e)[:10],
                    evidence={"status": e.status, "route": _normalize_route(e.url)},
                ))
            missing = self._missing_coverage(family, roles, states, items)
            contracts = self._proof_contracts(family, bool(refs), bool(states), len(roles) >= 2)
            sid = f"scenario_{family}_{abs(hash(family + str(len(items)))) % 100000:05d}"
            scenarios.append(BusinessScenario(
                scenario_id=sid,
                family=family,
                title=self._title(family),
                priority=_score_scenario(family, items, roles, states, refs),
                roles=sorted(roles),
                urls=routes[:40],
                states=sorted(states)[:30],
                object_refs=sorted(refs)[:80],
                steps=steps,
                proof_contracts=contracts,
                missing_coverage=missing,
                execution_mode="safe_auto" if _env_on("ALISX_SCENARIO_AUTO_SAFE", "true") else "plan_only",
            ))

        # Enterprise Scenario Pack: rich business scenarios for large platforms.
        # These are safe proof contracts and route targets that help the rest of
        # the pipeline focus on org/roles/billing/developer/security flows even
        # when the initial capture is thin.
        if _env_on("ALISX_ENTERPRISE_SCENARIO_PACK", "true"):
            try:
                from alisx.nexus.enterprise_scenario_pack import build_enterprise_scenario_pack
                enterprise = build_enterprise_scenario_pack(self.input_dir, self.reports_dir)
                existing = {x.scenario_id for x in scenarios}
                for ep in enterprise:
                    if ep.scenario_id in existing:
                        continue
                    steps = [ScenarioStep(
                        index=i, role=(ep.roles[0] if ep.roles else "attacker"), action="enterprise_route_target",
                        url=u, method="GET", source="enterprise_scenario_pack", risk="safe",
                        expected_state="role_state_matrix", creates_state=[], consumes_state=[],
                        evidence={"enterprise_family": ep.family, "base_domain": ep.base_domain},
                    ) for i, u in enumerate(ep.urls[:20])]
                    scenarios.append(BusinessScenario(
                        scenario_id=ep.scenario_id, family=ep.family, title=ep.title,
                        priority=ep.priority, roles=ep.roles, urls=ep.urls, states=ep.states,
                        object_refs=[], steps=steps,
                        proof_contracts=[{"name": c, "bug_if": f"{c} violated for role/state matrix", "expected": "deny/scope/sanitize"} for c in ep.contracts],
                        missing_coverage=["capture concrete browser traffic for this enterprise route"],
                        execution_mode="safe_auto_or_guided_enterprise_pack",
                    ))
            except Exception as exc:
                scenarios.append(BusinessScenario(
                    scenario_id="enterprise_pack_error", family="enterprise_pack", title="Enterprise scenario pack failed",
                    priority=1, roles=[], urls=[], states=[], object_refs=[], steps=[],
                    proof_contracts=[], missing_coverage=[str(exc)[:400]], execution_mode="error",
                ))

        scenarios.sort(key=lambda s: s.priority, reverse=True)
        return scenarios[: top or int(os.getenv("ALISX_SCENARIO_TOP", "50"))]

    def _title(self, family: str) -> str:
        return {
            "profile": "Profile/account mutable metadata flow",
            "security_session": "Security/session/MFA boundary flow",
            "affiliate_referral": "Affiliate/referral ownership and stats flow",
            "wallet_metadata": "Wallet/balance/deposit metadata flow",
            "account_activity": "Account activity/transaction summary flow",
            "graphql_surface": "GraphQL operation and field exposure flow",
            "notification_privacy": "Notification/privacy preference flow",
            "developer_api": "Developer/API key/account integration flow",
            "billing_subscription": "Billing/subscription/invoice role flow",
            "org_team_role": "Organization/team role and invite flow",
        }.get(family, "General business flow")

    def _missing_coverage(self, family: str, roles: set[str], states: set[str], items: list[RequestEnvelope]) -> list[str]:
        missing = []
        if len(roles) < 2:
            missing.append("paired attacker/victim coverage")
        if not any(e.method.upper() in {"POST", "PUT", "PATCH"} for e in items):
            missing.append("state-changing request for before/after comparison")
        if not states:
            missing.append("state markers such as status/role/verified/pending")
        if family in {"org_team_role", "billing_subscription", "developer_api"} and len(items) < 3:
            missing.append("rich role/object setup for this high-value scenario")
        return missing

    def _proof_contracts(self, family: str, has_refs: bool, has_states: bool, paired: bool) -> list[dict[str, Any]]:
        base = [
            {"name": "auth_boundary", "bug_if": "anonymous/bad-auth sees role-scoped private data", "expected": "401/403/sanitized"},
            {"name": "cross_role_replay", "bug_if": "attacker/victim sees the same private object body", "expected": "scoped or denied"},
        ]
        if has_refs:
            base.append({"name": "entity_substitution", "bug_if": "role A can read role B entity marker", "expected": "403/404/sanitized"})
        if has_states:
            base.append({"name": "state_gate", "bug_if": "unverified/free/member state performs verified/paid/owner-only read/action", "expected": "state-bound"})
        if family == "graphql_surface":
            base.append({"name": "graphql_field_exposure", "bug_if": "private fields returned under weak auth/role", "expected": "field denied or null"})
        if family in {"affiliate_referral", "org_team_role", "billing_subscription"}:
            base.append({"name": "role_permission_matrix", "bug_if": "member/free/invited context sees owner/admin/billing data", "expected": "role-bound"})
        if not paired:
            base.append({"name": "coverage_debt", "bug_if": "cannot prove without paired roles", "expected": "capture missing role"})
        return base

    async def execute_safe_actions(self, scenarios: list[BusinessScenario]) -> list[ScenarioAction]:
        if not _env_on("ALISX_SCENARIO_BROWSER_ACTIONS", "true"):
            return []
        actions: list[ScenarioAction] = []
        max_actions = max(0, min(80, int(os.getenv("ALISX_SCENARIO_MAX_BROWSER_ACTIONS", "30"))))
        routes = []
        seen = set()
        for sc in scenarios:
            for u in sc.urls:
                if u not in seen and _safe_url(u):
                    seen.add(u); routes.append((sc, u))
                if len(routes) >= max_actions:
                    break
            if len(routes) >= max_actions:
                break
        if not routes:
            return []
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:
            return [ScenarioAction("runtime", "unknown", "browser_unavailable", "", "SKIPPED", f"playwright unavailable: {exc}")]
        async with async_playwright() as p:
            for role, cdp in (("attacker", self.attacker_cdp), ("victim", self.victim_cdp)):
                try:
                    browser = await p.chromium.connect_over_cdp(cdp)
                    ctx = browser.contexts[0] if browser.contexts else await browser.new_context()
                    page = ctx.pages[0] if ctx.pages else await ctx.new_page()
                    for sc, url in routes[:max_actions]:
                        try:
                            await page.goto(url, wait_until="domcontentloaded", timeout=12000)
                            snapshot = await page.evaluate("""() => ({url: location.href, title: document.title, forms: document.forms.length, links: document.links.length, buttons: document.querySelectorAll('button,[role=button],input[type=submit]').length})""")
                            actions.append(ScenarioAction(sc.scenario_id, role, "safe_navigate_inspect", url, "CHECKED", "route opened and inspected", {"snapshot": snapshot}))
                        except Exception as exc:
                            actions.append(ScenarioAction(sc.scenario_id, role, "safe_navigate_inspect", url, "REPLAY_FAILED", str(exc)[:400]))
                    await browser.close()
                except Exception as exc:
                    actions.append(ScenarioAction("cdp", role, "connect", cdp, "REPLAY_FAILED", str(exc)[:400]))
        return actions

    def write(self, scenarios: list[BusinessScenario], actions: list[ScenarioAction] | None = None) -> None:
        actions = actions or []
        data = {"operator": OPERATOR(), "scenarios": [asdict(s) for s in scenarios], "actions": [asdict(a) for a in actions], "generated_at": time.time()}
        (self.reports_dir / "SCENARIO_ENGINE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = ["# Scenario Engine 9.0", "", "Business-scenario intelligence layer. It creates scenario context for chains, adaptive planner and TaskRunner.", "", f"Operator: `{OPERATOR()}`", ""]
        lines.append("## Summary")
        lines.append(f"- scenarios: **{len(scenarios)}**")
        lines.append(f"- browser actions: **{len(actions)}**")
        lines.append("")
        for s in scenarios:
            lines += [f"## {s.scenario_id} — {s.title}", f"- family: `{s.family}`", f"- priority: **{s.priority}**", f"- roles: `{', '.join(s.roles)}`", f"- states: `{', '.join(s.states[:12])}`", f"- urls: **{len(s.urls)}**", f"- objects: **{len(s.object_refs)}**", f"- execution_mode: `{s.execution_mode}`"]
            if s.missing_coverage:
                lines.append("- missing coverage: " + "; ".join(s.missing_coverage))
            lines.append("- proof contracts:")
            for pc in s.proof_contracts:
                lines.append(f"  - **{pc['name']}**: bug_if={pc['bug_if']} expected={pc['expected']}")
            lines.append("")
        if actions:
            lines.append("## Browser actions")
            for a in actions[:120]:
                lines.append(f"- **{a.verdict}** `{a.role}` {a.action} {a.url} — {a.reason}")
        (self.reports_dir / "SCENARIO_ENGINE.md").write_text("\n".join(lines), encoding="utf-8")


def run_scenario_engine(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None, top: int | None = None) -> list[BusinessScenario]:
    engine = ScenarioEngine(input_dir, reports_dir, attacker_cdp, victim_cdp)
    scenarios = engine.build(top=top)
    actions: list[ScenarioAction] = []
    if _env_on("ALISX_SCENARIO_BROWSER_ACTIONS", "true"):
        try:
            actions = asyncio.run(engine.execute_safe_actions(scenarios))
        except Exception as exc:
            actions = [ScenarioAction("runtime", "unknown", "execute_safe_actions", "", "ERROR", str(exc)[:600])]
    engine.write(scenarios, actions)
    return scenarios
