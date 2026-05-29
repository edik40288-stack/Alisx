from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from alisx.analyzers.capabilities import normalize_endpoint
except Exception:  # pragma: no cover
    def normalize_endpoint(url: str) -> str:
        return url.split('?', 1)[0]

from alisx.core.loader import load_dir
from alisx.core.env_policy import env_target_url

OPERATOR = lambda: os.getenv("ALISX_OPERATOR_ID", "kraeved")

RICH_PLATFORM_FAMILIES: dict[str, dict[str, Any]] = {
    "identity_security": {
        "priority": 96,
        "title": "Identity, session and device security rich-flow",
        "routes": ["/settings/security", "/settings/sessions", "/account/access", "/login", "/account/login_verification", "/settings/connected_apps"],
        "states": ["logged_in", "device_bound", "mfa_enabled", "mfa_disabled", "session_active", "session_revoked"],
        "roles": ["attacker", "victim"],
        "contracts": ["auth_boundary", "cross_role_same_request", "session_scope_diff", "revoked_session_replay", "device_state_gate"],
        "why": "Large platforms often protect data correctly at single endpoints; session/device transitions create richer proof surfaces.",
    },
    "account_recovery": {
        "priority": 94,
        "title": "Account recovery and verification state flow",
        "routes": ["/account/begin_password_reset", "/account/access", "/settings/account", "/i/flow/password_reset", "/i/flow/login"],
        "states": ["recovery_started", "email_verified", "phone_verified", "challenge_required", "challenge_passed"],
        "roles": ["attacker", "victim"],
        "contracts": ["state_gate", "challenge_scope", "token_redaction", "recovery_context_binding"],
        "why": "Recovery flows are high-value because they combine identity state, tokens, devices and cross-session trust.",
    },
    "org_team_roles": {
        "priority": 98,
        "title": "Organization/team role and invite rich-flow",
        "routes": ["/settings/organization", "/teams", "/i/organization", "/settings/delegate", "/account/permissions"],
        "states": ["owner", "admin", "member", "guest", "invited", "accepted", "removed"],
        "roles": ["owner", "admin", "member", "invited", "removed"],
        "contracts": ["role_matrix", "member_owner_diff", "invite_state_gate", "removed_member_replay", "permission_scope"],
        "why": "Multi-role surfaces produce the strongest business-logic bugs when captured with paired accounts.",
    },
    "billing_subscription": {
        "priority": 95,
        "title": "Billing/subscription/paid-feature rich-flow",
        "routes": ["/settings/subscriptions", "/i/premium_sign_up", "/billing", "/payments", "/invoices", "/settings/monetization"],
        "states": ["free", "trial", "paid", "cancelled", "past_due", "owner", "member"],
        "roles": ["attacker", "victim"],
        "contracts": ["paid_free_state", "invoice_scope", "plan_state_gate", "billing_role_matrix"],
        "why": "Paid/free and owner/member boundaries are richer than normal profile APIs.",
    },
    "developer_api": {
        "priority": 97,
        "title": "Developer portal, app and API key rich-flow",
        "routes": ["/developer", "/settings/developer", "/apps", "/oauth", "/settings/connected_apps", "/api_keys"],
        "states": ["app_created", "key_created", "key_revoked", "token_active", "token_limited", "owner", "collaborator"],
        "roles": ["owner", "collaborator", "viewer"],
        "contracts": ["secret_redaction", "app_owner_diff", "token_scope", "revoked_key_replay", "oauth_state_binding"],
        "why": "Developer surfaces expose API keys/tokens/roles and create strong proof contracts without destructive actions.",
    },
    "ads_business": {
        "priority": 96,
        "title": "Ads/business manager and account-role rich-flow",
        "routes": ["/ads", "/business", "/ads_manager", "/settings/ads", "/i/ads", "/campaigns"],
        "states": ["business_owner", "ads_admin", "analyst", "billing_admin", "campaign_draft", "campaign_paused"],
        "roles": ["owner", "admin", "analyst", "billing_admin"],
        "contracts": ["role_matrix", "billing_scope", "draft_state_gate", "report_scope", "account_linking_scope"],
        "why": "Ads/business products are complex role systems; reports and drafts are high-signal non-destructive proof targets.",
    },
    "privacy_profile": {
        "priority": 88,
        "title": "Privacy/profile/public-vs-private state flow",
        "routes": ["/settings/privacy", "/settings/profile", "/profile", "/settings/audience_and_tagging"],
        "states": ["public", "private", "protected", "blocked", "muted", "follow_request_pending"],
        "roles": ["attacker", "victim"],
        "contracts": ["private_profile_diff", "blocked_user_read", "audience_scope", "field_leak"],
        "why": "Privacy states create clean expected/actual contracts and are safe to validate.",
    },
    "graphql_surface": {
        "priority": 92,
        "title": "GraphQL operation and field boundary rich-flow",
        "routes": ["/graphql", "/api/graphql", "/i/api/graphql"],
        "states": ["field_visible", "field_null", "field_denied", "role_scoped"],
        "roles": ["attacker", "victim", "anonymous", "bad_auth"],
        "contracts": ["field_auth_diff", "operation_role_diff", "typename_probe", "fragment_scope", "private_field_redaction"],
        "why": "GraphQL bugs usually require operation/field/role matrices rather than one-off endpoint checks.",
    },
}

TARGET_HINTS = {
    "x.com": ["identity_security", "account_recovery", "org_team_roles", "billing_subscription", "developer_api", "ads_business", "privacy_profile", "graphql_surface"],
    "twitter.com": ["identity_security", "account_recovery", "org_team_roles", "billing_subscription", "developer_api", "ads_business", "privacy_profile", "graphql_surface"],
    "binance": ["identity_security", "account_recovery", "org_team_roles", "billing_subscription", "developer_api", "wallet_accounting", "graphql_surface"],
    "facebook": ["identity_security", "account_recovery", "org_team_roles", "billing_subscription", "developer_api", "ads_business", "privacy_profile", "graphql_surface"],
    "meta": ["identity_security", "account_recovery", "org_team_roles", "billing_subscription", "developer_api", "ads_business", "privacy_profile", "graphql_surface"],
}

@dataclass
class EnterpriseScenario:
    scenario_id: str
    family: str
    title: str
    priority: int
    base_domain: str
    urls: list[str]
    roles: list[str]
    states: list[str]
    contracts: list[str]
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)

@dataclass
class RoleStateMatrix:
    matrix_id: str
    family: str
    roles: list[str]
    states: list[str]
    checks: list[dict[str, Any]]
    priority: int
    reason: str


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _target_domains() -> list[str]:
    url = env_target_url()
    try:
        host = urlparse(url if "://" in url else "https://" + url).netloc
        return [host] if host else []
    except Exception:
        return []


def _base_url(domain: str) -> str:
    if domain.startswith("http"):
        return domain.rstrip("/")
    return "https://" + domain.strip("/")


def _families_for_domains(domains: list[str]) -> list[str]:
    lower = " ".join(domains).lower()
    selected: list[str] = []
    for key, families in TARGET_HINTS.items():
        if key in lower:
            selected.extend(families)
    if not selected:
        selected = [
            "identity_security", "account_recovery", "org_team_roles", "billing_subscription",
            "developer_api", "ads_business", "privacy_profile", "graphql_surface"
        ]
    return list(dict.fromkeys([f for f in selected if f in RICH_PLATFORM_FAMILIES]))


def _captured_routes(input_dir: Path) -> dict[str, list[str]]:
    routes: dict[str, list[str]] = {k: [] for k in RICH_PLATFORM_FAMILIES}
    try:
        envs = load_dir(input_dir)
    except Exception:
        return routes
    for e in envs:
        blob = (e.url + " " + json.dumps(e.body, default=str)[:1000] + " " + json.dumps(e.response_body, default=str)[:1200]).lower()
        for fam, spec in RICH_PLATFORM_FAMILIES.items():
            if any(str(x).strip('/').lower() in blob for x in spec["routes"]) or any(w in blob for w in fam.split("_")):
                ep = normalize_endpoint(e.url)
                if ep not in routes[fam]:
                    routes[fam].append(ep)
    return routes


def build_enterprise_scenario_pack(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[EnterpriseScenario]:
    input_dir = Path(input_dir)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    if not _env_on("ALISX_ENTERPRISE_SCENARIO_PACK", "true"):
        return []
    domains = _target_domains()
    families = _families_for_domains(domains)
    captured = _captured_routes(input_dir)
    scenarios: list[EnterpriseScenario] = []
    max_routes = max(2, int(os.getenv("ALISX_ENTERPRISE_ROUTES_PER_FAMILY", "8")))
    for domain in domains[: int(os.getenv("ALISX_ENTERPRISE_MAX_DOMAINS", "6"))]:
        base = _base_url(domain)
        for fam in families:
            spec = RICH_PLATFORM_FAMILIES[fam]
            synthetic_urls = [base + route for route in spec["routes"][:max_routes]]
            urls = list(dict.fromkeys((captured.get(fam) or [])[:max_routes] + synthetic_urls))[:max_routes * 2]
            priority = int(spec["priority"])
            if captured.get(fam):
                priority += 8
            if any("graphql" in u.lower() for u in urls):
                priority += 3
            scenarios.append(EnterpriseScenario(
                scenario_id=f"enterprise_{fam}_{abs(hash(domain + fam)) % 100000:05d}",
                family=fam,
                title=spec["title"],
                priority=min(priority, 100),
                base_domain=domain,
                urls=urls,
                roles=list(spec["roles"]),
                states=list(spec["states"]),
                contracts=list(spec["contracts"]),
                reason=spec["why"],
                evidence={"captured_routes": captured.get(fam, [])[:20], "operator": OPERATOR()},
            ))
    scenarios.sort(key=lambda s: s.priority, reverse=True)
    _write_enterprise_reports(scenarios, reports_dir)
    build_role_state_matrix_from_pack(scenarios, reports_dir)
    return scenarios


def build_role_state_matrix_from_pack(scenarios: list[EnterpriseScenario], reports_dir: str | Path = "data/reports") -> list[RoleStateMatrix]:
    reports_dir = Path(reports_dir)
    matrices: list[RoleStateMatrix] = []
    for sc in scenarios:
        checks = []
        for role in sc.roles[:8]:
            for state in sc.states[:8]:
                checks.append({
                    "role": role,
                    "state": state,
                    "expected": "deny/scope/sanitize when role or state is insufficient",
                    "templates": sc.contracts[:5],
                })
        matrices.append(RoleStateMatrix(
            matrix_id=f"rsm_{sc.family}_{abs(hash(sc.scenario_id)) % 100000:05d}",
            family=sc.family,
            roles=sc.roles,
            states=sc.states,
            checks=checks[:80],
            priority=sc.priority,
            reason=f"Role/state matrix generated from enterprise scenario `{sc.title}`.",
        ))
    (reports_dir / "ROLE_STATE_MATRIX.json").write_text(json.dumps([asdict(x) for x in matrices], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = ["# Role/State Matrix", "", "Generated from Enterprise Scenario Pack. These are proof contracts, not destructive actions.", ""]
    for m in matrices:
        lines += [f"## {m.matrix_id} — {m.family}", f"- priority: **{m.priority}**", f"- roles: `{', '.join(m.roles)}`", f"- states: `{', '.join(m.states)}`", "- sample checks:"]
        for c in m.checks[:12]:
            lines.append(f"  - role=`{c['role']}` state=`{c['state']}` expected={c['expected']}")
        lines.append("")
    (reports_dir / "ROLE_STATE_MATRIX.md").write_text("\n".join(lines), encoding="utf-8")
    return matrices


def _write_enterprise_reports(scenarios: list[EnterpriseScenario], reports_dir: Path) -> None:
    (reports_dir / "ENTERPRISE_SCENARIO_PACK.json").write_text(json.dumps([asdict(s) for s in scenarios], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    lines = [
        "# Enterprise Scenario Pack",
        "",
        "Targeted scenario intelligence for large platforms: identity, recovery, org roles, ads/business, billing, developer/API, privacy and GraphQL.",
        "",
        f"Operator: `{OPERATOR()}`",
        f"Generated: `{time.time()}`",
        "",
    ]
    for s in scenarios:
        lines += [
            f"## {s.scenario_id} — {s.title}",
            f"- family: `{s.family}`",
            f"- priority: **{s.priority}/100**",
            f"- domain: `{s.base_domain}`",
            f"- roles: `{', '.join(s.roles)}`",
            f"- states: `{', '.join(s.states)}`",
            f"- reason: {s.reason}",
            "- contracts: " + ", ".join(f"`{c}`" for c in s.contracts),
            "- routes:",
        ]
        for u in s.urls[:12]:
            lines.append(f"  - `{u}`")
        if s.evidence.get("captured_routes"):
            lines.append("- captured matches:")
            for u in s.evidence["captured_routes"][:8]:
                lines.append(f"  - `{u}`")
        lines.append("")
    (reports_dir / "ENTERPRISE_SCENARIO_PACK.md").write_text("\n".join(lines), encoding="utf-8")


def scenarios_as_engine_dicts(scenarios: list[EnterpriseScenario]) -> list[dict[str, Any]]:
    """Convert enterprise scenarios to ScenarioEngine-compatible dicts."""
    out = []
    for s in scenarios:
        out.append({
            "scenario_id": s.scenario_id,
            "family": s.family,
            "title": s.title,
            "priority": s.priority,
            "roles": s.roles,
            "urls": s.urls,
            "states": s.states,
            "object_refs": [],
            "steps": [],
            "proof_contracts": [
                {"name": c, "bug_if": f"{c} is violated for role/state matrix", "expected": "deny/scope/sanitize"}
                for c in s.contracts
            ],
            "missing_coverage": ["capture concrete requests for this enterprise route"],
            "execution_mode": "safe_auto_or_guided_enterprise_pack",
        })
    return out


def run_enterprise_scenario_pack(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[EnterpriseScenario]:
    return build_enterprise_scenario_pack(input_dir, reports_dir)
