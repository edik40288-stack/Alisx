from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint
from alisx.core.env_policy import env_target_url


OPERATOR = lambda: os.getenv("ALISX_OPERATOR_ID", "kraeved")


@dataclass
class TargetProfile:
    profile_id: str
    name: str
    matched_domains: list[str]
    priority: int
    scenario_families: list[str]
    role_states: list[dict[str, Any]]
    rich_routes: list[str]
    proof_contracts: list[str]
    capture_goals: list[str]
    execution_hints: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


PROFILE_LIBRARY: dict[str, dict[str, Any]] = {
    "x_like_social": {
        "match": ("x.com", "twitter.com", "tweetdeck"),
        "priority": 98,
        "families": ["identity_security", "privacy_profile", "graphql_surface", "developer_api", "ads_business", "org_team_roles", "billing_subscription", "account_recovery"],
        "routes": ["/settings/security", "/settings/account", "/settings/privacy", "/settings/sessions", "/settings/developer", "/oauth", "/i/flow/login", "/i/flow/password_reset", "/ads", "/business", "/i/organization", "/graphql"],
        "states": [
            {"role": "owner", "state": "active", "checks": ["session_scope", "privacy_field_diff", "graphql_field_auth"]},
            {"role": "member", "state": "invited_or_removed", "checks": ["removed_member_replay", "invite_state_gate"]},
            {"role": "developer_owner", "state": "app_created", "checks": ["token_redaction", "app_owner_diff"]},
            {"role": "billing_admin", "state": "paid_or_trial", "checks": ["invoice_scope", "plan_state_gate"]},
        ],
    },
    "crypto_exchange": {
        "match": ("exchange", "binance", "coin", "wallet", "crypto"),
        "priority": 99,
        "families": ["identity_security", "wallet_accounting", "billing_subscription", "developer_api", "affiliate_referral", "account_recovery", "graphql_surface"],
        "routes": ["/wallet", "/deposit", "/withdraw", "/transactions", "/account/activity", "/settings/security", "/api_keys", "/developer", "/affiliate", "/referral", "/kyc", "/graphql"],
        "states": [
            {"role": "unverified", "state": "empty_account", "checks": ["kyc_state_gate", "wallet_metadata_scope", "deposit_preview_scope"]},
            {"role": "verified", "state": "wallet_exists", "checks": ["account_idor", "transaction_scope", "balance_redaction"]},
            {"role": "api_key_owner", "state": "key_created_or_revoked", "checks": ["revoked_key_replay", "secret_redaction"]},
            {"role": "affiliate_owner", "state": "slug_or_referral_created", "checks": ["referral_owner_diff", "commission_scope"]},
        ],
    },
    "meta_like_social_ads": {
        "match": ("facebook", "meta", "instagram", "threads", "fb.com"),
        "priority": 97,
        "families": ["identity_security", "privacy_profile", "ads_business", "org_team_roles", "developer_api", "billing_subscription", "account_recovery"],
        "routes": ["/settings", "/privacy", "/security", "/business", "/adsmanager", "/developers", "/apps", "/billing", "/account_recovery", "/graphql"],
        "states": [
            {"role": "business_owner", "state": "asset_linked", "checks": ["asset_role_matrix", "report_scope"]},
            {"role": "ads_analyst", "state": "limited_access", "checks": ["billing_scope", "draft_state_gate"]},
            {"role": "app_developer", "state": "app_review_pending", "checks": ["app_secret_redaction", "collaborator_scope"]},
        ],
    },
    "generic_enterprise_saas": {
        "match": ("."),
        "priority": 78,
        "families": ["identity_security", "org_team_roles", "billing_subscription", "developer_api", "privacy_profile", "graphql_surface"],
        "routes": ["/settings", "/account", "/security", "/team", "/organization", "/billing", "/developer", "/api", "/graphql"],
        "states": [
            {"role": "owner", "state": "active", "checks": ["role_matrix", "auth_boundary"]},
            {"role": "member", "state": "limited", "checks": ["member_owner_diff", "permission_scope"]},
            {"role": "invited", "state": "pending", "checks": ["invite_state_gate"]},
        ],
    },
}


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _domains() -> list[str]:
    target_url = env_target_url()
    if not target_url:
        return []
    try:
        host = urlparse(target_url if "://" in target_url else "https://" + target_url).netloc
        return [host] if host else []
    except Exception:
        return []


def _captured_routes(input_dir: Path) -> list[str]:
    routes: list[str] = []
    try:
        for e in load_dir(input_dir):
            ep = normalize_endpoint(e.url)
            if ep not in routes:
                routes.append(ep)
    except Exception:
        pass
    return routes[:300]


def _match_profile(profile: dict[str, Any], domain_blob: str) -> int:
    score = 0
    for token in profile.get("match", ()):  # tuple or list
        if token == ".":
            score += 1
        elif str(token).lower() in domain_blob:
            score += 30
    return score


class TargetProfilePackBuilder:
    """Target-specific scenario intelligence for large platforms.

    This module does not exploit anything. It turns a target/domain into a rich
    scenario profile: which business areas to prioritize, which role/state pairs
    matter, which safe proof contracts should be attempted first, and what
    capture coverage is missing.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.operator = OPERATOR()

    def build(self) -> list[TargetProfile]:
        if not _env_on("ALISX_TARGET_PROFILE_PACKS", "true"):
            return []
        domains = _domains()
        blob = " ".join(domains).lower()
        captured = _captured_routes(self.input_dir)
        profiles: list[TargetProfile] = []
        for name, spec in PROFILE_LIBRARY.items():
            m = _match_profile(spec, blob)
            if m <= 0 and name != "generic_enterprise_saas":
                continue
            routes = self._routes_for(domains, spec, captured)
            contracts = self._contracts_for(spec)
            capture_goals = self._coverage_goals(spec, captured)
            hints = self._execution_hints(spec, routes)
            profiles.append(TargetProfile(
                profile_id=f"profile_{name}_{abs(hash(blob + name)) % 100000:05d}",
                name=name,
                matched_domains=domains,
                priority=min(100, int(spec["priority"]) + min(12, m // 3) + (8 if captured else 0)),
                scenario_families=list(spec["families"]),
                role_states=list(spec["states"]),
                rich_routes=routes,
                proof_contracts=contracts,
                capture_goals=capture_goals,
                execution_hints=hints,
                evidence={"captured_route_count": len(captured), "operator": self.operator},
            ))
        profiles.sort(key=lambda p: p.priority, reverse=True)
        self.write(profiles)
        return profiles

    def _routes_for(self, domains: list[str], spec: dict[str, Any], captured: list[str]) -> list[str]:
        out: list[str] = []
        for route in captured:
            low = route.lower()
            if any(str(k).strip("/").lower() in low for k in spec.get("routes", [])):
                out.append(route)
        for d in domains[: int(os.getenv("ALISX_TARGET_PROFILE_MAX_DOMAINS", "5"))]:
            base = d if d.startswith("http") else "https://" + d.strip("/")
            for r in spec.get("routes", [])[: int(os.getenv("ALISX_TARGET_PROFILE_ROUTES_PER_DOMAIN", "12"))]:
                out.append(base.rstrip("/") + r)
        return list(dict.fromkeys(out))[: int(os.getenv("ALISX_TARGET_PROFILE_MAX_ROUTES", "90"))]

    def _contracts_for(self, spec: dict[str, Any]) -> list[str]:
        contracts: list[str] = []
        for rs in spec.get("states", []):
            contracts.extend(rs.get("checks", []))
        return list(dict.fromkeys(contracts))

    def _coverage_goals(self, spec: dict[str, Any], captured: list[str]) -> list[str]:
        blob = " ".join(captured).lower()
        goals = []
        for fam in spec.get("families", []):
            if fam.replace("_", "") not in blob and fam.split("_")[0] not in blob:
                goals.append(f"capture more traffic for {fam}")
        for rs in spec.get("states", []):
            role, state = rs.get("role"), rs.get("state")
            if role and state:
                goals.append(f"prepare role/state: {role} -> {state}")
        return goals[:40]

    def _execution_hints(self, spec: dict[str, Any], routes: list[str]) -> list[dict[str, Any]]:
        hints = []
        for rs in spec.get("states", []):
            for check in rs.get("checks", [])[:6]:
                hints.append({
                    "check": check,
                    "role": rs.get("role"),
                    "state": rs.get("state"),
                    "mode": "safe_auto_or_guided",
                    "candidate_routes": routes[:10],
                    "expected": "deny/scope/sanitize unless same-role owner",
                })
        return hints[:80]

    def write(self, profiles: list[TargetProfile]) -> None:
        data = {"profiles": [asdict(p) for p in profiles], "operator": self.operator}
        (self.reports_dir / "TARGET_PROFILE_PACKS.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# Target Profile Packs", "", "Target-specific rich scenario profiles for large platforms.", ""]
        for p in profiles:
            lines += [f"## {p.name}", f"- priority: **{p.priority}**", f"- domains: `{', '.join(p.matched_domains)}`", f"- families: `{', '.join(p.scenario_families)}`", f"- routes: {len(p.rich_routes)}", f"- proof contracts: `{', '.join(p.proof_contracts[:20])}`", "", "### Coverage goals"]
            for g in p.capture_goals[:12]:
                lines.append(f"- {g}")
            lines.append("")
        (self.reports_dir / "TARGET_PROFILE_PACKS.md").write_text("\n".join(lines), encoding="utf-8")


def build_target_profile_packs(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[TargetProfile]:
    return TargetProfilePackBuilder(input_dir, reports_dir).build()


def run_target_profile_packs(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[TargetProfile]:
    return build_target_profile_packs(input_dir, reports_dir)
