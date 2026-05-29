from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths

PLATFORM_HINTS = {
    "crypto_exchange": ("wallet", "balance", "withdraw", "deposit", "kyc", "trading", "order", "instrument", "fee", "currency", "account_transaction", "crypto", "fiat"),
    "social_network": ("profile", "post", "tweet", "follow", "message", "notification", "privacy", "media", "timeline", "session"),
    "enterprise_saas": ("org", "team", "workspace", "invite", "role", "permission", "member", "admin", "audit", "billing", "subscription"),
    "developer_portal": ("api", "apikey", "api_key", "developer", "app", "client_id", "oauth", "token", "scope", "webhook"),
    "ads_billing": ("ads", "campaign", "billing", "invoice", "payment", "payout", "subscription", "plan"),
}

FOCUS_ZONES = {
    "crypto_exchange": ["wallet", "transactions", "kyc", "withdraw", "deposit", "account activity", "api keys", "affiliate", "sessions"],
    "social_network": ["privacy", "sessions", "profile", "messages", "media", "developer apps", "notifications"],
    "enterprise_saas": ["org/team", "invites", "role changes", "billing", "audit logs", "workspace settings", "API keys"],
    "developer_portal": ["API keys", "OAuth apps", "webhooks", "token scopes", "app ownership", "client secrets"],
    "ads_billing": ["billing", "invoices", "payment methods", "campaign roles", "payouts", "subscriptions"],
}

NOISE = ("_next/", "/static/", ".js", ".css", ".png", ".jpg", ".svg", "cdn-cgi", "rum", "analytics", "sentry")


def _on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _safe(s: str, limit: int = 700) -> str:
    s = re.sub(r"(?i)(token|secret|password|authorization|cookie|code|state)=([^&\s]+)", r"\1=<REDACTED>", s or "")
    return s[:limit]


@dataclass
class TargetSurface:
    endpoint: str
    method: str
    role_set: list[str]
    score: int
    family: str
    reasons: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)


@dataclass
class TargetIntelligenceResult:
    platform_type: str
    confidence: str
    scores: dict[str, int]
    focus_zones: list[str]
    surfaces: list[TargetSurface]
    capture_requirements: list[str]
    next_actions: list[str]


class TargetIntelligence:
    """Target-type and high-value surface classifier.

    This layer is deliberately product-first. It does not attack. It tells the
    downstream pipeline which platform model is likely and where a senior
    researcher would spend time first.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> None:
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = SafetyConfig.from_env()

    def run(self) -> TargetIntelligenceResult:
        envs = load_dir(self.input_dir) if self.input_dir.exists() else []
        scores = {k: 0 for k in PLATFORM_HINTS}
        surfaces: dict[str, TargetSurface] = {}
        roles_by_ep: dict[str, set[str]] = {}
        for e in envs:
            ep = f"{e.method.upper()} {normalize_endpoint(e.url)}"
            low_ep = ep.lower()
            if any(n in low_ep for n in NOISE):
                continue
            blob = " ".join([low_ep, str(e.body)[:2000].lower(), str(e.response_body)[:4000].lower()])
            roles_by_ep.setdefault(ep, set()).add(e.role.value)
            sp = sensitive_paths(e.response_body)
            base_score = 0
            reasons: list[str] = []
            best_family = "general"
            for family, hints in PLATFORM_HINTS.items():
                hits = [h for h in hints if h in blob]
                if hits:
                    scores[family] += len(hits) * 3
                    if len(hits) * 10 > base_score:
                        best_family = family
                    base_score += len(hits) * 8
                    reasons.extend([f"{family}:{h}" for h in hits[:5]])
            if sp:
                base_score += min(60, len(sp) * 5)
                reasons.append("sensitive_paths")
            if "graphql" in low_ep:
                base_score += 18
                reasons.append("graphql")
            if base_score <= 0:
                continue
            current = surfaces.get(ep)
            method = e.method.upper()
            if current is None or base_score > current.score:
                surfaces[ep] = TargetSurface(endpoint=_safe(ep), method=method, role_set=[], score=base_score, family=best_family, reasons=reasons[:10], sensitive_paths=sp[:12])
        for ep, surface in surfaces.items():
            surface.role_set = sorted(roles_by_ep.get(ep, set()))
            if {"attacker", "victim"}.issubset(set(surface.role_set)):
                surface.score += 25
                surface.reasons.append("paired_attacker_victim")
        ranked = sorted(surfaces.values(), key=lambda s: s.score, reverse=True)[:120]
        platform_type = max(scores.items(), key=lambda kv: kv[1])[0] if any(scores.values()) else "unknown"
        confidence = "high" if scores.get(platform_type, 0) >= 35 else "medium" if scores.get(platform_type, 0) >= 12 else "low"
        zones = list(dict.fromkeys(FOCUS_ZONES.get(platform_type, []) + [z for fam in sorted(scores, key=scores.get, reverse=True)[:2] for z in FOCUS_ZONES.get(fam, [])]))[:18]
        paired = len([s for s in ranked if {"attacker", "victim"}.issubset(set(s.role_set))])
        capture_requirements = []
        if paired < 3:
            capture_requirements.append("Need more paired attacker/victim flows on the same high-value screens.")
        if not any("kyc" in s.endpoint.lower() for s in ranked):
            capture_requirements.append("Capture KYC/profile/security state if in scope.")
        if platform_type in {"crypto_exchange", "ads_billing"} and not any("billing" in s.endpoint.lower() or "transaction" in s.endpoint.lower() for s in ranked):
            capture_requirements.append("Capture billing/transaction/account-activity screens for stronger impact chains.")
        next_actions = [f"Prioritize {z}" for z in zones[:8]] or ["Capture authenticated attacker/victim flows on high-value pages."]
        res = TargetIntelligenceResult(platform_type, confidence, scores, zones, ranked, capture_requirements, next_actions)
        self.write(res)
        return res

    def write(self, res: TargetIntelligenceResult) -> None:
        data = asdict(res)
        (self.reports_dir / "TARGET_INTELLIGENCE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Target Intelligence", "", f"- platform_type: **{res.platform_type}**", f"- confidence: **{res.confidence}**", "", "## Scores"]
        for k, v in sorted(res.scores.items(), key=lambda kv: kv[1], reverse=True):
            lines.append(f"- `{k}`: {v}")
        lines += ["", "## Focus zones"] + [f"- {z}" for z in res.focus_zones]
        if res.capture_requirements:
            lines += ["", "## Capture requirements"] + [f"- {x}" for x in res.capture_requirements]
        lines += ["", "## Top surfaces"]
        for s in res.surfaces[:40]:
            lines += [f"### {s.family}: {s.endpoint}", f"- score: **{s.score}**", f"- roles: `{', '.join(s.role_set)}`", f"- reasons: {', '.join(s.reasons[:8])}", ""]
        (self.reports_dir / "TARGET_INTELLIGENCE.md").write_text("\n".join(lines), encoding="utf-8")


def run_target_intelligence(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> TargetIntelligenceResult:
    return TargetIntelligence(input_dir, reports_dir).run()
